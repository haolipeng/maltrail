// Package main provides the Maltrail sensor entry point.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"maltrail/internal/capture"
	"maltrail/internal/config"
	"maltrail/internal/detection"
	"maltrail/internal/event"
	"maltrail/internal/logger"
	"maltrail/internal/processor"
	"maltrail/internal/trails"
)

var (
	configPath  string
	ifaceName   string
	pcapFile    string
	showVersion bool
	showHelp    bool
)

const version = "2.0.0"

func init() {
	flag.StringVar(&configPath, "c", "configs/maltrail.yaml", "Path to configuration file")
	flag.StringVar(&ifaceName, "i", "", "Network interface to monitor (overrides config)")
	flag.StringVar(&pcapFile, "r", "", "PCAP file to analyze (offline mode)")
	flag.BoolVar(&showVersion, "v", false, "Show version information")
	flag.BoolVar(&showHelp, "h", false, "Show help information")
}

func main() {
	flag.Parse()

	if showHelp {
		printHelp()
		return
	}

	if showVersion {
		fmt.Printf("Maltrail Sensor v%s\n", version)
		return
	}

	// 1. Load configuration
	fmt.Println("=== Maltrail Sensor Starting ===")
	fmt.Printf("Loading configuration from: %s\n", configPath)

	cfg, err := config.Load(configPath)
	if err != nil {
		log.Fatalf("Failed to load config: %v", err)
	}

	// Override interface if specified on command line
	if ifaceName != "" {
		cfg.Sensor.MonitorInterfaces = []string{ifaceName}
	}

	// Override with PCAP file if specified
	if pcapFile != "" {
		cfg.Sensor.MonitorInterfaces = []string{pcapFile}
	}

	fmt.Printf("Sensor: %s\n", cfg.Sensor.SensorName)
	fmt.Printf("Interfaces: %v\n", cfg.Sensor.MonitorInterfaces)
	fmt.Printf("Heuristics: %v\n", cfg.Sensor.UseHeuristics)

	// 2. Load TrailsDB
	fmt.Printf("\nLoading trails from: %s\n", cfg.Trails.TrailsFile)

	db := trails.NewTrailsDB()
	if err := db.LoadFromFile(cfg.Trails.TrailsFile); err != nil {
		log.Printf("Warning: Failed to load trails: %v", err)
		log.Println("Continuing without trails (only heuristic detection available)")
	} else {
		stats := db.Statistics()
		fmt.Printf("Loaded %d trails (%d IP, %d Domain, %d URL)\n",
			stats.TotalTrails, stats.IPTrails, stats.DomainTrails, stats.URLTrails)
	}

	// 3. Setup Logger
	fmt.Println("\nInitializing loggers...")
	eventLogger := setupLogger(cfg)
	defer eventLogger.Close()

	// 4. Create Detector
	fmt.Println("Initializing detector...")
	detector := detection.New(db, &cfg.Sensor)
	defer detector.Close()

	// 5. Create Processor
	fmt.Println("Initializing processor...")
	proc := processor.New(processor.Config{
		WorkerCount:        cfg.Sensor.WorkerCount,
		PacketsChannelSize: 10000,
		EventsChannelSize:  1000,
	})

	// Set detection function
	proc.SetDetectFunc(detector.Detect)

	// 6. Create CaptureManager
	fmt.Println("Initializing packet capture...")
	captureManager, err := capture.NewManager(capture.Config{
		Interfaces:  cfg.Sensor.MonitorInterfaces,
		SnapLen:     cfg.Sensor.SnapLen,
		BPFFilter:   cfg.Sensor.CaptureFilter,
		Timeout:     cfg.Sensor.CaptureTimeout,
		Promiscuous: true,
		BufferSize:  int(cfg.Sensor.CaptureBufferSize),
	})
	if err != nil {
		log.Fatalf("Failed to create capture manager: %v", err)
	}

	// 7. Create context for graceful shutdown
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// 8. Start all components
	fmt.Println("\nStarting components...")

	if err := proc.Start(); err != nil {
		log.Fatalf("Failed to start processor: %v", err)
	}

	if err := captureManager.Start(); err != nil {
		log.Fatalf("Failed to start capture: %v", err)
	}

	// 9. Connect data pipeline
	go pipePackets(ctx, captureManager.Packets(), proc.PacketsChan())
	go pipeEvents(ctx, proc.EventsChan(), eventLogger)

	// 10. Start statistics reporter
	go reportStats(ctx, captureManager, proc)

	// 11. Setup signal handling
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	fmt.Println("\n=== Sensor Running ===")
	fmt.Println("Press Ctrl+C to stop")

	// Wait for signal
	<-sigChan

	// 12. Graceful shutdown
	fmt.Println("\n=== Shutting Down ===")
	fmt.Println("Stopping capture...")
	cancel()

	captureManager.Stop()
	fmt.Println("Stopping processor...")
	proc.Stop()

	fmt.Println("Flushing logs...")
	eventLogger.Flush()

	// Print final statistics
	printFinalStats(captureManager, proc)

	fmt.Println("\n=== Sensor Stopped ===")
}

// setupLogger creates and configures loggers
func setupLogger(cfg *config.Config) logger.Logger {
	var loggers []logger.Logger

	// File logger (if not disabled)
	if !cfg.Logging.DisableLocalStorage {
		fileLogger, err := logger.NewFileLogger(logger.FileLoggerConfig{
			LogDir:     cfg.Logging.LogDir,
			Format:     "json",
			BufferSize: 65536,
		})
		if err != nil {
			log.Fatalf("Failed to create file logger: %v", err)
		}
		loggers = append(loggers, fileLogger)
		fmt.Printf("  - File logger: %s (JSON)\n", cfg.Logging.LogDir)
	}

	// Console logger (if enabled)
	if cfg.Logging.Console {
		consoleLogger := logger.NewConsoleLogger(logger.ConsoleLoggerConfig{
			Writer: os.Stdout,
			Format: "text",
			Color:  true,
		})
		loggers = append(loggers, consoleLogger)
		fmt.Println("  - Console logger: enabled (colored text)")
	}

	if len(loggers) == 0 {
		log.Fatal("No loggers configured!")
	}

	return logger.NewMultiLogger(loggers...)
}

// pipePackets forwards packets from capture to processor
func pipePackets(ctx context.Context, in <-chan *capture.PacketInfo, out chan<- *capture.PacketInfo) {
	for {
		select {
		case <-ctx.Done():
			return
		case pkt, ok := <-in:
			if !ok {
				return
			}
			select {
			case out <- pkt:
			case <-ctx.Done():
				return
			}
		}
	}
}

// pipeEvents forwards events from processor to logger
func pipeEvents(ctx context.Context, in <-chan *event.Event, eventLogger logger.Logger) {
	for {
		select {
		case <-ctx.Done():
			return
		case evt, ok := <-in:
			if !ok {
				return
			}
			if err := eventLogger.Log(evt); err != nil {
				log.Printf("Error logging event: %v", err)
			}
		}
	}
}

// reportStats periodically reports statistics
func reportStats(ctx context.Context, captureMgr *capture.Manager, proc *processor.Processor) {
	ticker := time.NewTicker(10 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			captureStats := captureMgr.Stats()
			procStats := proc.Stats()

			log.Printf("[STATS] Capture: %d packets (%d dropped) | Processor: %d processed, %d events | Queue: %d",
				captureStats.PacketsReceived,
				captureStats.PacketsDropped,
				procStats.PacketsProcessed,
				procStats.EventsGenerated,
				procStats.QueueDepth)
		}
	}
}

// printFinalStats prints final statistics before exit
func printFinalStats(captureMgr *capture.Manager, proc *processor.Processor) {
	fmt.Println("\nFinal Statistics:")

	captureStats := captureMgr.Stats()
	fmt.Printf("  Capture:\n")
	fmt.Printf("    Packets Received: %d\n", captureStats.PacketsReceived)
	fmt.Printf("    Packets Dropped:  %d\n", captureStats.PacketsDropped)

	procStats := proc.Stats()
	fmt.Printf("  Processor:\n")
	fmt.Printf("    Packets Processed: %d\n", procStats.PacketsProcessed)
	fmt.Printf("    Events Generated:  %d\n", procStats.EventsGenerated)
}

// printHelp prints usage information
func printHelp() {
	fmt.Printf("Maltrail Sensor v%s\n\n", version)
	fmt.Println("Usage:")
	fmt.Println("  maltrail-sensor [options]")
	fmt.Println()
	fmt.Println("Options:")
	flag.PrintDefaults()
	fmt.Println()
	fmt.Println("Examples:")
	fmt.Println("  # Run with default config")
	fmt.Println("  sudo ./maltrail-sensor")
	fmt.Println()
	fmt.Println("  # Run on specific interface")
	fmt.Println("  sudo ./maltrail-sensor -i eth0")
	fmt.Println()
	fmt.Println("  # Analyze PCAP file")
	fmt.Println("  ./maltrail-sensor -r capture.pcap")
	fmt.Println()
	fmt.Println("  # Use custom config")
	fmt.Println("  sudo ./maltrail-sensor -c /path/to/config.yaml")
}
