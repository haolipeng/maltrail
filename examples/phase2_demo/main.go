// Package main demonstrates Phase 2 implementation of Maltrail-Go sensor
package main

import (
	"context"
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

func main() {
	fmt.Println("=== Maltrail-Go Phase 2 Demo ===")
	fmt.Println("This demo shows the complete sensor pipeline:")
	fmt.Println("  Capture -> Processor -> Detection -> Logger")
	fmt.Println()

	// 1. Create a minimal config
	cfg := createDemoConfig()
	fmt.Printf("Config: monitoring interfaces %v\n", cfg.Sensor.MonitorInterfaces)

	// 2. Create TrailsDB with sample data
	db := createSampleTrailsDB()
	stats := db.Statistics()
	fmt.Printf("Trails: %d total (%d IP, %d Domain, %d URL)\n\n",
		stats.TotalTrails, stats.IPTrails, stats.DomainTrails, stats.URLTrails)

	// 3. Create logger (console only for demo)
	eventLogger := logger.NewConsoleLogger(logger.ConsoleLoggerConfig{
		Writer: os.Stdout,
		Format: "text",
		Color:  true,
	})
	defer eventLogger.Close()
	fmt.Println("Logger: Console logger initialized")

	// 4. Create detector
	detector := detection.New(db, &cfg.Sensor)
	defer detector.Close()
	fmt.Println("Detector: Trail and heuristic detection enabled")

	// 5. Create processor
	proc := processor.New(processor.Config{
		WorkerCount:        2, // Use 2 workers for demo
		PacketsChannelSize: 1000,
		EventsChannelSize:  100,
	})
	proc.SetDetectFunc(detector.Detect)
	fmt.Println("Processor: 2 worker threads initialized")

	// 6. Create capture manager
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
	fmt.Printf("Capture: Manager created for %v\n\n", cfg.Sensor.MonitorInterfaces)

	// 7. Start all components
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := proc.Start(); err != nil {
		log.Fatalf("Failed to start processor: %v", err)
	}

	if err := captureManager.Start(); err != nil {
		log.Fatalf("Failed to start capture: %v", err)
	}

	// 8. Connect pipeline
	go pipePackets(ctx, captureManager.Packets(), proc.PacketsChan())
	go pipeEvents(ctx, proc.EventsChan(), eventLogger)
	go reportStats(ctx, captureManager, proc)

	fmt.Println("=== Demo Running ===")
	fmt.Println("The sensor is now capturing and analyzing network traffic.")
	fmt.Println("Press Ctrl+C to stop")
	fmt.Println()

	// Wait for signal
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)
	<-sigChan

	// Graceful shutdown
	fmt.Println("\n=== Shutting Down ===")
	cancel()
	captureManager.Stop()
	proc.Stop()
	eventLogger.Flush()

	// Print final statistics
	printFinalStats(captureManager, proc)
	fmt.Println("\n=== Demo Completed ===")
}

// createDemoConfig creates a minimal demo configuration
func createDemoConfig() *config.Config {
	return &config.Config{
		Sensor: config.SensorConfig{
			SensorName:         "demo-sensor",
			MonitorInterfaces:  []string{"any"}, // Monitor all interfaces
			UseHeuristics:      true,
			CheckHostDomains:   true,
			WorkerCount:        2,
			SnapLen:            65535,
			CaptureTimeout:     100 * time.Millisecond,
			CaptureBufferSize:  10 * 1024 * 1024, // 10MB
			CaptureFilter:      "tcp or udp",
		},
		Trails: config.TrailsConfig{
			TrailsFile:   "data/trails.csv",
			UpdatePeriod: 24 * time.Hour,
		},
		Logging: config.LoggingConfig{
			LogDir:               "logs",
			Console:              true,
			DisableLocalStorage:  true, // No file logging for demo
		},
	}
}

// createSampleTrailsDB creates a sample trails database for demonstration
func createSampleTrailsDB() *trails.TrailsDB {
	db := trails.NewTrailsDB()

	// Add sample malicious trails
	sampleTrails := []*trails.Trail{
		{
			Value: "192.0.2.1",
			Type:  trails.TrailTypeIP,
			Info:  "Sample malicious IP (TEST)",
		},
		{
			Value: "203.0.113.5",
			Type:  trails.TrailTypeIP,
			Info:  "Known C&C server (TEST)",
		},
		{
			Value: "malware.example.com",
			Type:  trails.TrailTypeDomain,
			Info:  "Malware distribution domain (TEST)",
		},
		{
			Value: "phishing.test.com",
			Type:  trails.TrailTypeDomain,
			Info:  "Phishing domain (TEST)",
		},
		{
			Value: "/evil/payload.exe",
			Type:  trails.TrailTypeURL,
			Info:  "Malware download URL (TEST)",
		},
	}

	for _, trail := range sampleTrails {
		db.Add(trail)
	}

	return db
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
	ticker := time.NewTicker(30 * time.Second) // Every 30 seconds for demo
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			captureStats := captureMgr.Stats()
			procStats := proc.Stats()

			fmt.Printf("\n[STATS] Packets: %d received, %d dropped | Processed: %d, Events: %d | Queue: %d\n\n",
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
