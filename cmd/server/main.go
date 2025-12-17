package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"

	"maltrail/internal/config"
	"maltrail/internal/server"
	"maltrail/internal/trails"
)

const (
	version = "1.0.0-go"
)

var (
	configFile  = flag.String("c", "configs/maltrail.yaml", "Path to configuration file")
	showVersion = flag.Bool("v", false, "Show version information")
	showHelp    = flag.Bool("h", false, "Show help information")
)

func main() {
	// Parse command-line flags
	flag.Parse()

	// Show version
	if *showVersion {
		fmt.Printf("Maltrail Server %s\n", version)
		os.Exit(0)
	}

	// Show help
	if *showHelp {
		printHelp()
		os.Exit(0)
	}

	// Start server
	if err := run(); err != nil {
		log.Fatalf("[FATAL] Server error: %v", err)
	}
}

func run() error {
	// Print banner
	printBanner()

	// Load configuration
	log.Printf("[INFO] Loading configuration from: %s", *configFile)
	cfg, err := config.Load(*configFile)
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}

	// Validate configuration
	if err := validateConfig(cfg); err != nil {
		return fmt.Errorf("invalid configuration: %w", err)
	}

	// Initialize TrailsDB
	log.Printf("[INFO] Initializing TrailsDB...")
	trailsDB := trails.NewTrailsDB()

	// Load trails from file
	if cfg.Trails.TrailsFile != "" {
		log.Printf("[INFO] Loading trails from: %s", cfg.Trails.TrailsFile)
		if err := trailsDB.LoadFromFile(cfg.Trails.TrailsFile); err != nil {
			log.Printf("[WARN] Failed to load trails: %v", err)
			log.Printf("[WARN] Server will start with empty trails database")
		} else {
			count := trailsDB.Count()
			log.Printf("[INFO] Loaded %d trails", count)
		}
	} else {
		log.Printf("[WARN] No trails file specified, starting with empty database")
	}

	// Determine log directory
	logDir := cfg.Server.HTMLDir // Default to HTML directory
	if logDir == "" {
		logDir = "./logs"
	}
	logDir = filepath.Join(logDir, "..", "logs")

	// Create log directory
	if err := os.MkdirAll(logDir, 0755); err != nil {
		return fmt.Errorf("failed to create log directory: %w", err)
	}

	// Create server
	log.Printf("[INFO] Initializing server components...")
	srv, err := server.NewServer(server.ServerConfig{
		Server:   &cfg.Server,
		Users:    cfg.Users,
		TrailsDB: trailsDB,
		LogDir:   logDir,
	})
	if err != nil {
		return fmt.Errorf("failed to create server: %w", err)
	}

	// Setup signal handling
	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	// Start server in goroutine
	errChan := make(chan error, 1)
	go func() {
		if err := srv.Start(); err != nil {
			errChan <- err
		}
	}()

	// Wait for signal or error
	select {
	case err := <-errChan:
		return fmt.Errorf("server error: %w", err)
	case sig := <-sigChan:
		log.Printf("[INFO] Received signal: %v", sig)
	}

	// Graceful shutdown
	log.Printf("[INFO] Initiating graceful shutdown...")
	shutdownTimeout := 30 * time.Second
	if err := srv.Shutdown(shutdownTimeout); err != nil {
		return fmt.Errorf("shutdown error: %w", err)
	}

	log.Printf("[INFO] Server exited cleanly")
	return nil
}

func validateConfig(cfg *config.Config) error {
	// Validate server config
	if cfg.Server.HTTPPort <= 0 || cfg.Server.HTTPPort > 65535 {
		return fmt.Errorf("invalid HTTP port: %d", cfg.Server.HTTPPort)
	}

	if cfg.Server.UDPPort < 0 || cfg.Server.UDPPort > 65535 {
		return fmt.Errorf("invalid UDP port: %d", cfg.Server.UDPPort)
	}

	if cfg.Server.SessionExpirationHours <= 0 {
		return fmt.Errorf("invalid session expiration hours: %d", cfg.Server.SessionExpirationHours)
	}

	// Validate SSL config
	if cfg.Server.UseSSL {
		if cfg.Server.SSLCertFile == "" {
			return fmt.Errorf("SSL enabled but cert file not specified")
		}
		if cfg.Server.SSLKeyFile == "" {
			return fmt.Errorf("SSL enabled but key file not specified")
		}

		// Check if files exist
		if _, err := os.Stat(cfg.Server.SSLCertFile); os.IsNotExist(err) {
			return fmt.Errorf("SSL cert file not found: %s", cfg.Server.SSLCertFile)
		}
		if _, err := os.Stat(cfg.Server.SSLKeyFile); os.IsNotExist(err) {
			return fmt.Errorf("SSL key file not found: %s", cfg.Server.SSLKeyFile)
		}
	}

	// Validate users
	if len(cfg.Users) == 0 {
		return fmt.Errorf("no users defined in configuration")
	}

	// Check HTML directory
	if cfg.Server.HTMLDir != "" {
		if _, err := os.Stat(cfg.Server.HTMLDir); os.IsNotExist(err) {
			log.Printf("[WARN] HTML directory not found: %s", cfg.Server.HTMLDir)
			log.Printf("[WARN] Static file serving will be disabled")
		}
	}

	return nil
}

func printBanner() {
	banner := `
╔═══════════════════════════════════════════╗
║                                           ║
║        Maltrail Server (Go Edition)       ║
║                                           ║
║  Version: %-32s ║
║  Author:  Maltrail Team                   ║
║                                           ║
╚═══════════════════════════════════════════╝
`
	fmt.Printf(banner, version)
	fmt.Println()
}

func printHelp() {
	fmt.Println("Maltrail Server - Network Traffic Analysis Server")
	fmt.Println()
	fmt.Println("Usage:")
	fmt.Printf("  %s [options]\n", os.Args[0])
	fmt.Println()
	fmt.Println("Options:")
	fmt.Println("  -c <file>    Configuration file path (default: configs/maltrail.yaml)")
	fmt.Println("  -v           Show version information")
	fmt.Println("  -h           Show this help message")
	fmt.Println()
	fmt.Println("Examples:")
	fmt.Printf("  %s -c /etc/maltrail/server.yaml\n", os.Args[0])
	fmt.Printf("  %s -v\n", os.Args[0])
	fmt.Println()
	fmt.Println("Environment:")
	fmt.Println("  This server requires a configuration file with the following sections:")
	fmt.Println("  - server: HTTP/HTTPS and UDP settings")
	fmt.Println("  - users: User credentials for web interface")
	fmt.Println("  - trails: Threat intelligence database configuration")
	fmt.Println()
	fmt.Println("Default ports:")
	fmt.Println("  HTTP:  8338")
	fmt.Println("  UDP:   8337")
	fmt.Println()
}
