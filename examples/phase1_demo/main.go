// Package main demonstrates the usage of Phase 1 modules:
// config, trails, event, and logger
package main

import (
	"fmt"
	"log"
	"net"
	"os"

	"maltrail/internal/config"
	"maltrail/internal/event"
	"maltrail/internal/logger"
	"maltrail/internal/trails"
)

func main() {
	fmt.Println("=== Maltrail Phase 1 Demo ===\n")

	// 1. Load Configuration
	fmt.Println("1. Loading configuration...")
	cfg, err := config.Load("configs/maltrail.yaml")
	if err != nil {
		log.Printf("Warning: Failed to load config, using defaults: %v", err)
		cfg = config.DefaultConfig()
	}
	fmt.Printf("   ✓ Config loaded successfully\n")
	fmt.Printf("   - Sensor name: %s\n", cfg.Sensor.SensorName)
	fmt.Printf("   - Worker count: %d\n", cfg.Sensor.WorkerCount)
	fmt.Printf("   - Log directory: %s\n\n", cfg.Logging.LogDir)

	// 2. Initialize TrailsDB
	fmt.Println("2. Initializing TrailsDB...")
	db := trails.NewTrailsDB()

	// Add some sample trails
	sampleTrails := []trails.Trail{
		{
			Value:     "192.0.2.1",
			Type:      trails.TrailTypeIP,
			Info:      "Known malicious IP address",
			Reference: "https://example.com/threat-intel",
			FeedNames: []string{"sample-feed", "test-feed"},
		},
		{
			Value:     "malware.example.com",
			Type:      trails.TrailTypeDomain,
			Info:      "Malware distribution domain",
			Reference: "https://example.com/threat-intel",
			FeedNames: []string{"sample-feed"},
		},
		{
			Value:     "http://evil.example.com/payload",
			Type:      trails.TrailTypeURL,
			Info:      "Malicious payload URL",
			Reference: "https://example.com/threat-intel",
			FeedNames: []string{"test-feed"},
		},
	}

	for i := range sampleTrails {
		db.Add(&sampleTrails[i])
	}

	stats := db.Statistics()
	fmt.Printf("   ✓ TrailsDB initialized\n")
	fmt.Printf("   - Total trails: %d\n", stats.TotalTrails)
	fmt.Printf("   - IP trails: %d\n", stats.IPTrails)
	fmt.Printf("   - Domain trails: %d\n", stats.DomainTrails)
	fmt.Printf("   - URL trails: %d\n\n", stats.URLTrails)

	// 3. Initialize Loggers
	fmt.Println("3. Initializing loggers...")

	// Create temporary log directory for demo
	demoLogDir := "./demo-logs"
	os.MkdirAll(demoLogDir, 0755)
	defer os.RemoveAll(demoLogDir) // Cleanup after demo

	// File logger
	fileLogger, err := logger.NewFileLogger(logger.FileLoggerConfig{
		LogDir:     demoLogDir,
		Format:     "json",
		BufferSize: 4096,
	})
	if err != nil {
		log.Fatalf("Failed to create file logger: %v", err)
	}
	defer fileLogger.Close()

	// Console logger
	consoleLogger := logger.NewConsoleLogger(logger.ConsoleLoggerConfig{
		Writer: os.Stdout,
		Format: "text",
		Color:  true,
	})

	// Multi-logger combining both
	multiLogger := logger.NewMultiLogger(fileLogger, consoleLogger)

	fmt.Printf("   ✓ Loggers initialized\n")
	fmt.Printf("   - File logger: %s\n", fileLogger.GetCurrentLogFile())
	fmt.Printf("   - Console logger: enabled with colors\n\n")

	// 4. Create and log events
	fmt.Println("4. Creating and logging sample events...\n")

	// Event 1: Trail match event
	evt1 := event.NewEvent(event.EventTypeTrail, event.SeverityHigh, cfg.Sensor.SensorName)
	evt1.SourceIP = net.ParseIP("192.0.2.1")
	evt1.DestIP = net.ParseIP("10.0.1.100")
	evt1.SourcePort = 54321
	evt1.DestPort = 80
	evt1.Protocol = event.ProtocolHTTP
	evt1.TrailValue = "192.0.2.1"
	evt1.TrailType = "ip"
	evt1.TrailInfo = "Known malicious IP address"
	evt1.TrailReference = "https://example.com/threat-intel"
	evt1.HTTPHost = "malware.example.com"
	evt1.HTTPURI = "/download/payload.exe"
	evt1.HTTPMethod = "GET"

	fmt.Println("   Event 1 (Trail Match):")
	multiLogger.Log(evt1)

	// Event 2: Heuristic detection event
	evt2 := event.NewEvent(event.EventTypeHeuristic, event.SeverityMedium, cfg.Sensor.SensorName)
	evt2.SourceIP = net.ParseIP("10.0.1.50")
	evt2.DestIP = net.ParseIP("10.0.1.1")
	evt2.SourcePort = 12345
	evt2.Protocol = event.ProtocolTCP
	evt2.HeuristicType = "port_scan"
	evt2.HeuristicReason = "Scanned 100 ports in 10 seconds"
	evt2.PacketCount = 100

	fmt.Println("\n   Event 2 (Heuristic Detection):")
	multiLogger.Log(evt2)

	// Event 3: DNS-based threat
	evt3 := event.NewEvent(event.EventTypeTrail, event.SeverityCritical, cfg.Sensor.SensorName)
	evt3.SourceIP = net.ParseIP("10.0.1.25")
	evt3.DestIP = net.ParseIP("8.8.8.8")
	evt3.SourcePort = 58123
	evt3.DestPort = 53
	evt3.Protocol = event.ProtocolDNS
	evt3.TrailValue = "malware.example.com"
	evt3.TrailType = "domain"
	evt3.TrailInfo = "Malware distribution domain"
	evt3.DNSQuery = "malware.example.com"
	evt3.DNSQueryType = "A"

	fmt.Println("\n   Event 3 (DNS Threat):")
	multiLogger.Log(evt3)

	// Flush logs
	multiLogger.Flush()

	fmt.Println("\n5. Demonstrating trail queries...")

	// Query for specific trail
	if trail, found := db.Get("192.0.2.1"); found {
		fmt.Printf("   ✓ Found trail: %s\n", trail.Value)
		fmt.Printf("     - Type: %s\n", trail.Type.String())
		fmt.Printf("     - Info: %s\n", trail.Info)
		fmt.Printf("     - Feeds: %v\n", trail.FeedNames)
	}

	// Get all IP trails
	ipTrails := db.GetByType(trails.TrailTypeIP)
	fmt.Printf("\n   Total IP trails: %d\n", len(ipTrails))

	// 6. Demonstrate saving/loading trails
	fmt.Println("\n6. Saving trails to file...")
	trailsFile := demoLogDir + "/trails.csv"
	if err := db.SaveToFile(trailsFile); err != nil {
		log.Printf("   Error saving trails: %v", err)
	} else {
		fmt.Printf("   ✓ Trails saved to: %s\n", trailsFile)
	}

	// Load trails into new database
	newDB := trails.NewTrailsDB()
	if err := newDB.LoadFromFile(trailsFile); err != nil {
		log.Printf("   Error loading trails: %v", err)
	} else {
		fmt.Printf("   ✓ Trails loaded successfully\n")
		fmt.Printf("   - Loaded %d trails\n", newDB.Count())
	}

	fmt.Println("\n=== Demo completed successfully! ===")
	fmt.Printf("\nCheck the logs in: %s\n", demoLogDir)
}
