package detection

import (
	"fmt"
	"net"
	"testing"
	"time"

	"maltrail/internal/capture"
	"maltrail/internal/config"
	"maltrail/internal/event"
	"maltrail/internal/trails"
)

func TestNewDetector(t *testing.T) {
	db := trails.NewTrailsDB()
	cfg := &config.SensorConfig{
		SensorName:    "test-sensor",
		UseHeuristics: true,
	}

	detector := New(db, cfg)

	if detector == nil {
		t.Fatal("Expected non-nil detector")
	}

	if detector.heuristics == nil {
		t.Error("Expected heuristics to be enabled")
	}
}

func TestDetectorWithoutHeuristics(t *testing.T) {
	db := trails.NewTrailsDB()
	cfg := &config.SensorConfig{
		SensorName:    "test-sensor",
		UseHeuristics: false,
	}

	detector := New(db, cfg)

	if detector.heuristics != nil {
		t.Error("Expected heuristics to be disabled")
	}
}

func TestTrailDetection(t *testing.T) {
	db := trails.NewTrailsDB()

	// Add a test trail
	db.Add(&trails.Trail{
		Value: "192.0.2.1",
		Type:  trails.TrailTypeIP,
		Info:  "Test malicious IP",
	})

	cfg := &config.SensorConfig{
		SensorName:    "test-sensor",
		UseHeuristics: false,
	}

	detector := New(db, cfg)

	// Create a packet matching the trail
	pkt := &capture.PacketInfo{
		Timestamp: time.Now(),
		SrcIP:     net.ParseIP("192.0.2.1"),
		DstIP:     net.ParseIP("10.0.0.1"),
		Protocol:  event.ProtocolTCP,
	}

	events := detector.Detect(pkt)

	if len(events) == 0 {
		t.Fatal("Expected at least one event")
	}

	evt := events[0]
	if evt.Type != event.EventTypeTrail {
		t.Errorf("Expected trail event, got %s", evt.Type)
	}

	if evt.TrailValue != "192.0.2.1" {
		t.Errorf("Expected trail value '192.0.2.1', got %s", evt.TrailValue)
	}
}

func TestDomainMatching(t *testing.T) {
	db := trails.NewTrailsDB()

	// Add a domain trail
	db.Add(&trails.Trail{
		Value: "malware.com",
		Type:  trails.TrailTypeDomain,
		Info:  "Malware domain",
	})

	cfg := &config.SensorConfig{SensorName: "test"}

	detector := New(db, cfg)

	// Test exact match
	trail, matchedValue, found := detector.checkDomain("malware.com")
	if !found {
		t.Error("Expected to find exact domain match")
	}
	if matchedValue != "malware.com" {
		t.Errorf("Expected matched value 'malware.com', got %s", matchedValue)
	}

	// Test subdomain matching
	trail, matchedValue, found = detector.checkDomain("www.malware.com")
	if !found {
		t.Error("Expected subdomain to match parent domain")
	}
	if matchedValue != "malware.com" {
		t.Errorf("Expected matched value 'malware.com', got %s", matchedValue)
	}
	if trail.Value != "malware.com" {
		t.Errorf("Expected trail value 'malware.com', got %s", trail.Value)
	}
}

func TestPortScanDetection(t *testing.T) {
	detector := NewPortScanDetector()

	srcIP := net.ParseIP("192.168.1.100")
	sensorName := "test-sensor"

	// Simulate scanning multiple ports
	for port := uint16(1); port <= 15; port++ {
		pkt := &capture.PacketInfo{
			Timestamp: time.Now(),
			SrcIP:     srcIP,
			DstIP:     net.ParseIP("10.0.0.1"),
			SrcPort:   54321,
			DstPort:   port,
			Protocol:  event.ProtocolTCP,
			TCP: &capture.TCPInfo{
				Flags: 0x02, // SYN flag
			},
		}

		evt := detector.Detect(pkt, sensorName)

		// Should trigger on 10th port
		if port == 10 && evt == nil {
			t.Error("Expected port scan event on 10th port")
		}

		if evt != nil {
			if evt.HeuristicType != "port_scan" {
				t.Errorf("Expected heuristic type 'port_scan', got %s", evt.HeuristicType)
			}
			break // Only expect one event
		}
	}
}

func TestDNSExhaustionDetection(t *testing.T) {
	detector := NewDNSExhaustionDetector()

	srcIP := net.ParseIP("192.168.1.100")
	sensorName := "test-sensor"

	// Simulate querying many subdomains
	for i := 0; i < 110; i++ {
		query := fmt.Sprintf("sub%d.example.com", i)

		pkt := &capture.PacketInfo{
			Timestamp: time.Now(),
			SrcIP:     srcIP,
			DstIP:     net.ParseIP("8.8.8.8"),
			Protocol:  event.ProtocolDNS,
			DNS: &capture.DNSInfo{
				Query: query,
			},
		}

		evt := detector.Detect(pkt, sensorName)

		// Should trigger on 100th subdomain
		if i == 100 && evt == nil {
			t.Error("Expected DNS exhaustion event on 100th subdomain")
		}

		if evt != nil {
			if evt.HeuristicType != "dns_exhaustion" {
				t.Errorf("Expected heuristic type 'dns_exhaustion', got %s", evt.HeuristicType)
			}
			break
		}
	}
}

func TestDGADetection(t *testing.T) {
	detector := NewDGADetector()

	tests := []struct {
		query     string
		shouldDetect bool
	}{
		{"abc123xyz456qwe.example.com", true},  // High entropy with digits
		{"www.google.com", false},               // Normal domain
		{"xk7jvh3sdj9kfh2sjd.example.com", true}, // Random with many digits
		{"mail.example.com", false},             // Normal subdomain
	}

	for _, tt := range tests {
		pkt := &capture.PacketInfo{
			Timestamp: time.Now(),
			SrcIP:     net.ParseIP("192.168.1.100"),
			DstIP:     net.ParseIP("8.8.8.8"),
			Protocol:  event.ProtocolDNS,
			DNS: &capture.DNSInfo{
				Query: tt.query,
			},
		}

		evt := detector.Detect(pkt, "test-sensor")

		if tt.shouldDetect && evt == nil {
			t.Errorf("Expected DGA detection for %s", tt.query)
		}

		if !tt.shouldDetect && evt != nil {
			t.Errorf("Did not expect DGA detection for %s", tt.query)
		}
	}
}

func TestEntropyCalculation(t *testing.T) {
	tests := []struct {
		input    string
		minEntropy float64
	}{
		{"aaaaaa", 0},    // Low entropy
		{"abcdef", 2.5},  // Higher entropy
		{"a1b2c3", 2.5},  // Mixed characters
	}

	for _, tt := range tests {
		entropy := calculateEntropy(tt.input)

		if entropy < tt.minEntropy {
			t.Errorf("Entropy for %s = %f, expected >= %f", tt.input, entropy, tt.minEntropy)
		}
	}
}
