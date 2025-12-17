package detection

import (
	"fmt"
	"sync"
	"time"

	"maltrail/internal/capture"
	"maltrail/internal/event"
)

const (
	// DefaultPortScanThreshold is the default number of ports before flagging as scan
	DefaultPortScanThreshold = 10

	// DefaultPortScanWindow is the default time window for port scan detection
	DefaultPortScanWindow = 10 * time.Second
)

// PortScanDetector detects port scanning activity
type PortScanDetector struct {
	mu        sync.RWMutex
	threshold int
	window    time.Duration

	// scanRecords tracks port scanning by source IP
	// key: source IP, value: scan record
	scanRecords map[string]*ScanRecord
}

// ScanRecord tracks ports scanned by a source
type ScanRecord struct {
	firstSeen  time.Time
	lastSeen   time.Time
	scannedPorts map[uint16]bool // Set of scanned ports
	alerted    bool              // Whether alert has been sent
}

// NewPortScanDetector creates a new port scan detector
func NewPortScanDetector() *PortScanDetector {
	return &PortScanDetector{
		threshold:   DefaultPortScanThreshold,
		window:      DefaultPortScanWindow,
		scanRecords: make(map[string]*ScanRecord),
	}
}

// Detect checks for port scanning activity
func (p *PortScanDetector) Detect(pkt *capture.PacketInfo, sensorName string) *event.Event {
	// Only detect TCP SYN packets (connection attempts)
	if pkt.Protocol != event.ProtocolTCP {
		return nil
	}

	// Check if this is a SYN packet
	if pkt.TCP == nil || (pkt.TCP.Flags&0x02) == 0 {
		return nil
	}

	srcIP := pkt.SrcIP.String()
	dstPort := pkt.DstPort

	p.mu.Lock()
	defer p.mu.Unlock()

	// Get or create scan record
	record, exists := p.scanRecords[srcIP]
	if !exists {
		record = &ScanRecord{
			firstSeen:    time.Now(),
			lastSeen:     time.Now(),
			scannedPorts: make(map[uint16]bool),
			alerted:      false,
		}
		p.scanRecords[srcIP] = record
	}

	// Update record
	record.lastSeen = time.Now()
	record.scannedPorts[dstPort] = true

	// Check if we should trigger an alert
	if !record.alerted && len(record.scannedPorts) >= p.threshold {
		// Check if within time window
		if record.lastSeen.Sub(record.firstSeen) <= p.window {
			record.alerted = true

			// Create event
			evt := event.NewEvent(event.EventTypeHeuristic, event.SeverityMedium, sensorName)
			evt.SourceIP = pkt.SrcIP
			evt.DestIP = pkt.DstIP
			evt.Protocol = pkt.Protocol
			evt.HeuristicType = "port_scan"
			evt.HeuristicReason = fmt.Sprintf("Scanned %d ports in %v",
				len(record.scannedPorts),
				record.lastSeen.Sub(record.firstSeen).Round(time.Second))
			evt.PacketCount = len(record.scannedPorts)

			return evt
		}
	}

	return nil
}

// Cleanup removes old scan records
func (p *PortScanDetector) Cleanup() {
	p.mu.Lock()
	defer p.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-5 * time.Minute)

	for srcIP, record := range p.scanRecords {
		if record.lastSeen.Before(cutoff) {
			delete(p.scanRecords, srcIP)
		}
	}
}
