package detection

import (
	"sync"
	"time"

	"maltrail/internal/capture"
	"maltrail/internal/config"
	"maltrail/internal/event"
)

// HeuristicEngine performs heuristic-based detection
type HeuristicEngine struct {
	config *config.SensorConfig

	// Detection modules
	portScanDetector   *PortScanDetector
	dnsExhaustDetector *DNSExhaustionDetector
	dgaDetector        *DGADetector

	// Cleanup ticker
	stopChan chan struct{}
	wg       sync.WaitGroup
}

// NewHeuristicEngine creates a new heuristic engine
func NewHeuristicEngine(cfg *config.SensorConfig) *HeuristicEngine {
	h := &HeuristicEngine{
		config:             cfg,
		portScanDetector:   NewPortScanDetector(),
		dnsExhaustDetector: NewDNSExhaustionDetector(),
		dgaDetector:        NewDGADetector(),
		stopChan:           make(chan struct{}),
	}

	// Start periodic cleanup
	h.wg.Add(1)
	go h.periodicCleanup()

	return h
}

// Detect performs heuristic detection on a packet
func (h *HeuristicEngine) Detect(pkt *capture.PacketInfo) []*event.Event {
	var events []*event.Event

	// 1. Port scan detection
	if evt := h.portScanDetector.Detect(pkt, h.config.SensorName); evt != nil {
		events = append(events, evt)
	}

	// 2. DNS exhaustion detection
	if pkt.DNS != nil && pkt.DNS.Query != "" {
		if evt := h.dnsExhaustDetector.Detect(pkt, h.config.SensorName); evt != nil {
			events = append(events, evt)
		}

		// 3. DGA domain detection
		if evt := h.dgaDetector.Detect(pkt, h.config.SensorName); evt != nil {
			events = append(events, evt)
		}
	}

	return events
}

// Close stops the heuristic engine
func (h *HeuristicEngine) Close() error {
	close(h.stopChan)
	h.wg.Wait()
	return nil
}

// periodicCleanup periodically cleans up old state
func (h *HeuristicEngine) periodicCleanup() {
	defer h.wg.Done()

	ticker := time.NewTicker(5 * time.Minute)
	defer ticker.Stop()

	for {
		select {
		case <-h.stopChan:
			return
		case <-ticker.C:
			h.portScanDetector.Cleanup()
			h.dnsExhaustDetector.Cleanup()
		}
	}
}
