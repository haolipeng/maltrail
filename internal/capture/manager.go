package capture

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"
)

// Manager manages multiple capture sources
type Manager struct {
	captures []Capture
	packets  chan *PacketInfo
	stopChan chan struct{}
	wg       sync.WaitGroup
	config   Config

	// Aggregated statistics
	totalPacketsReceived  uint64
	totalPacketsDropped   uint64
	totalPacketsIfDropped uint64
}

// NewManager creates a new capture manager
func NewManager(cfg Config) (*Manager, error) {
	if len(cfg.Interfaces) == 0 {
		return nil, fmt.Errorf("no interfaces specified")
	}

	// Set default values
	if cfg.SnapLen == 0 {
		cfg.SnapLen = 65535
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = 100 * 1000000 // 100ms in nanoseconds
	}
	if cfg.BufferSize == 0 {
		cfg.BufferSize = 10485760 // 10MB
	}

	m := &Manager{
		packets:  make(chan *PacketInfo, 10000),
		stopChan: make(chan struct{}),
		config:   cfg,
	}

	// Create capture for each interface
	for _, iface := range cfg.Interfaces {
		var capture Capture
		var err error

		// Check if it's a PCAP file (ends with .pcap or .pcapng)
		if len(iface) > 5 && (iface[len(iface)-5:] == ".pcap" || iface[len(iface)-7:] == ".pcapng") {
			capture, err = NewPCAPFileCapture(iface, cfg)
		} else {
			capture, err = NewInterfaceCapture(iface, cfg)
		}

		if err != nil {
			// Clean up already created captures
			for _, c := range m.captures {
				c.Stop()
			}
			return nil, fmt.Errorf("failed to create capture for %s: %w", iface, err)
		}

		m.captures = append(m.captures, capture)
	}

	return m, nil
}

// Start begins packet capture on all interfaces
func (m *Manager) Start() error {
	// Start all captures
	for i, capture := range m.captures {
		if err := capture.Start(); err != nil {
			// Stop already started captures
			for j := 0; j < i; j++ {
				m.captures[j].Stop()
			}
			return fmt.Errorf("failed to start capture %d: %w", i, err)
		}

		// Start goroutine to aggregate packets from this capture
		m.wg.Add(1)
		go m.aggregatePackets(capture)
	}

	// Start statistics aggregation goroutine
	m.wg.Add(1)
	go m.aggregateStats()

	return nil
}

// Stop stops all packet captures
func (m *Manager) Stop() error {
	// Signal all goroutines to stop
	close(m.stopChan)

	// Stop all captures
	for _, capture := range m.captures {
		capture.Stop()
	}

	// Wait for all goroutines to finish
	m.wg.Wait()

	// Close the aggregated packets channel
	close(m.packets)

	return nil
}

// Packets returns the aggregated packet channel
func (m *Manager) Packets() <-chan *PacketInfo {
	return m.packets
}

// Stats returns aggregated capture statistics
func (m *Manager) Stats() CaptureStats {
	return CaptureStats{
		PacketsReceived:  atomic.LoadUint64(&m.totalPacketsReceived),
		PacketsDropped:   atomic.LoadUint64(&m.totalPacketsDropped),
		PacketsIfDropped: atomic.LoadUint64(&m.totalPacketsIfDropped),
		Interface:        fmt.Sprintf("%d interfaces", len(m.captures)),
	}
}

// GetInterfaceStats returns statistics for all interfaces
func (m *Manager) GetInterfaceStats() []CaptureStats {
	stats := make([]CaptureStats, len(m.captures))
	for i, capture := range m.captures {
		stats[i] = capture.Stats()
	}
	return stats
}

// aggregatePackets aggregates packets from a single capture source
func (m *Manager) aggregatePackets(capture Capture) {
	defer m.wg.Done()

	for {
		select {
		case <-m.stopChan:
			return

		case pkt, ok := <-capture.Packets():
			if !ok {
				// Capture stopped
				return
			}

			// Forward packet to aggregated channel
			select {
			case m.packets <- pkt:
				// Packet forwarded successfully
			case <-m.stopChan:
				return
			}
		}
	}
}

// aggregateStats periodically aggregates statistics from all captures
func (m *Manager) aggregateStats() {
	defer m.wg.Done()

	ticker := time.NewTicker(1 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-m.stopChan:
			return

		case <-ticker.C:
			var totalReceived, totalDropped, totalIfDropped uint64

			for _, capture := range m.captures {
				stats := capture.Stats()
				totalReceived += stats.PacketsReceived
				totalDropped += stats.PacketsDropped
				totalIfDropped += stats.PacketsIfDropped
			}

			atomic.StoreUint64(&m.totalPacketsReceived, totalReceived)
			atomic.StoreUint64(&m.totalPacketsDropped, totalDropped)
			atomic.StoreUint64(&m.totalPacketsIfDropped, totalIfDropped)
		}
	}
}
