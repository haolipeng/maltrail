package capture

import (
	"fmt"
	"sync"
	"sync/atomic"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"
	"github.com/google/gopacket/pcap"

	"maltrail/internal/event"
)

// InterfaceCapture captures packets from a single network interface
type InterfaceCapture struct {
	iface      string
	handle     *pcap.Handle
	packets    chan *PacketInfo
	stopChan   chan struct{}
	doneChan   chan struct{}
	wg         sync.WaitGroup

	// Statistics (atomic counters)
	packetsReceived  uint64
	packetsDropped   uint64
	packetsIfDropped uint64

	config Config
}

// NewInterfaceCapture creates a new interface capture
func NewInterfaceCapture(iface string, cfg Config) (*InterfaceCapture, error) {
	ic := &InterfaceCapture{
		iface:    iface,
		packets:  make(chan *PacketInfo, 10000),
		stopChan: make(chan struct{}),
		doneChan: make(chan struct{}),
		config:   cfg,
	}

	return ic, nil
}

// NewPCAPFileCapture creates a capture from a PCAP file
func NewPCAPFileCapture(filename string, cfg Config) (*InterfaceCapture, error) {
	handle, err := pcap.OpenOffline(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to open pcap file: %w", err)
	}

	ic := &InterfaceCapture{
		iface:    filename,
		handle:   handle,
		packets:  make(chan *PacketInfo, 10000),
		stopChan: make(chan struct{}),
		doneChan: make(chan struct{}),
		config:   cfg,
	}

	// Set BPF filter if provided
	if cfg.BPFFilter != "" {
		if err := handle.SetBPFFilter(cfg.BPFFilter); err != nil {
			handle.Close()
			return nil, fmt.Errorf("failed to set BPF filter: %w", err)
		}
	}

	return ic, nil
}

// Start begins packet capture
func (ic *InterfaceCapture) Start() error {
	// If handle is nil, open live capture
	if ic.handle == nil {
		handle, err := pcap.OpenLive(
			ic.iface,
			int32(ic.config.SnapLen),
			ic.config.Promiscuous,
			ic.config.Timeout,
		)
		if err != nil {
			return fmt.Errorf("failed to open interface %s: %w", ic.iface, err)
		}

		// Set BPF filter if provided
		if ic.config.BPFFilter != "" {
			if err := handle.SetBPFFilter(ic.config.BPFFilter); err != nil {
				handle.Close()
				return fmt.Errorf("failed to set BPF filter: %w", err)
			}
		}

		ic.handle = handle
	}

	// Start capture goroutine
	ic.wg.Add(1)
	go ic.captureLoop()

	return nil
}

// Stop stops packet capture
func (ic *InterfaceCapture) Stop() error {
	close(ic.stopChan)
	ic.wg.Wait()
	close(ic.packets)

	if ic.handle != nil {
		ic.handle.Close()
	}

	return nil
}

// Packets returns the packet channel
func (ic *InterfaceCapture) Packets() <-chan *PacketInfo {
	return ic.packets
}

// Stats returns capture statistics
func (ic *InterfaceCapture) Stats() CaptureStats {
	stats := CaptureStats{
		PacketsReceived:  atomic.LoadUint64(&ic.packetsReceived),
		PacketsDropped:   atomic.LoadUint64(&ic.packetsDropped),
		PacketsIfDropped: atomic.LoadUint64(&ic.packetsIfDropped),
		Interface:        ic.iface,
	}

	// Get pcap stats if available
	if ic.handle != nil {
		pcapStats, err := ic.handle.Stats()
		if err == nil {
			stats.PacketsIfDropped = uint64(pcapStats.PacketsIfDropped)
		}
	}

	return stats
}

// captureLoop is the main packet capture loop
func (ic *InterfaceCapture) captureLoop() {
	defer ic.wg.Done()
	defer close(ic.doneChan)

	packetSource := gopacket.NewPacketSource(ic.handle, ic.handle.LinkType())
	packets := packetSource.Packets()

	for {
		select {
		case <-ic.stopChan:
			return

		case packet, ok := <-packets:
			if !ok {
				// Channel closed (EOF for pcap files)
				return
			}

			atomic.AddUint64(&ic.packetsReceived, 1)

			// Extract basic packet information
			pktInfo := ic.extractPacketInfo(packet)
			if pktInfo == nil {
				continue
			}

			// Non-blocking send to avoid blocking capture
			select {
			case ic.packets <- pktInfo:
				// Packet sent successfully
			default:
				// Channel full, drop packet
				atomic.AddUint64(&ic.packetsDropped, 1)
			}
		}
	}
}

// extractPacketInfo extracts basic information from a packet
func (ic *InterfaceCapture) extractPacketInfo(packet gopacket.Packet) *PacketInfo {
	pktInfo := &PacketInfo{
		Timestamp: packet.Metadata().Timestamp,
	}

	// Extract network layer
	networkLayer := packet.NetworkLayer()
	if networkLayer == nil {
		return nil
	}

	switch layer := networkLayer.(type) {
	case *layers.IPv4:
		pktInfo.SrcIP = layer.SrcIP
		pktInfo.DstIP = layer.DstIP
		pktInfo.Protocol = mapProtocol(layer.Protocol)

	case *layers.IPv6:
		pktInfo.SrcIP = layer.SrcIP
		pktInfo.DstIP = layer.DstIP
		pktInfo.Protocol = mapProtocol(layer.NextHeader)

	default:
		return nil
	}

	// Extract transport layer ports
	transportLayer := packet.TransportLayer()
	if transportLayer != nil {
		switch layer := transportLayer.(type) {
		case *layers.TCP:
			pktInfo.SrcPort = uint16(layer.SrcPort)
			pktInfo.DstPort = uint16(layer.DstPort)
			pktInfo.Protocol = event.ProtocolTCP

			// Store basic TCP info
			var flags uint8
			if layer.SYN {
				flags |= 0x02
			}
			if layer.ACK {
				flags |= 0x10
			}
			if layer.FIN {
				flags |= 0x01
			}
			if layer.RST {
				flags |= 0x04
			}
			if layer.PSH {
				flags |= 0x08
			}

			pktInfo.TCP = &TCPInfo{
				Flags:  flags,
				SeqNum: layer.Seq,
				AckNum: layer.Ack,
				Window: layer.Window,
			}

		case *layers.UDP:
			pktInfo.SrcPort = uint16(layer.SrcPort)
			pktInfo.DstPort = uint16(layer.DstPort)
			pktInfo.Protocol = event.ProtocolUDP

			pktInfo.UDP = &UDPInfo{
				Length: layer.Length,
			}
		}
	}

	// Extract application layer payload
	appLayer := packet.ApplicationLayer()
	if appLayer != nil {
		payload := appLayer.Payload()
		pktInfo.Payload = make([]byte, len(payload))
		copy(pktInfo.Payload, payload)
		pktInfo.PayloadLen = len(payload)
	}

	return pktInfo
}

// mapProtocol maps IP protocol numbers to event.Protocol
func mapProtocol(proto layers.IPProtocol) event.Protocol {
	switch proto {
	case layers.IPProtocolTCP:
		return event.ProtocolTCP
	case layers.IPProtocolUDP:
		return event.ProtocolUDP
	case layers.IPProtocolICMPv4, layers.IPProtocolICMPv6:
		return event.ProtocolICMP
	default:
		return event.ProtocolUnknown
	}
}
