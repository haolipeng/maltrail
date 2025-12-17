// Package capture provides network packet capture functionality.
package capture

import (
	"net"
	"time"

	"maltrail/internal/event"
)

// PacketInfo represents captured packet information
type PacketInfo struct {
	// Timestamp is when the packet was captured
	Timestamp time.Time

	// SrcIP is the source IP address
	SrcIP net.IP

	// DstIP is the destination IP address
	DstIP net.IP

	// SrcPort is the source port number
	SrcPort uint16

	// DstPort is the destination port number
	DstPort uint16

	// Protocol is the network protocol
	Protocol event.Protocol

	// PayloadLen is the length of the payload
	PayloadLen int

	// Payload is the packet payload data
	Payload []byte

	// Protocol-specific fields (filled by processor)
	TCP  *TCPInfo
	UDP  *UDPInfo
	DNS  *DNSInfo
	HTTP *HTTPInfo
}

// TCPInfo contains TCP-specific information
type TCPInfo struct {
	// Flags are the TCP flags (SYN, ACK, etc.)
	Flags uint8

	// SeqNum is the sequence number
	SeqNum uint32

	// AckNum is the acknowledgment number
	AckNum uint32

	// Window is the window size
	Window uint16
}

// UDPInfo contains UDP-specific information
type UDPInfo struct {
	// Length is the UDP packet length
	Length uint16
}

// DNSInfo contains DNS-specific information
type DNSInfo struct {
	// Query is the DNS query name
	Query string

	// QueryType is the DNS query type (A, AAAA, CNAME, etc.)
	QueryType string

	// IsResponse indicates if this is a DNS response
	IsResponse bool

	// ResponseCode is the DNS response code
	ResponseCode uint8
}

// HTTPInfo contains HTTP-specific information
type HTTPInfo struct {
	// Method is the HTTP method (GET, POST, etc.)
	Method string

	// Host is the HTTP Host header value
	Host string

	// URI is the request URI
	URI string

	// UserAgent is the User-Agent header value
	UserAgent string

	// Referer is the Referer header value
	Referer string

	// ContentType is the Content-Type header value
	ContentType string
}

// Capture is the interface for packet capture sources
type Capture interface {
	// Start begins packet capture
	Start() error

	// Stop stops packet capture
	Stop() error

	// Packets returns a channel of captured packets
	Packets() <-chan *PacketInfo

	// Stats returns capture statistics
	Stats() CaptureStats
}

// CaptureStats holds packet capture statistics
type CaptureStats struct {
	// PacketsReceived is the number of packets received
	PacketsReceived uint64

	// PacketsDropped is the number of packets dropped
	PacketsDropped uint64

	// PacketsIfDropped is the number of packets dropped by the interface
	PacketsIfDropped uint64

	// Interface is the network interface name
	Interface string
}

// Config holds configuration for packet capture
type Config struct {
	// Interfaces is the list of network interfaces to monitor
	Interfaces []string

	// SnapLen is the maximum bytes to capture per packet
	SnapLen int

	// BPFFilter is the BPF filter expression
	BPFFilter string

	// Timeout is the packet capture timeout
	Timeout time.Duration

	// Promiscuous enables promiscuous mode
	Promiscuous bool

	// BufferSize is the capture buffer size
	BufferSize int
}
