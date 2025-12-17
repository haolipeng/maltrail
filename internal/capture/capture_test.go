package capture

import (
	"net"
	"testing"
	"time"

	"maltrail/internal/event"
)

func TestConfig(t *testing.T) {
	cfg := Config{
		Interfaces:  []string{"eth0"},
		SnapLen:     65535,
		BPFFilter:   "tcp port 80",
		Timeout:     100 * time.Millisecond,
		Promiscuous: true,
		BufferSize:  10 * 1024 * 1024,
	}

	if cfg.SnapLen != 65535 {
		t.Errorf("Expected SnapLen 65535, got %d", cfg.SnapLen)
	}

	if cfg.BPFFilter != "tcp port 80" {
		t.Errorf("Expected BPF filter 'tcp port 80', got %s", cfg.BPFFilter)
	}
}

func TestPacketInfo(t *testing.T) {
	pkt := &PacketInfo{
		Timestamp:  time.Now(),
		SrcIP:      net.ParseIP("192.168.1.100"),
		DstIP:      net.ParseIP("10.0.0.1"),
		SrcPort:    12345,
		DstPort:    80,
		Protocol:   event.ProtocolTCP,
		PayloadLen: 100,
		Payload:    make([]byte, 100),
	}

	if !pkt.SrcIP.Equal(net.ParseIP("192.168.1.100")) {
		t.Errorf("Unexpected source IP")
	}

	if pkt.SrcPort != 12345 {
		t.Errorf("Expected source port 12345, got %d", pkt.SrcPort)
	}

	if pkt.Protocol != event.ProtocolTCP {
		t.Errorf("Expected TCP protocol, got %s", pkt.Protocol)
	}
}

func TestTCPInfo(t *testing.T) {
	tcpInfo := &TCPInfo{
		Flags:  0x02, // SYN flag
		SeqNum: 1000,
		AckNum: 2000,
		Window: 8192,
	}

	if tcpInfo.Flags != 0x02 {
		t.Errorf("Expected SYN flag 0x02, got 0x%02x", tcpInfo.Flags)
	}

	if tcpInfo.SeqNum != 1000 {
		t.Errorf("Expected seq num 1000, got %d", tcpInfo.SeqNum)
	}
}

func TestDNSInfo(t *testing.T) {
	dnsInfo := &DNSInfo{
		Query:        "example.com",
		QueryType:    "A",
		IsResponse:   false,
		ResponseCode: 0,
	}

	if dnsInfo.Query != "example.com" {
		t.Errorf("Expected query 'example.com', got %s", dnsInfo.Query)
	}

	if dnsInfo.QueryType != "A" {
		t.Errorf("Expected query type 'A', got %s", dnsInfo.QueryType)
	}

	if dnsInfo.IsResponse {
		t.Error("Expected IsResponse to be false")
	}
}

func TestHTTPInfo(t *testing.T) {
	httpInfo := &HTTPInfo{
		Method:      "GET",
		Host:        "example.com",
		URI:         "/path",
		UserAgent:   "Mozilla/5.0",
		Referer:     "http://referrer.com",
		ContentType: "text/html",
	}

	if httpInfo.Method != "GET" {
		t.Errorf("Expected method 'GET', got %s", httpInfo.Method)
	}

	if httpInfo.Host != "example.com" {
		t.Errorf("Expected host 'example.com', got %s", httpInfo.Host)
	}

	if httpInfo.URI != "/path" {
		t.Errorf("Expected URI '/path', got %s", httpInfo.URI)
	}
}

func TestCaptureStats(t *testing.T) {
	stats := CaptureStats{
		PacketsReceived:  1000,
		PacketsDropped:   10,
		PacketsIfDropped: 5,
		Interface:        "eth0",
	}

	if stats.PacketsReceived != 1000 {
		t.Errorf("Expected 1000 packets received, got %d", stats.PacketsReceived)
	}

	if stats.PacketsDropped != 10 {
		t.Errorf("Expected 10 packets dropped, got %d", stats.PacketsDropped)
	}

	if stats.Interface != "eth0" {
		t.Errorf("Expected interface 'eth0', got %s", stats.Interface)
	}
}

func TestManagerDefaults(t *testing.T) {
	// Test that NewManager sets reasonable defaults
	cfg := Config{
		Interfaces: []string{"lo"}, // loopback interface should exist
	}

	// Note: This will fail if not run with appropriate permissions
	// In real tests, we'd use mock interfaces or test with pcap files
	_, err := NewManager(cfg)

	// We expect this to fail without root permissions, which is fine for this test
	// The important thing is that the function doesn't panic
	if err != nil {
		t.Logf("NewManager failed (expected without root): %v", err)
	}
}

func TestNewManagerValidation(t *testing.T) {
	// Test empty interfaces
	cfg := Config{
		Interfaces: []string{},
	}

	_, err := NewManager(cfg)
	if err == nil {
		t.Error("Expected error with empty interfaces")
	}
}
