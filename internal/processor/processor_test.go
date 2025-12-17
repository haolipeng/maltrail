package processor

import (
	"net"
	"testing"
	"time"

	"maltrail/internal/capture"
	"maltrail/internal/event"
)

func TestNewProcessor(t *testing.T) {
	cfg := Config{
		WorkerCount:        4,
		PacketsChannelSize: 1000,
		EventsChannelSize:  100,
	}

	proc := New(cfg)

	if proc == nil {
		t.Fatal("Expected non-nil processor")
	}

	if proc.workerCount != 4 {
		t.Errorf("Expected 4 workers, got %d", proc.workerCount)
	}
}

func TestProcessorDefaults(t *testing.T) {
	proc := New(Config{})

	if proc.workerCount == 0 {
		t.Error("Expected default worker count to be set")
	}

	if cap(proc.packetsChan) == 0 {
		t.Error("Expected packets channel to be buffered")
	}

	if cap(proc.eventsChan) == 0 {
		t.Error("Expected events channel to be buffered")
	}
}

func TestProcessorStartStop(t *testing.T) {
	proc := New(Config{WorkerCount: 2})

	err := proc.Start()
	if err != nil {
		t.Fatalf("Failed to start processor: %v", err)
	}

	// Give workers time to start
	time.Sleep(10 * time.Millisecond)

	err = proc.Stop()
	if err != nil {
		t.Fatalf("Failed to stop processor: %v", err)
	}
}

func TestProcessorStats(t *testing.T) {
	proc := New(Config{})

	stats := proc.Stats()

	if stats.PacketsProcessed != 0 {
		t.Errorf("Expected 0 packets processed, got %d", stats.PacketsProcessed)
	}

	if stats.EventsGenerated != 0 {
		t.Errorf("Expected 0 events generated, got %d", stats.EventsGenerated)
	}
}

func TestProcessorWithDetection(t *testing.T) {
	proc := New(Config{
		WorkerCount:        1,
		PacketsChannelSize: 100,
		EventsChannelSize:  100,
	})

	// Set a simple detection function that always generates an event
	proc.SetDetectFunc(func(pkt *capture.PacketInfo) []*event.Event {
		evt := event.NewEvent(event.EventTypeTrail, event.SeverityHigh, "test")
		evt.SourceIP = pkt.SrcIP
		evt.DestIP = pkt.DstIP
		return []*event.Event{evt}
	})

	err := proc.Start()
	if err != nil {
		t.Fatalf("Failed to start processor: %v", err)
	}

	// Submit a test packet
	pkt := &capture.PacketInfo{
		Timestamp: time.Now(),
		SrcIP:     net.ParseIP("192.168.1.100"),
		DstIP:     net.ParseIP("10.0.0.1"),
		SrcPort:   12345,
		DstPort:   80,
		Protocol:  event.ProtocolTCP,
		Payload:   []byte("test payload"),
	}

	err = proc.SubmitPacket(pkt)
	if err != nil {
		t.Errorf("Failed to submit packet: %v", err)
	}

	// Wait for processing
	time.Sleep(50 * time.Millisecond)

	// Check for generated event
	select {
	case evt := <-proc.EventsChan():
		if evt == nil {
			t.Error("Expected non-nil event")
		}
		if !evt.SourceIP.Equal(pkt.SrcIP) {
			t.Error("Event source IP doesn't match packet")
		}
	case <-time.After(100 * time.Millisecond):
		t.Error("Timeout waiting for event")
	}

	proc.Stop()

	// Check stats
	stats := proc.Stats()
	if stats.PacketsProcessed != 1 {
		t.Errorf("Expected 1 packet processed, got %d", stats.PacketsProcessed)
	}
}

func TestParser(t *testing.T) {
	parser := NewParser()

	if parser == nil {
		t.Fatal("Expected non-nil parser")
	}

	// Test with empty packet
	pkt := &capture.PacketInfo{
		Timestamp: time.Now(),
		SrcIP:     net.ParseIP("192.168.1.100"),
		DstIP:     net.ParseIP("10.0.0.1"),
	}

	err := parser.Parse(pkt)
	if err != nil {
		// Empty packet should not cause error
		t.Logf("Parse returned error (expected for empty packet): %v", err)
	}
}

func TestParseHTTP(t *testing.T) {
	parser := NewParser()

	httpPayload := []byte("GET /path HTTP/1.1\r\nHost: example.com\r\nUser-Agent: TestAgent\r\n\r\n")

	pkt := &capture.PacketInfo{
		Timestamp: time.Now(),
		SrcIP:     net.ParseIP("192.168.1.100"),
		DstIP:     net.ParseIP("10.0.0.1"),
		SrcPort:   54321,
		DstPort:   80,
		Protocol:  event.ProtocolTCP,
		Payload:   httpPayload,
	}

	err := parser.Parse(pkt)
	if err != nil {
		t.Fatalf("Failed to parse HTTP: %v", err)
	}

	if pkt.HTTP == nil {
		t.Fatal("Expected HTTP info to be populated")
	}

	if pkt.HTTP.Method != "GET" {
		t.Errorf("Expected GET method, got %s", pkt.HTTP.Method)
	}

	if pkt.HTTP.Host != "example.com" {
		t.Errorf("Expected host 'example.com', got %s", pkt.HTTP.Host)
	}

	if pkt.HTTP.URI != "/path" {
		t.Errorf("Expected URI '/path', got %s", pkt.HTTP.URI)
	}

	if pkt.HTTP.UserAgent != "TestAgent" {
		t.Errorf("Expected User-Agent 'TestAgent', got %s", pkt.HTTP.UserAgent)
	}
}
