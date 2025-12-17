package event

import (
	"encoding/json"
	"net"
	"strings"
	"testing"
	"time"
)

func TestNewEvent(t *testing.T) {
	evt := NewEvent(EventTypeTrail, SeverityHigh, "test-sensor")

	if evt == nil {
		t.Fatal("NewEvent returned nil")
	}

	if evt.ID == "" {
		t.Error("Expected event ID to be set")
	}

	if evt.Type != EventTypeTrail {
		t.Errorf("Expected type %s, got %s", EventTypeTrail, evt.Type)
	}

	if evt.Severity != SeverityHigh {
		t.Errorf("Expected severity %s, got %s", SeverityHigh, evt.Severity)
	}

	if evt.SensorName != "test-sensor" {
		t.Errorf("Expected sensor name test-sensor, got %s", evt.SensorName)
	}

	if evt.Metadata == nil {
		t.Error("Expected metadata map to be initialized")
	}

	// Check timestamp is recent
	if time.Since(evt.Timestamp) > time.Second {
		t.Error("Expected timestamp to be recent")
	}
}

func TestEventToJSON(t *testing.T) {
	evt := NewEvent(EventTypeTrail, SeverityHigh, "test-sensor")
	evt.SourceIP = net.ParseIP("192.168.1.100")
	evt.DestIP = net.ParseIP("10.0.0.1")
	evt.SourcePort = 12345
	evt.DestPort = 80
	evt.Protocol = ProtocolHTTP
	evt.TrailValue = "malware.com"
	evt.TrailType = "domain"
	evt.TrailInfo = "Known malware domain"

	jsonStr, err := evt.ToJSON()
	if err != nil {
		t.Fatalf("Failed to convert to JSON: %v", err)
	}

	if jsonStr == "" {
		t.Error("Expected non-empty JSON string")
	}

	// Parse back to verify
	var parsed map[string]interface{}
	if err := json.Unmarshal([]byte(jsonStr), &parsed); err != nil {
		t.Fatalf("Failed to parse JSON: %v", err)
	}

	if parsed["type"] != string(EventTypeTrail) {
		t.Errorf("Expected type %s, got %v", EventTypeTrail, parsed["type"])
	}

	if parsed["trail_value"] != "malware.com" {
		t.Errorf("Expected trail_value malware.com, got %v", parsed["trail_value"])
	}
}

func TestEventString(t *testing.T) {
	evt := NewEvent(EventTypeTrail, SeverityHigh, "test-sensor")
	evt.SourceIP = net.ParseIP("192.168.1.100")
	evt.DestIP = net.ParseIP("10.0.0.1")
	evt.TrailValue = "malware.com"
	evt.TrailType = "domain"
	evt.TrailInfo = "Known malware domain"

	str := evt.String()

	if !strings.Contains(str, "192.168.1.100") {
		t.Error("Expected string to contain source IP")
	}
	if !strings.Contains(str, "10.0.0.1") {
		t.Error("Expected string to contain dest IP")
	}
	if !strings.Contains(str, "malware.com") {
		t.Error("Expected string to contain trail value")
	}
}

func TestEventToCSV(t *testing.T) {
	evt := NewEvent(EventTypeTrail, SeverityHigh, "test-sensor")
	evt.SourceIP = net.ParseIP("192.168.1.100")
	evt.DestIP = net.ParseIP("10.0.0.1")
	evt.SourcePort = 12345
	evt.DestPort = 80
	evt.Protocol = ProtocolHTTP
	evt.TrailValue = "malware.com"
	evt.TrailType = "domain"
	evt.TrailInfo = "Known malware domain"
	evt.TrailReference = "http://example.com"

	csv := evt.ToCSV()

	if csv == "" {
		t.Error("Expected non-empty CSV string")
	}

	// Check that CSV contains expected fields
	if !strings.Contains(csv, "trail") {
		t.Error("Expected CSV to contain event type")
	}
	if !strings.Contains(csv, "192.168.1.100") {
		t.Error("Expected CSV to contain source IP")
	}
	if !strings.Contains(csv, "malware.com") {
		t.Error("Expected CSV to contain trail value")
	}
}

func TestEventToSyslogCEF(t *testing.T) {
	evt := NewEvent(EventTypeTrail, SeverityHigh, "test-sensor")
	evt.SourceIP = net.ParseIP("192.168.1.100")
	evt.DestIP = net.ParseIP("10.0.0.1")
	evt.SourcePort = 12345
	evt.DestPort = 80
	evt.Protocol = ProtocolHTTP
	evt.TrailValue = "malware.com"
	evt.TrailInfo = "Known malware domain"

	cef := evt.ToSyslogCEF()

	if !strings.HasPrefix(cef, "CEF:0|") {
		t.Error("Expected CEF format to start with CEF:0|")
	}

	if !strings.Contains(cef, "Maltrail") {
		t.Error("Expected CEF to contain vendor name")
	}

	if !strings.Contains(cef, "src=192.168.1.100") {
		t.Error("Expected CEF to contain source IP")
	}

	if !strings.Contains(cef, "dst=10.0.0.1") {
		t.Error("Expected CEF to contain dest IP")
	}

	if !strings.Contains(cef, "spt=12345") {
		t.Error("Expected CEF to contain source port")
	}

	if !strings.Contains(cef, "dpt=80") {
		t.Error("Expected CEF to contain dest port")
	}
}

func TestEventMetadata(t *testing.T) {
	evt := NewEvent(EventTypeTrail, SeverityHigh, "test-sensor")

	// Set metadata
	evt.SetMetadata("custom_field", "custom_value")
	evt.SetMetadata("count", 42)

	// Get metadata
	val, ok := evt.GetMetadata("custom_field")
	if !ok {
		t.Error("Expected to find custom_field in metadata")
	}
	if val != "custom_value" {
		t.Errorf("Expected custom_value, got %v", val)
	}

	val, ok = evt.GetMetadata("count")
	if !ok {
		t.Error("Expected to find count in metadata")
	}
	if val != 42 {
		t.Errorf("Expected 42, got %v", val)
	}

	// Get non-existent key
	_, ok = evt.GetMetadata("nonexistent")
	if ok {
		t.Error("Expected not to find nonexistent key")
	}
}

func TestEventClone(t *testing.T) {
	original := NewEvent(EventTypeTrail, SeverityHigh, "test-sensor")
	original.SourceIP = net.ParseIP("192.168.1.100")
	original.DestIP = net.ParseIP("10.0.0.1")
	original.TrailValue = "malware.com"
	original.SetMetadata("test_key", "test_value")

	clone := original.Clone()

	// Check that values are copied
	if clone.ID != original.ID {
		t.Error("Expected cloned ID to match original")
	}
	if !clone.SourceIP.Equal(original.SourceIP) {
		t.Error("Expected cloned source IP to match original")
	}
	if clone.TrailValue != original.TrailValue {
		t.Error("Expected cloned trail value to match original")
	}

	// Check that metadata is deep copied
	val, ok := clone.GetMetadata("test_key")
	if !ok {
		t.Error("Expected cloned metadata to contain test_key")
	}
	if val != "test_value" {
		t.Errorf("Expected test_value, got %v", val)
	}

	// Modify clone metadata and ensure original is not affected
	clone.SetMetadata("new_key", "new_value")
	_, ok = original.GetMetadata("new_key")
	if ok {
		t.Error("Expected original metadata not to contain new_key")
	}
}

func TestSeverityMapping(t *testing.T) {
	tests := []struct {
		severity    Severity
		expectedCEF string
	}{
		{SeverityLow, "3"},
		{SeverityMedium, "5"},
		{SeverityHigh, "8"},
		{SeverityCritical, "10"},
	}

	for _, tt := range tests {
		evt := NewEvent(EventTypeTrail, tt.severity, "test-sensor")
		evt.SourceIP = net.ParseIP("192.168.1.100")
		evt.DestIP = net.ParseIP("10.0.0.1")

		cef := evt.ToSyslogCEF()

		// CEF severity is the last field before the pipe separator
		// Format: CEF:0|Vendor|Product|Version|SignatureID|Name|Severity|Extension
		if !strings.Contains(cef, "|"+tt.expectedCEF+"|") {
			t.Errorf("Expected CEF severity %s for %s, CEF: %s",
				tt.expectedCEF, tt.severity, cef)
		}
	}
}

func TestProtocolTypes(t *testing.T) {
	protocols := []Protocol{
		ProtocolTCP,
		ProtocolUDP,
		ProtocolICMP,
		ProtocolHTTP,
		ProtocolHTTPS,
		ProtocolDNS,
		ProtocolUnknown,
	}

	for _, proto := range protocols {
		if string(proto) == "" {
			t.Errorf("Expected non-empty protocol string for %v", proto)
		}
	}
}

func TestHeuristicEvent(t *testing.T) {
	evt := NewEvent(EventTypeHeuristic, SeverityMedium, "test-sensor")
	evt.SourceIP = net.ParseIP("192.168.1.100")
	evt.DestIP = net.ParseIP("10.0.0.1")
	evt.HeuristicType = "port_scan"
	evt.HeuristicReason = "Multiple ports scanned in short time"

	str := evt.String()

	if !strings.Contains(str, "Heuristic") {
		t.Error("Expected string to contain 'Heuristic'")
	}
	if !strings.Contains(str, "port_scan") {
		t.Error("Expected string to contain heuristic type")
	}
}

func TestGenerateEventID(t *testing.T) {
	id1 := generateEventID()
	time.Sleep(1 * time.Millisecond)
	id2 := generateEventID()

	if id1 == "" {
		t.Error("Expected non-empty event ID")
	}

	if id1 == id2 {
		t.Error("Expected unique event IDs")
	}

	// Check format (should be timestamp-nanoseconds)
	if !strings.Contains(id1, "-") {
		t.Error("Expected event ID to contain hyphen separator")
	}
}
