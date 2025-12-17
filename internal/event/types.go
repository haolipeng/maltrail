// Package event defines the event types and structures for threat detection.
package event

import (
	"encoding/json"
	"fmt"
	"net"
	"time"
)

// EventType represents the type of security event
type EventType string

const (
	// EventTypeTrail represents a trail match event
	EventTypeTrail EventType = "trail"

	// EventTypeHeuristic represents a heuristic detection event
	EventTypeHeuristic EventType = "heuristic"

	// EventTypeCustom represents a custom detection event
	EventTypeCustom EventType = "custom"
)

// Severity represents the severity level of an event
type Severity string

const (
	// SeverityLow represents low severity events
	SeverityLow Severity = "low"

	// SeverityMedium represents medium severity events
	SeverityMedium Severity = "medium"

	// SeverityHigh represents high severity events
	SeverityHigh Severity = "high"

	// SeverityCritical represents critical severity events
	SeverityCritical Severity = "critical"
)

// Protocol represents network protocol types
type Protocol string

const (
	// ProtocolTCP represents TCP protocol
	ProtocolTCP Protocol = "TCP"

	// ProtocolUDP represents UDP protocol
	ProtocolUDP Protocol = "UDP"

	// ProtocolICMP represents ICMP protocol
	ProtocolICMP Protocol = "ICMP"

	// ProtocolHTTP represents HTTP protocol
	ProtocolHTTP Protocol = "HTTP"

	// ProtocolHTTPS represents HTTPS protocol
	ProtocolHTTPS Protocol = "HTTPS"

	// ProtocolDNS represents DNS protocol
	ProtocolDNS Protocol = "DNS"

	// ProtocolUnknown represents unknown protocol
	ProtocolUnknown Protocol = "UNKNOWN"
)

// Event represents a security event detected by the sensor
type Event struct {
	// ID is the unique event identifier
	ID string `json:"id"`

	// Timestamp is when the event occurred
	Timestamp time.Time `json:"timestamp"`

	// Type is the event type
	Type EventType `json:"type"`

	// Severity is the event severity level
	Severity Severity `json:"severity"`

	// SensorName is the name of the sensor that detected the event
	SensorName string `json:"sensor_name"`

	// SourceIP is the source IP address
	SourceIP net.IP `json:"source_ip"`

	// SourcePort is the source port number
	SourcePort uint16 `json:"source_port,omitempty"`

	// DestIP is the destination IP address
	DestIP net.IP `json:"dest_ip"`

	// DestPort is the destination port number
	DestPort uint16 `json:"dest_port,omitempty"`

	// Protocol is the network protocol
	Protocol Protocol `json:"protocol"`

	// TrailValue is the matched trail value (IP, domain, URL, etc.)
	TrailValue string `json:"trail_value,omitempty"`

	// TrailType is the type of trail matched
	TrailType string `json:"trail_type,omitempty"`

	// TrailInfo is the description of the threat
	TrailInfo string `json:"trail_info,omitempty"`

	// TrailReference is the source reference URL for the threat
	TrailReference string `json:"trail_reference,omitempty"`

	// HeuristicType is the heuristic detection type
	HeuristicType string `json:"heuristic_type,omitempty"`

	// HeuristicReason is the reason for heuristic detection
	HeuristicReason string `json:"heuristic_reason,omitempty"`

	// HTTPMethod is the HTTP method (GET, POST, etc.)
	HTTPMethod string `json:"http_method,omitempty"`

	// HTTPHost is the HTTP Host header value
	HTTPHost string `json:"http_host,omitempty"`

	// HTTPURI is the HTTP request URI
	HTTPURI string `json:"http_uri,omitempty"`

	// HTTPUserAgent is the HTTP User-Agent header value
	HTTPUserAgent string `json:"http_user_agent,omitempty"`

	// DNSQuery is the DNS query name
	DNSQuery string `json:"dns_query,omitempty"`

	// DNSQueryType is the DNS query type (A, AAAA, CNAME, etc.)
	DNSQueryType string `json:"dns_query_type,omitempty"`

	// PacketCount is the number of packets associated with this event
	PacketCount int `json:"packet_count,omitempty"`

	// ByteCount is the number of bytes associated with this event
	ByteCount int64 `json:"byte_count,omitempty"`

	// Metadata holds additional event-specific data
	Metadata map[string]interface{} `json:"metadata,omitempty"`
}

// NewEvent creates a new event with the given parameters
func NewEvent(eventType EventType, severity Severity, sensorName string) *Event {
	return &Event{
		ID:         generateEventID(),
		Timestamp:  time.Now(),
		Type:       eventType,
		Severity:   severity,
		SensorName: sensorName,
		Metadata:   make(map[string]interface{}),
	}
}

// generateEventID generates a unique event ID
func generateEventID() string {
	// Format: timestamp-nanoseconds
	now := time.Now()
	return fmt.Sprintf("%d-%09d", now.Unix(), now.Nanosecond())
}

// String returns a human-readable string representation of the event
func (e *Event) String() string {
	switch e.Type {
	case EventTypeTrail:
		return fmt.Sprintf("[%s] %s -> %s | %s: %s (%s)",
			e.Timestamp.Format("2006-01-02 15:04:05"),
			e.SourceIP,
			e.DestIP,
			e.TrailValue,
			e.TrailInfo,
			e.TrailType,
		)
	case EventTypeHeuristic:
		return fmt.Sprintf("[%s] %s -> %s | Heuristic: %s - %s",
			e.Timestamp.Format("2006-01-02 15:04:05"),
			e.SourceIP,
			e.DestIP,
			e.HeuristicType,
			e.HeuristicReason,
		)
	default:
		return fmt.Sprintf("[%s] %s -> %s | %s event",
			e.Timestamp.Format("2006-01-02 15:04:05"),
			e.SourceIP,
			e.DestIP,
			e.Type,
		)
	}
}

// ToJSON converts the event to JSON format
func (e *Event) ToJSON() (string, error) {
	data, err := json.Marshal(e)
	if err != nil {
		return "", fmt.Errorf("failed to marshal event to JSON: %w", err)
	}
	return string(data), nil
}

// ToCSV converts the event to CSV format
func (e *Event) ToCSV() string {
	return fmt.Sprintf("%s,%s,%s,%s,%s,%s:%d,%s:%d,%s,%s,%s,%s,%s",
		e.ID,
		e.Timestamp.Format(time.RFC3339),
		e.Type,
		e.Severity,
		e.SensorName,
		e.SourceIP,
		e.SourcePort,
		e.DestIP,
		e.DestPort,
		e.Protocol,
		e.TrailValue,
		e.TrailType,
		e.TrailInfo,
		e.TrailReference,
	)
}

// ToSyslogCEF converts the event to Syslog CEF format
// CEF: CEF:Version|Device Vendor|Device Product|Device Version|Signature ID|Name|Severity|Extension
func (e *Event) ToSyslogCEF() string {
	// Map severity to CEF severity (0-10)
	cefSeverity := "5" // default medium
	switch e.Severity {
	case SeverityLow:
		cefSeverity = "3"
	case SeverityMedium:
		cefSeverity = "5"
	case SeverityHigh:
		cefSeverity = "8"
	case SeverityCritical:
		cefSeverity = "10"
	}

	// Build CEF header
	cefHeader := fmt.Sprintf("CEF:0|Maltrail|Sensor|1.0|%s|%s|%s",
		e.Type,
		e.getEventName(),
		cefSeverity,
	)

	// Build CEF extension
	extension := fmt.Sprintf("src=%s spt=%d dst=%s dpt=%d proto=%s",
		e.SourceIP,
		e.SourcePort,
		e.DestIP,
		e.DestPort,
		e.Protocol,
	)

	if e.TrailValue != "" {
		extension += fmt.Sprintf(" cs1=%s cs1Label=TrailValue", e.TrailValue)
	}
	if e.TrailInfo != "" {
		extension += fmt.Sprintf(" cs2=%s cs2Label=TrailInfo", escapeCEF(e.TrailInfo))
	}
	if e.HeuristicType != "" {
		extension += fmt.Sprintf(" cs3=%s cs3Label=HeuristicType", e.HeuristicType)
	}
	if e.HTTPHost != "" {
		extension += fmt.Sprintf(" cs4=%s cs4Label=HTTPHost", e.HTTPHost)
	}

	return fmt.Sprintf("%s|%s", cefHeader, extension)
}

// getEventName returns a descriptive name for the event
func (e *Event) getEventName() string {
	switch e.Type {
	case EventTypeTrail:
		if e.TrailInfo != "" {
			return e.TrailInfo
		}
		return "Trail Match"
	case EventTypeHeuristic:
		if e.HeuristicType != "" {
			return fmt.Sprintf("Heuristic: %s", e.HeuristicType)
		}
		return "Heuristic Detection"
	default:
		return "Security Event"
	}
}

// escapeCEF escapes special characters for CEF format
func escapeCEF(s string) string {
	// Escape pipe, backslash, newline, carriage return, and equals
	s = fmt.Sprintf("%q", s)
	return s
}

// SetMetadata sets a metadata key-value pair
func (e *Event) SetMetadata(key string, value interface{}) {
	if e.Metadata == nil {
		e.Metadata = make(map[string]interface{})
	}
	e.Metadata[key] = value
}

// GetMetadata gets a metadata value by key
func (e *Event) GetMetadata(key string) (interface{}, bool) {
	if e.Metadata == nil {
		return nil, false
	}
	val, ok := e.Metadata[key]
	return val, ok
}

// Clone creates a deep copy of the event
func (e *Event) Clone() *Event {
	clone := *e
	if e.Metadata != nil {
		clone.Metadata = make(map[string]interface{}, len(e.Metadata))
		for k, v := range e.Metadata {
			clone.Metadata[k] = v
		}
	}
	return &clone
}
