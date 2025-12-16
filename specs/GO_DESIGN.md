# Maltrail Go Implementation Design Document

## 1. Overview

This document outlines the Go implementation design for Maltrail, a malicious traffic detection system. The Go implementation leverages Go's excellent concurrency primitives, strong typing, and high-performance networking capabilities.

### 1.1 Technology Stack

| Component | Library | Version | Purpose |
|-----------|---------|---------|---------|
| Packet Capture | `github.com/google/gopacket` | v1.1.19+ | Packet capture and parsing |
| HTTP Server | `net/http` (stdlib) | - | Web server and API |
| HTTP Router | `github.com/go-chi/chi/v5` | v5.0+ | HTTP routing |
| Configuration | `github.com/spf13/viper` | v1.18+ | Configuration management |
| Logging | `github.com/rs/zerolog` | v1.31+ | Structured logging |
| CLI | `github.com/spf13/cobra` | v1.8+ | Command-line interface |
| Database | `github.com/mattn/go-sqlite3` | v1.14+ | IPCAT database |
| YAML/JSON | `gopkg.in/yaml.v3` | v3.0+ | Configuration parsing |

---

## 2. System Architecture

### 2.1 High-Level Architecture Diagram

```mermaid
graph TB
    subgraph "Sensor Component"
        NIC[Network Interface]
        PC[PacketCapture]
        PP[PacketProcessor Pool]
        TM[TrailMatcher]
        HD[HeuristicDetector]
        EL[EventLogger]
    end

    subgraph "Server Component"
        HTTP[HTTP Server]
        AUTH[AuthMiddleware]
        API[API Handlers]
        WEB[Web Dashboard]
        UDP[UDP Log Receiver]
    end

    subgraph "Shared Components"
        TDB[(TrailsDB)]
        CFG[Config Manager]
        IPCAT[(IPCAT DB)]
    end

    NIC --> PC
    PC --> PP
    PP --> TM
    PP --> HD
    TM --> TDB
    HD --> EL
    TM --> EL

    HTTP --> AUTH
    AUTH --> API
    API --> TDB
    API --> WEB
    UDP --> EL

    CFG --> PC
    CFG --> HTTP
    IPCAT --> API
```

### 2.2 Component Interaction Diagram

```mermaid
sequenceDiagram
    participant NIC as Network Interface
    participant PC as PacketCapture
    participant PP as PacketProcessor
    participant TM as TrailMatcher
    participant HD as HeuristicDetector
    participant EL as EventLogger
    participant LS as LogStorage

    NIC->>PC: Raw Packet
    PC->>PP: Parsed Packet (via channel)

    par Trail Detection
        PP->>TM: Check Trails
        TM-->>PP: Match Result
    and Heuristic Analysis
        PP->>HD: Analyze Behavior
        HD-->>PP: Detection Result
    end

    alt Threat Detected
        PP->>EL: Log Event
        EL->>LS: Persist Event
    end
```

### 2.3 Data Flow Diagram

```mermaid
flowchart LR
    subgraph Input
        PCAP[PCAP File]
        LIVE[Live Capture]
        FEEDS[Threat Feeds]
    end

    subgraph Processing
        PARSE[Packet Parser]
        MATCH[Trail Matcher]
        HEUR[Heuristics Engine]
    end

    subgraph Output
        FILE[Log Files]
        SYSLOG[Syslog]
        LOGSTASH[Logstash]
        WEB[Web UI]
    end

    PCAP --> PARSE
    LIVE --> PARSE
    FEEDS --> MATCH
    PARSE --> MATCH
    PARSE --> HEUR
    MATCH --> FILE
    MATCH --> SYSLOG
    MATCH --> LOGSTASH
    HEUR --> FILE
    FILE --> WEB
```

---

## 3. Core Data Structures

### 3.1 Configuration Types

```go
package config

import (
    "time"
)

// Config represents the main configuration structure
type Config struct {
    Sensor  SensorConfig  `yaml:"sensor" mapstructure:"sensor"`
    Server  ServerConfig  `yaml:"server" mapstructure:"server"`
    Logging LoggingConfig `yaml:"logging" mapstructure:"logging"`
    Trails  TrailsConfig  `yaml:"trails" mapstructure:"trails"`
    Users   []UserConfig  `yaml:"users" mapstructure:"users"`
}

// SensorConfig holds sensor-specific configuration
type SensorConfig struct {
    // MonitorInterfaces is a list of network interfaces to monitor
    MonitorInterfaces []string `yaml:"monitor_interfaces" mapstructure:"monitor_interfaces"`

    // CaptureBufferSize is the size of the capture buffer in bytes
    CaptureBufferSize int64 `yaml:"capture_buffer_size" mapstructure:"capture_buffer_size"`

    // WorkerCount is the number of packet processing workers
    WorkerCount int `yaml:"worker_count" mapstructure:"worker_count"`

    // CaptureFilter is the BPF filter expression
    CaptureFilter string `yaml:"capture_filter" mapstructure:"capture_filter"`

    // UseHeuristics enables heuristic detection
    UseHeuristics bool `yaml:"use_heuristics" mapstructure:"use_heuristics"`

    // CheckHostDomains enables Host header domain checking
    CheckHostDomains bool `yaml:"check_host_domains" mapstructure:"check_host_domains"`

    // CheckMissingHost flags requests without Host header
    CheckMissingHost bool `yaml:"check_missing_host" mapstructure:"check_missing_host"`

    // SnapLen is the maximum bytes to capture per packet
    SnapLen int `yaml:"snap_len" mapstructure:"snap_len"`

    // CaptureTimeout is the packet capture timeout in milliseconds
    CaptureTimeout time.Duration `yaml:"capture_timeout" mapstructure:"capture_timeout"`

    // SensorName is the identifier for this sensor
    SensorName string `yaml:"sensor_name" mapstructure:"sensor_name"`

    // Plugins is a list of plugin names to load
    Plugins []string `yaml:"plugins" mapstructure:"plugins"`
}

// ServerConfig holds server-specific configuration
type ServerConfig struct {
    // HTTPAddress is the HTTP server bind address
    HTTPAddress string `yaml:"http_address" mapstructure:"http_address"`

    // HTTPPort is the HTTP server port
    HTTPPort int `yaml:"http_port" mapstructure:"http_port"`

    // UseSSL enables HTTPS
    UseSSL bool `yaml:"use_ssl" mapstructure:"use_ssl"`

    // SSLCertFile is the path to the SSL certificate
    SSLCertFile string `yaml:"ssl_cert_file" mapstructure:"ssl_cert_file"`

    // SSLKeyFile is the path to the SSL private key
    SSLKeyFile string `yaml:"ssl_key_file" mapstructure:"ssl_key_file"`

    // UDPAddress is the UDP log receiver bind address
    UDPAddress string `yaml:"udp_address" mapstructure:"udp_address"`

    // UDPPort is the UDP log receiver port
    UDPPort int `yaml:"udp_port" mapstructure:"udp_port"`

    // UpdateTrails enables trail updates on the server
    UpdateTrails bool `yaml:"update_trails" mapstructure:"update_trails"`

    // SessionExpirationHours is the session timeout in hours
    SessionExpirationHours int `yaml:"session_expiration_hours" mapstructure:"session_expiration_hours"`
}

// LoggingConfig holds logging configuration
type LoggingConfig struct {
    // LogDir is the directory for log files
    LogDir string `yaml:"log_dir" mapstructure:"log_dir"`

    // LogServer is the remote log server address (host:port)
    LogServer string `yaml:"log_server" mapstructure:"log_server"`

    // SyslogServer is the syslog server address (host:port)
    SyslogServer string `yaml:"syslog_server" mapstructure:"syslog_server"`

    // LogstashServer is the Logstash server address (host:port)
    LogstashServer string `yaml:"logstash_server" mapstructure:"logstash_server"`

    // DisableLocalStorage disables local log storage
    DisableLocalStorage bool `yaml:"disable_local_storage" mapstructure:"disable_local_storage"`

    // Console enables console output
    Console bool `yaml:"console" mapstructure:"console"`

    // RemoteSeverityRegex is the regex for severity extraction
    RemoteSeverityRegex string `yaml:"remote_severity_regex" mapstructure:"remote_severity_regex"`
}

// TrailsConfig holds trail management configuration
type TrailsConfig struct {
    // TrailsFile is the path to the trails database
    TrailsFile string `yaml:"trails_file" mapstructure:"trails_file"`

    // UpdatePeriod is the trail update interval
    UpdatePeriod time.Duration `yaml:"update_period" mapstructure:"update_period"`

    // UpdateServer is the remote trails server URL
    UpdateServer string `yaml:"update_server" mapstructure:"update_server"`

    // CustomTrailsDir is the path to custom trails directory
    CustomTrailsDir string `yaml:"custom_trails_dir" mapstructure:"custom_trails_dir"`

    // CustomTrailsURL is the URL to remote custom trails
    CustomTrailsURL string `yaml:"custom_trails_url" mapstructure:"custom_trails_url"`

    // DisabledFeeds is a list of disabled feed names
    DisabledFeeds []string `yaml:"disabled_feeds" mapstructure:"disabled_feeds"`

    // IPMinimumFeeds is the minimum number of feeds for IP trails
    IPMinimumFeeds int `yaml:"ip_minimum_feeds" mapstructure:"ip_minimum_feeds"`

    // UseFeedUpdates enables online feed updates
    UseFeedUpdates bool `yaml:"use_feed_updates" mapstructure:"use_feed_updates"`
}

// UserConfig represents a user configuration entry
type UserConfig struct {
    // Username is the user's login name
    Username string `yaml:"username" mapstructure:"username"`

    // PasswordHash is the SHA-256 hash of the password
    PasswordHash string `yaml:"password_hash" mapstructure:"password_hash"`

    // UID is the user ID
    UID int `yaml:"uid" mapstructure:"uid"`

    // NetFilter is the network filter for this user
    NetFilter string `yaml:"net_filter" mapstructure:"net_filter"`
}
```

### 3.2 Trail Types

```go
package trails

import (
    "regexp"
    "sync"
)

// TrailType represents the type of trail indicator
type TrailType string

const (
    TrailTypeIP    TrailType = "IP"
    TrailTypeIPORT TrailType = "IPORT"
    TrailTypeDNS   TrailType = "DNS"
    TrailTypeURL   TrailType = "URL"
    TrailTypeHTTP  TrailType = "HTTP"
    TrailTypeUA    TrailType = "UA"
    TrailTypePATH  TrailType = "PATH"
    TrailTypePORT  TrailType = "PORT"
)

// Trail represents a threat indicator
type Trail struct {
    // Value is the trail indicator value
    Value string `json:"value"`

    // Info is the threat description
    Info string `json:"info"`

    // Reference is the source reference
    Reference string `json:"reference"`
}

// TrailsDB is a thread-safe trails database
type TrailsDB struct {
    mu sync.RWMutex

    // trails is the main trail storage (value -> Trail)
    trails map[string]*Trail

    // infoIndex is a compressed index of info strings
    infoIndex []string

    // referenceIndex is a compressed index of reference strings
    referenceIndex []string

    // regexTrails is compiled regex patterns for pattern matching
    regexTrails []*RegexTrail

    // compiledRegex is the combined regex for fast matching
    compiledRegex *regexp.Regexp
}

// RegexTrail represents a regex-based trail
type RegexTrail struct {
    Pattern   *regexp.Regexp
    Info      string
    Reference string
}

// NewTrailsDB creates a new trails database
func NewTrailsDB() *TrailsDB {
    return &TrailsDB{
        trails:         make(map[string]*Trail),
        infoIndex:      make([]string, 0, 1000),
        referenceIndex: make([]string, 0, 100),
        regexTrails:    make([]*RegexTrail, 0),
    }
}

// Get retrieves a trail by value
func (db *TrailsDB) Get(value string) (*Trail, bool) {
    db.mu.RLock()
    defer db.mu.RUnlock()

    trail, ok := db.trails[value]
    return trail, ok
}

// Set adds or updates a trail
func (db *TrailsDB) Set(value string, trail *Trail) {
    db.mu.Lock()
    defer db.mu.Unlock()

    db.trails[value] = trail
}

// Contains checks if a trail exists
func (db *TrailsDB) Contains(value string) bool {
    db.mu.RLock()
    defer db.mu.RUnlock()

    _, ok := db.trails[value]
    return ok
}

// Len returns the number of trails
func (db *TrailsDB) Len() int {
    db.mu.RLock()
    defer db.mu.RUnlock()

    return len(db.trails)
}

// Clear removes all trails
func (db *TrailsDB) Clear() {
    db.mu.Lock()
    defer db.mu.Unlock()

    db.trails = make(map[string]*Trail)
    db.infoIndex = db.infoIndex[:0]
    db.referenceIndex = db.referenceIndex[:0]
    db.regexTrails = db.regexTrails[:0]
    db.compiledRegex = nil
}

// MatchRegex checks if a value matches any regex trails
func (db *TrailsDB) MatchRegex(value string) (*Trail, bool) {
    db.mu.RLock()
    defer db.mu.RUnlock()

    if db.compiledRegex != nil {
        if db.compiledRegex.MatchString(value) {
            for _, rt := range db.regexTrails {
                if rt.Pattern.MatchString(value) {
                    return &Trail{
                        Value:     value,
                        Info:      rt.Info,
                        Reference: rt.Reference,
                    }, true
                }
            }
        }
    }
    return nil, false
}

// CheckDomain checks a domain and all parent domains
func (db *TrailsDB) CheckDomain(domain string) (*Trail, string, bool) {
    db.mu.RLock()
    defer db.mu.RUnlock()

    parts := splitDomain(domain)
    for i := 0; i < len(parts); i++ {
        subdomain := joinDomain(parts[i:])
        if trail, ok := db.trails[subdomain]; ok {
            return trail, subdomain, true
        }
    }
    return nil, "", false
}

func splitDomain(domain string) []string {
    // Implementation to split domain into parts
    return nil // placeholder
}

func joinDomain(parts []string) string {
    // Implementation to join domain parts
    return "" // placeholder
}
```

### 3.3 Event Types

```go
package event

import (
    "encoding/json"
    "fmt"
    "net"
    "time"

    "maltrail/trails"
)

// Protocol represents the network protocol
type Protocol string

const (
    ProtoTCP  Protocol = "TCP"
    ProtoUDP  Protocol = "UDP"
    ProtoICMP Protocol = "ICMP"
)

// Severity represents the event severity level
type Severity string

const (
    SeverityNone     Severity = "none"
    SeverityLow      Severity = "low"
    SeverityMedium   Severity = "medium"
    SeverityHigh     Severity = "high"
    SeverityCritical Severity = "critical"
)

// Event represents a security event
type Event struct {
    // Timestamp is the event time with microsecond precision
    Timestamp time.Time `json:"timestamp"`

    // SensorName is the sensor that detected the event
    SensorName string `json:"sensor"`

    // SrcIP is the source IP address
    SrcIP net.IP `json:"src_ip"`

    // SrcPort is the source port
    SrcPort uint16 `json:"src_port"`

    // DstIP is the destination IP address
    DstIP net.IP `json:"dst_ip"`

    // DstPort is the destination port
    DstPort uint16 `json:"dst_port"`

    // Protocol is the network protocol
    Protocol Protocol `json:"proto"`

    // TrailType is the type of trail that matched
    TrailType trails.TrailType `json:"type"`

    // Trail is the matched trail value
    Trail string `json:"trail"`

    // Info is the threat description
    Info string `json:"info"`

    // Reference is the trail source reference
    Reference string `json:"reference"`

    // Severity is the event severity
    Severity Severity `json:"severity,omitempty"`

    // RawPacket is the original packet data (optional)
    RawPacket []byte `json:"-"`
}

// String returns the log-format string representation
func (e *Event) String() string {
    return fmt.Sprintf("%s %s %s %d %s %d %s %s %s %s %s",
        e.Timestamp.Format("2006-01-02 15:04:05.000000"),
        e.SensorName,
        e.SrcIP.String(),
        e.SrcPort,
        e.DstIP.String(),
        e.DstPort,
        e.Protocol,
        e.TrailType,
        e.Trail,
        e.Info,
        e.Reference,
    )
}

// ToJSON returns the JSON representation
func (e *Event) ToJSON() ([]byte, error) {
    return json.Marshal(e)
}

// ToCEF returns the CEF format for syslog
func (e *Event) ToCEF(hostname, version, trailDate string) string {
    extension := fmt.Sprintf("src=%s spt=%d dst=%s dpt=%d trail=%s ref=%s",
        e.SrcIP.String(), e.SrcPort,
        e.DstIP.String(), e.DstPort,
        e.Trail, e.Reference,
    )

    severityNum := map[Severity]int{
        SeverityLow:    0,
        SeverityMedium: 1,
        SeverityHigh:   2,
    }[e.Severity]

    return fmt.Sprintf("%s %s CEF:0|Maltrail|sensor|%s|%s|%s|%d|%s",
        e.Timestamp.Format("Jan 02 15:04:05"),
        hostname,
        version,
        trailDate,
        e.Info,
        severityNum,
        extension,
    )
}

// EventBatch represents a batch of events for condensing
type EventBatch struct {
    Key       string
    Events    []*Event
    FirstSeen time.Time
    LastSeen  time.Time
}

// Condense merges multiple events into one
func (b *EventBatch) Condense() *Event {
    if len(b.Events) == 0 {
        return nil
    }

    first := b.Events[0]
    condensed := &Event{
        Timestamp:  first.Timestamp,
        SensorName: first.SensorName,
        SrcIP:      first.SrcIP,
        DstIP:      first.DstIP,
        Protocol:   first.Protocol,
        TrailType:  first.TrailType,
        Trail:      first.Trail,
        Info:       first.Info,
        Reference:  first.Reference,
    }

    // Collect unique ports
    srcPorts := make(map[uint16]struct{})
    dstPorts := make(map[uint16]struct{})

    for _, e := range b.Events {
        srcPorts[e.SrcPort] = struct{}{}
        dstPorts[e.DstPort] = struct{}{}
    }

    // Use first port or comma-separated list
    if len(srcPorts) == 1 {
        condensed.SrcPort = first.SrcPort
    }
    if len(dstPorts) == 1 {
        condensed.DstPort = first.DstPort
    }

    return condensed
}
```

### 3.4 Packet Types

```go
package capture

import (
    "net"
    "time"

    "github.com/google/gopacket"
    "github.com/google/gopacket/layers"
)

// ParsedPacket represents a parsed network packet
type ParsedPacket struct {
    // Timestamp is the capture time
    Timestamp time.Time

    // SrcIP is the source IP address
    SrcIP net.IP

    // DstIP is the destination IP address
    DstIP net.IP

    // SrcPort is the source port (TCP/UDP)
    SrcPort uint16

    // DstPort is the destination port (TCP/UDP)
    DstPort uint16

    // Protocol is the transport protocol number
    Protocol uint8

    // TCPFlags contains TCP flags (if TCP)
    TCPFlags TCPFlags

    // Payload is the application layer payload
    Payload []byte

    // RawPacket is the original packet data
    RawPacket []byte

    // DNS contains parsed DNS data (if applicable)
    DNS *DNSData

    // HTTP contains parsed HTTP data (if applicable)
    HTTP *HTTPData
}

// TCPFlags represents TCP control flags
type TCPFlags struct {
    SYN bool
    ACK bool
    FIN bool
    RST bool
    PSH bool
    URG bool
}

// IsSYNOnly returns true if only SYN flag is set
func (f TCPFlags) IsSYNOnly() bool {
    return f.SYN && !f.ACK && !f.FIN && !f.RST
}

// DNSData represents parsed DNS query/response
type DNSData struct {
    // IsQuery indicates if this is a query (vs response)
    IsQuery bool

    // Questions contains DNS questions
    Questions []string

    // Answers contains DNS answers
    Answers []DNSAnswer

    // ResponseCode is the DNS response code
    ResponseCode layers.DNSResponseCode
}

// DNSAnswer represents a DNS answer record
type DNSAnswer struct {
    Name  string
    Type  layers.DNSType
    IP    net.IP
    CNAME string
}

// HTTPData represents parsed HTTP request/response
type HTTPData struct {
    // IsRequest indicates if this is a request (vs response)
    IsRequest bool

    // Method is the HTTP method (GET, POST, etc.)
    Method string

    // Path is the request path
    Path string

    // Host is the Host header value
    Host string

    // UserAgent is the User-Agent header value
    UserAgent string

    // ContentType is the Content-Type header value
    ContentType string

    // StatusCode is the response status code
    StatusCode int

    // Headers contains all HTTP headers
    Headers map[string]string

    // Body is the HTTP body content
    Body []byte
}

// PacketParser parses raw packets
type PacketParser struct {
    // eth is the Ethernet layer
    eth layers.Ethernet

    // ip4 is the IPv4 layer
    ip4 layers.IPv4

    // ip6 is the IPv6 layer
    ip6 layers.IPv6

    // tcp is the TCP layer
    tcp layers.TCP

    // udp is the UDP layer
    udp layers.UDP

    // icmp4 is the ICMPv4 layer
    icmp4 layers.ICMPv4

    // icmp6 is the ICMPv6 layer
    icmp6 layers.ICMPv6

    // dns is the DNS layer
    dns layers.DNS

    // parser is the reusable decoder
    parser *gopacket.DecodingLayerParser

    // decoded holds decoded layer types
    decoded []gopacket.LayerType
}

// NewPacketParser creates a new packet parser
func NewPacketParser() *PacketParser {
    p := &PacketParser{
        decoded: make([]gopacket.LayerType, 0, 10),
    }

    p.parser = gopacket.NewDecodingLayerParser(
        layers.LayerTypeEthernet,
        &p.eth, &p.ip4, &p.ip6,
        &p.tcp, &p.udp,
        &p.icmp4, &p.icmp6,
        &p.dns,
    )
    p.parser.IgnoreUnsupported = true

    return p
}

// Parse parses a raw packet
func (p *PacketParser) Parse(data []byte, ts time.Time) (*ParsedPacket, error) {
    p.decoded = p.decoded[:0]

    err := p.parser.DecodeLayers(data, &p.decoded)
    if err != nil {
        return nil, err
    }

    pkt := &ParsedPacket{
        Timestamp: ts,
        RawPacket: data,
    }

    for _, layerType := range p.decoded {
        switch layerType {
        case layers.LayerTypeIPv4:
            pkt.SrcIP = p.ip4.SrcIP
            pkt.DstIP = p.ip4.DstIP
            pkt.Protocol = uint8(p.ip4.Protocol)

        case layers.LayerTypeIPv6:
            pkt.SrcIP = p.ip6.SrcIP
            pkt.DstIP = p.ip6.DstIP
            pkt.Protocol = uint8(p.ip6.NextHeader)

        case layers.LayerTypeTCP:
            pkt.SrcPort = uint16(p.tcp.SrcPort)
            pkt.DstPort = uint16(p.tcp.DstPort)
            pkt.TCPFlags = TCPFlags{
                SYN: p.tcp.SYN,
                ACK: p.tcp.ACK,
                FIN: p.tcp.FIN,
                RST: p.tcp.RST,
                PSH: p.tcp.PSH,
                URG: p.tcp.URG,
            }
            pkt.Payload = p.tcp.Payload

        case layers.LayerTypeUDP:
            pkt.SrcPort = uint16(p.udp.SrcPort)
            pkt.DstPort = uint16(p.udp.DstPort)
            pkt.Payload = p.udp.Payload

        case layers.LayerTypeDNS:
            pkt.DNS = p.parseDNS()
        }
    }

    return pkt, nil
}

func (p *PacketParser) parseDNS() *DNSData {
    dns := &DNSData{
        IsQuery:      !p.dns.QR,
        ResponseCode: p.dns.ResponseCode,
    }

    for _, q := range p.dns.Questions {
        dns.Questions = append(dns.Questions, string(q.Name))
    }

    for _, a := range p.dns.Answers {
        answer := DNSAnswer{
            Name: string(a.Name),
            Type: a.Type,
        }
        if a.IP != nil {
            answer.IP = a.IP
        }
        if a.CNAME != nil {
            answer.CNAME = string(a.CNAME)
        }
        dns.Answers = append(dns.Answers, answer)
    }

    return dns
}
```

---

## 4. Core Interfaces

### 4.1 Capture Interface

```go
package capture

import (
    "context"
    "io"
)

// PacketSource is the interface for packet capture sources
type PacketSource interface {
    // Start begins packet capture
    Start(ctx context.Context) error

    // Packets returns the channel of captured packets
    Packets() <-chan *ParsedPacket

    // Stats returns capture statistics
    Stats() CaptureStats

    // Close stops capture and releases resources
    Close() error
}

// CaptureStats holds packet capture statistics
type CaptureStats struct {
    PacketsReceived  uint64
    PacketsDropped   uint64
    PacketsIfDropped uint64
}

// LiveCapture captures packets from a network interface
type LiveCapture struct {
    interfaceName string
    snapLen       int
    promiscuous   bool
    timeout       time.Duration
    bpfFilter     string
    packets       chan *ParsedPacket
}

// OfflineCapture reads packets from a PCAP file
type OfflineCapture struct {
    filename string
    packets  chan *ParsedPacket
}

// MultiCapture aggregates multiple capture sources
type MultiCapture struct {
    sources []PacketSource
    packets chan *ParsedPacket
}
```

### 4.2 Detection Interface

```go
package detection

import (
    "context"

    "maltrail/capture"
    "maltrail/event"
)

// Detector is the interface for threat detection engines
type Detector interface {
    // Detect analyzes a packet and returns detected events
    Detect(ctx context.Context, pkt *capture.ParsedPacket) ([]*event.Event, error)

    // Name returns the detector name
    Name() string

    // Enabled returns whether the detector is enabled
    Enabled() bool
}

// TrailDetector detects threats based on trail matching
type TrailDetector struct {
    trails *trails.TrailsDB
}

// HeuristicDetector detects threats based on behavioral analysis
type HeuristicDetector struct {
    config         *HeuristicConfig
    connectionTracker *ConnectionTracker
    dnsTracker       *DNSTracker
    pathTracker      *PathTracker
}

// HeuristicConfig holds heuristic detection settings
type HeuristicConfig struct {
    PortScanThreshold        int
    WebScanThreshold         int
    InfectionScanThreshold   int
    DNSExhaustionThreshold   int
    LongDomainThreshold      int
    DomainEntropyThreshold   float64
    ConsonantThreshold       int
}

// DetectorChain chains multiple detectors
type DetectorChain struct {
    detectors []Detector
}

// Detect runs all detectors and aggregates results
func (dc *DetectorChain) Detect(ctx context.Context, pkt *capture.ParsedPacket) ([]*event.Event, error) {
    var events []*event.Event

    for _, d := range dc.detectors {
        if !d.Enabled() {
            continue
        }

        detected, err := d.Detect(ctx, pkt)
        if err != nil {
            return nil, err
        }

        events = append(events, detected...)
    }

    return events, nil
}
```

### 4.3 Logger Interface

```go
package logger

import (
    "context"
    "io"

    "maltrail/event"
)

// EventLogger is the interface for event logging
type EventLogger interface {
    // Log logs an event
    Log(ctx context.Context, evt *event.Event) error

    // Flush flushes buffered events
    Flush() error

    // Close closes the logger
    Close() error
}

// MultiLogger logs to multiple destinations
type MultiLogger struct {
    loggers []EventLogger
}

// FileLogger logs events to daily rotating files
type FileLogger struct {
    logDir      string
    currentFile io.WriteCloser
    currentDate string
}

// RemoteLogger sends events to a remote server via UDP
type RemoteLogger struct {
    address string
    conn    net.PacketConn
}

// SyslogLogger sends events in CEF format to syslog
type SyslogLogger struct {
    address  string
    hostname string
    conn     net.Conn
}

// LogstashLogger sends events in JSON format to Logstash
type LogstashLogger struct {
    address string
    conn    net.Conn
}

// ConsoleLogger prints events to stdout/stderr
type ConsoleLogger struct {
    writer io.Writer
    color  bool
}

// CondensingLogger aggregates related events before logging
type CondensingLogger struct {
    inner       EventLogger
    batches     map[string]*event.EventBatch
    flushPeriod time.Duration
    mu          sync.Mutex
}
```

### 4.4 Server Interfaces

```go
package server

import (
    "context"
    "net/http"
    "time"
)

// Session represents a user session
type Session struct {
    ID         string
    Username   string
    UID        int
    NetFilters []string
    MaskCustom bool
    Expiration time.Time
    ClientIP   string
}

// SessionStore manages user sessions
type SessionStore interface {
    // Get retrieves a session by ID
    Get(id string) (*Session, bool)

    // Set stores a session
    Set(session *Session)

    // Delete removes a session
    Delete(id string)

    // Cleanup removes expired sessions
    Cleanup()
}

// Authenticator handles user authentication
type Authenticator interface {
    // Authenticate validates credentials and returns a session
    Authenticate(username, hash, nonce string, clientIP string) (*Session, error)

    // ValidateSession validates an existing session
    ValidateSession(sessionID, clientIP string) (*Session, error)
}

// EventStore provides access to logged events
type EventStore interface {
    // GetEvents retrieves events for a date range
    GetEvents(ctx context.Context, start, end time.Time, offset, limit int64) ([]byte, int64, error)

    // GetCounts returns event counts by date
    GetCounts(ctx context.Context, start, end time.Time) (map[int64]int, error)
}

// IPCATLookup provides IP categorization
type IPCATLookup interface {
    // Lookup returns the category for an IP address
    Lookup(ip string) (string, error)

    // IsWorstASN checks if IP belongs to a worst ASN
    IsWorstASN(ip string) (string, bool)
}
```

### 4.5 Plugin Interface

```go
package plugin

import (
    "maltrail/capture"
    "maltrail/event"
)

// Plugin is the interface for event plugins
type Plugin interface {
    // Name returns the plugin name
    Name() string

    // OnEvent is called for each detected event
    OnEvent(evt *event.Event, pkt *capture.ParsedPacket) error

    // Close cleans up plugin resources
    Close() error
}

// PluginManager manages loaded plugins
type PluginManager struct {
    plugins []Plugin
}

// Register adds a plugin
func (pm *PluginManager) Register(p Plugin) {
    pm.plugins = append(pm.plugins, p)
}

// NotifyAll notifies all plugins of an event
func (pm *PluginManager) NotifyAll(evt *event.Event, pkt *capture.ParsedPacket) {
    for _, p := range pm.plugins {
        p.OnEvent(evt, pkt)
    }
}
```

---

## 5. Concurrency Design

### 5.1 Worker Pool Architecture

```mermaid
graph TB
    subgraph "Packet Capture"
        PC[PacketCapture]
        PQ[Packet Channel]
    end

    subgraph "Worker Pool"
        W1[Worker 1]
        W2[Worker 2]
        W3[Worker 3]
        WN[Worker N]
    end

    subgraph "Event Processing"
        EQ[Event Channel]
        EL[Event Logger]
    end

    PC --> PQ
    PQ --> W1
    PQ --> W2
    PQ --> W3
    PQ --> WN

    W1 --> EQ
    W2 --> EQ
    W3 --> EQ
    WN --> EQ

    EQ --> EL
```

### 5.2 Processor Implementation

```go
package processor

import (
    "context"
    "runtime"
    "sync"

    "maltrail/capture"
    "maltrail/detection"
    "maltrail/event"
    "maltrail/logger"
)

// Processor coordinates packet processing workers
type Processor struct {
    workerCount int
    detector    detection.Detector
    logger      logger.EventLogger

    packetCh chan *capture.ParsedPacket
    eventCh  chan *event.Event

    wg sync.WaitGroup
}

// ProcessorConfig holds processor configuration
type ProcessorConfig struct {
    WorkerCount    int
    PacketBuffer   int
    EventBuffer    int
}

// NewProcessor creates a new packet processor
func NewProcessor(cfg ProcessorConfig, detector detection.Detector, log logger.EventLogger) *Processor {
    if cfg.WorkerCount <= 0 {
        cfg.WorkerCount = runtime.NumCPU()
    }
    if cfg.PacketBuffer <= 0 {
        cfg.PacketBuffer = 10000
    }
    if cfg.EventBuffer <= 0 {
        cfg.EventBuffer = 1000
    }

    return &Processor{
        workerCount: cfg.WorkerCount,
        detector:    detector,
        logger:      log,
        packetCh:    make(chan *capture.ParsedPacket, cfg.PacketBuffer),
        eventCh:     make(chan *event.Event, cfg.EventBuffer),
    }
}

// Start begins processing packets
func (p *Processor) Start(ctx context.Context) {
    // Start workers
    for i := 0; i < p.workerCount; i++ {
        p.wg.Add(1)
        go p.worker(ctx, i)
    }

    // Start event logger
    p.wg.Add(1)
    go p.eventLogger(ctx)
}

// Submit submits a packet for processing
func (p *Processor) Submit(pkt *capture.ParsedPacket) {
    select {
    case p.packetCh <- pkt:
    default:
        // Buffer full, drop packet
    }
}

// Wait waits for all workers to finish
func (p *Processor) Wait() {
    close(p.packetCh)
    p.wg.Wait()
}

func (p *Processor) worker(ctx context.Context, id int) {
    defer p.wg.Done()

    for {
        select {
        case <-ctx.Done():
            return

        case pkt, ok := <-p.packetCh:
            if !ok {
                return
            }

            events, err := p.detector.Detect(ctx, pkt)
            if err != nil {
                continue
            }

            for _, evt := range events {
                select {
                case p.eventCh <- evt:
                case <-ctx.Done():
                    return
                }
            }
        }
    }
}

func (p *Processor) eventLogger(ctx context.Context) {
    defer p.wg.Done()
    defer close(p.eventCh)

    for {
        select {
        case <-ctx.Done():
            return

        case evt, ok := <-p.eventCh:
            if !ok {
                return
            }

            p.logger.Log(ctx, evt)
        }
    }
}
```

### 5.3 Connection Tracker (Thread-Safe)

```go
package detection

import (
    "net"
    "sync"
    "time"
)

// ConnectionKey identifies a connection
type ConnectionKey struct {
    SrcIP   string
    DstIP   string
    DstPort uint16
}

// ConnectionTracker tracks connection patterns for heuristic detection
type ConnectionTracker struct {
    mu sync.RWMutex

    // portScans tracks ports per src-dst pair
    portScans map[string]map[uint16]time.Time

    // infections tracks dst IPs per src-port pair
    infections map[string]map[string]time.Time

    // cleanupInterval is the interval for cleaning old entries
    cleanupInterval time.Duration

    // entryTTL is the time-to-live for entries
    entryTTL time.Duration
}

// NewConnectionTracker creates a new connection tracker
func NewConnectionTracker(cleanupInterval, entryTTL time.Duration) *ConnectionTracker {
    ct := &ConnectionTracker{
        portScans:       make(map[string]map[uint16]time.Time),
        infections:      make(map[string]map[string]time.Time),
        cleanupInterval: cleanupInterval,
        entryTTL:        entryTTL,
    }

    go ct.cleanupLoop()

    return ct
}

// RecordConnection records a connection for tracking
func (ct *ConnectionTracker) RecordConnection(srcIP, dstIP net.IP, dstPort uint16, ts time.Time) {
    ct.mu.Lock()
    defer ct.mu.Unlock()

    // Track port scanning (src -> dst, different ports)
    key := srcIP.String() + "~" + dstIP.String()
    if ct.portScans[key] == nil {
        ct.portScans[key] = make(map[uint16]time.Time)
    }
    ct.portScans[key][dstPort] = ts

    // Track infection spreading (src + port -> different dsts)
    portKey := srcIP.String() + "~" + string(dstPort)
    if ct.infections[portKey] == nil {
        ct.infections[portKey] = make(map[string]time.Time)
    }
    ct.infections[portKey][dstIP.String()] = ts
}

// CheckPortScan checks if source is port scanning destination
func (ct *ConnectionTracker) CheckPortScan(srcIP, dstIP net.IP, threshold int) bool {
    ct.mu.RLock()
    defer ct.mu.RUnlock()

    key := srcIP.String() + "~" + dstIP.String()
    return len(ct.portScans[key]) > threshold
}

// CheckInfection checks if source is spreading infection
func (ct *ConnectionTracker) CheckInfection(srcIP net.IP, port uint16, threshold int) bool {
    ct.mu.RLock()
    defer ct.mu.RUnlock()

    key := srcIP.String() + "~" + string(port)
    return len(ct.infections[key]) > threshold
}

func (ct *ConnectionTracker) cleanupLoop() {
    ticker := time.NewTicker(ct.cleanupInterval)
    defer ticker.Stop()

    for range ticker.C {
        ct.cleanup()
    }
}

func (ct *ConnectionTracker) cleanup() {
    ct.mu.Lock()
    defer ct.mu.Unlock()

    now := time.Now()
    cutoff := now.Add(-ct.entryTTL)

    // Cleanup port scans
    for key, ports := range ct.portScans {
        for port, ts := range ports {
            if ts.Before(cutoff) {
                delete(ports, port)
            }
        }
        if len(ports) == 0 {
            delete(ct.portScans, key)
        }
    }

    // Cleanup infections
    for key, dsts := range ct.infections {
        for dst, ts := range dsts {
            if ts.Before(cutoff) {
                delete(dsts, dst)
            }
        }
        if len(dsts) == 0 {
            delete(ct.infections, key)
        }
    }
}
```

---

## 6. HTTP Server Design

### 6.1 Server Structure

```go
package server

import (
    "context"
    "crypto/tls"
    "net/http"
    "time"

    "github.com/go-chi/chi/v5"
    "github.com/go-chi/chi/v5/middleware"
)

// Server is the HTTP/HTTPS server
type Server struct {
    config        *ServerConfig
    router        chi.Router
    httpServer    *http.Server
    sessionStore  SessionStore
    authenticator Authenticator
    eventStore    EventStore
    trailsDB      *trails.TrailsDB
    ipcatLookup   IPCATLookup
}

// NewServer creates a new server instance
func NewServer(cfg *ServerConfig) *Server {
    s := &Server{
        config:       cfg,
        sessionStore: NewMemorySessionStore(),
    }

    s.setupRouter()

    return s
}

func (s *Server) setupRouter() {
    r := chi.NewRouter()

    // Middleware
    r.Use(middleware.RequestID)
    r.Use(middleware.RealIP)
    r.Use(middleware.Logger)
    r.Use(middleware.Recoverer)
    r.Use(middleware.Compress(5))
    r.Use(middleware.Timeout(60 * time.Second))

    // Public routes
    r.Post("/login", s.handleLogin)
    r.Get("/ping", s.handlePing)
    r.Get("/trails", s.handleTrails)

    // Protected routes
    r.Group(func(r chi.Router) {
        r.Use(s.authMiddleware)

        r.Get("/logout", s.handleLogout)
        r.Get("/whoami", s.handleWhoami)
        r.Get("/events", s.handleEvents)
        r.Get("/counts", s.handleCounts)
        r.Get("/check_ip", s.handleCheckIP)
        r.Get("/fail2ban", s.handleFail2Ban)
        r.Get("/blacklist/*", s.handleBlacklist)
    })

    // Static files
    r.Handle("/*", http.FileServer(http.Dir(s.config.HTMLDir)))

    s.router = r
}

// Start starts the HTTP server
func (s *Server) Start(ctx context.Context) error {
    addr := fmt.Sprintf("%s:%d", s.config.HTTPAddress, s.config.HTTPPort)

    s.httpServer = &http.Server{
        Addr:         addr,
        Handler:      s.router,
        ReadTimeout:  15 * time.Second,
        WriteTimeout: 15 * time.Second,
        IdleTimeout:  60 * time.Second,
    }

    if s.config.UseSSL {
        tlsConfig := &tls.Config{
            MinVersion: tls.VersionTLS12,
        }
        s.httpServer.TLSConfig = tlsConfig

        return s.httpServer.ListenAndServeTLS(
            s.config.SSLCertFile,
            s.config.SSLKeyFile,
        )
    }

    return s.httpServer.ListenAndServe()
}

// Shutdown gracefully shuts down the server
func (s *Server) Shutdown(ctx context.Context) error {
    return s.httpServer.Shutdown(ctx)
}
```

### 6.2 Authentication Middleware

```go
package server

import (
    "context"
    "net/http"
    "strings"
)

type contextKey string

const sessionContextKey contextKey = "session"

func (s *Server) authMiddleware(next http.Handler) http.Handler {
    return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
        // Get session cookie
        cookie, err := r.Cookie(SessionCookieName)
        if err != nil {
            http.Error(w, "Unauthorized", http.StatusUnauthorized)
            return
        }

        // Validate session
        session, ok := s.sessionStore.Get(cookie.Value)
        if !ok || session.Expiration.Before(time.Now()) {
            http.Error(w, "Unauthorized", http.StatusUnauthorized)
            return
        }

        // Check client IP
        clientIP := strings.Split(r.RemoteAddr, ":")[0]
        if session.ClientIP != clientIP {
            http.Error(w, "Unauthorized", http.StatusUnauthorized)
            return
        }

        // Add session to context
        ctx := context.WithValue(r.Context(), sessionContextKey, session)
        next.ServeHTTP(w, r.WithContext(ctx))
    })
}

func getSession(ctx context.Context) *Session {
    session, _ := ctx.Value(sessionContextKey).(*Session)
    return session
}
```

---

## 7. Trail Update System

### 7.1 Feed Interface

```go
package feeds

import (
    "context"

    "maltrail/trails"
)

// Feed is the interface for threat intelligence feeds
type Feed interface {
    // Name returns the feed name
    Name() string

    // URL returns the feed URL
    URL() string

    // Fetch retrieves trails from the feed
    Fetch(ctx context.Context) (map[string]*trails.Trail, error)

    // Enabled returns whether the feed is enabled
    Enabled() bool
}

// BaseFeed provides common feed functionality
type BaseFeed struct {
    name      string
    url       string
    checkStr  string
    info      string
    reference string
    enabled   bool
}

// FeedManager manages threat intelligence feeds
type FeedManager struct {
    feeds       []Feed
    trailsDB    *trails.TrailsDB
    httpClient  *http.Client
    updatePeriod time.Duration
}

// NewFeedManager creates a new feed manager
func NewFeedManager(trailsDB *trails.TrailsDB, updatePeriod time.Duration) *FeedManager {
    return &FeedManager{
        feeds:        make([]Feed, 0),
        trailsDB:     trailsDB,
        httpClient:   &http.Client{Timeout: 30 * time.Second},
        updatePeriod: updatePeriod,
    }
}

// RegisterFeed registers a feed
func (fm *FeedManager) RegisterFeed(feed Feed) {
    fm.feeds = append(fm.feeds, feed)
}

// Update fetches and updates all feeds
func (fm *FeedManager) Update(ctx context.Context) error {
    var wg sync.WaitGroup
    results := make(chan map[string]*trails.Trail, len(fm.feeds))
    errors := make(chan error, len(fm.feeds))

    for _, feed := range fm.feeds {
        if !feed.Enabled() {
            continue
        }

        wg.Add(1)
        go func(f Feed) {
            defer wg.Done()

            trails, err := f.Fetch(ctx)
            if err != nil {
                errors <- err
                return
            }

            results <- trails
        }(feed)
    }

    go func() {
        wg.Wait()
        close(results)
        close(errors)
    }()

    // Merge results
    for trailMap := range results {
        for k, v := range trailMap {
            fm.trailsDB.Set(k, v)
        }
    }

    return nil
}

// StartAutoUpdate starts automatic feed updates
func (fm *FeedManager) StartAutoUpdate(ctx context.Context) {
    ticker := time.NewTicker(fm.updatePeriod)
    defer ticker.Stop()

    // Initial update
    fm.Update(ctx)

    for {
        select {
        case <-ctx.Done():
            return
        case <-ticker.C:
            fm.Update(ctx)
        }
    }
}
```

### 7.2 Example Feed Implementation

```go
package feeds

import (
    "bufio"
    "context"
    "net/http"
    "strings"

    "maltrail/trails"
)

// AlienVaultFeed fetches trails from AlienVault
type AlienVaultFeed struct {
    BaseFeed
    httpClient *http.Client
}

// NewAlienVaultFeed creates a new AlienVault feed
func NewAlienVaultFeed(client *http.Client) *AlienVaultFeed {
    return &AlienVaultFeed{
        BaseFeed: BaseFeed{
            name:      "alienvault",
            url:       "https://reputation.alienvault.com/reputation.generic",
            checkStr:  "# Malicious",
            info:      "bad reputation",
            reference: "alienvault.com",
            enabled:   true,
        },
        httpClient: client,
    }
}

// Fetch retrieves trails from AlienVault
func (f *AlienVaultFeed) Fetch(ctx context.Context) (map[string]*trails.Trail, error) {
    req, err := http.NewRequestWithContext(ctx, "GET", f.url, nil)
    if err != nil {
        return nil, err
    }

    resp, err := f.httpClient.Do(req)
    if err != nil {
        return nil, err
    }
    defer resp.Body.Close()

    result := make(map[string]*trails.Trail)
    scanner := bufio.NewScanner(resp.Body)

    for scanner.Scan() {
        line := strings.TrimSpace(scanner.Text())
        if line == "" || strings.HasPrefix(line, "#") {
            continue
        }

        if strings.Contains(line, " # ") {
            parts := strings.SplitN(line, " # ", 2)
            ip := parts[0]

            // Skip scanning IPs (too many false positives)
            reason := strings.ToLower(strings.Fields(parts[1])[0])
            if reason == "scanning" {
                continue
            }

            result[ip] = &trails.Trail{
                Value:     ip,
                Info:      f.info,
                Reference: f.reference,
            }
        }
    }

    return result, scanner.Err()
}
```

---

## 8. Project Structure

```
maltrail-go/
├── cmd/
│   ├── sensor/
│   │   └── main.go           # Sensor entry point
│   └── server/
│       └── main.go           # Server entry point
├── internal/
│   ├── capture/
│   │   ├── capture.go        # Packet capture interfaces
│   │   ├── live.go           # Live capture implementation
│   │   ├── offline.go        # PCAP file reading
│   │   └── parser.go         # Packet parsing
│   ├── config/
│   │   ├── config.go         # Configuration types
│   │   └── loader.go         # Configuration loading
│   ├── detection/
│   │   ├── detector.go       # Detector interfaces
│   │   ├── trail.go          # Trail-based detection
│   │   ├── heuristic.go      # Heuristic detection
│   │   ├── tracker.go        # Connection tracking
│   │   └── patterns.go       # Attack pattern regexes
│   ├── event/
│   │   ├── event.go          # Event types
│   │   └── batch.go          # Event batching
│   ├── feeds/
│   │   ├── feed.go           # Feed interfaces
│   │   ├── manager.go        # Feed manager
│   │   ├── alienvault.go     # AlienVault feed
│   │   ├── urlhaus.go        # URLhaus feed
│   │   └── ...               # Other feeds
│   ├── logger/
│   │   ├── logger.go         # Logger interfaces
│   │   ├── file.go           # File logger
│   │   ├── remote.go         # Remote UDP logger
│   │   ├── syslog.go         # Syslog logger
│   │   ├── logstash.go       # Logstash logger
│   │   └── condenser.go      # Event condensing
│   ├── processor/
│   │   ├── processor.go      # Packet processor
│   │   └── pool.go           # Worker pool
│   ├── server/
│   │   ├── server.go         # HTTP server
│   │   ├── handlers.go       # API handlers
│   │   ├── middleware.go     # HTTP middleware
│   │   ├── session.go        # Session management
│   │   └── auth.go           # Authentication
│   ├── trails/
│   │   ├── trails.go         # Trails database
│   │   ├── whitelist.go      # Whitelist management
│   │   └── ipcat.go          # IPCAT integration
│   └── plugin/
│       ├── plugin.go         # Plugin interfaces
│       └── manager.go        # Plugin manager
├── pkg/
│   ├── addr/
│   │   └── addr.go           # IP address utilities
│   └── entropy/
│       └── entropy.go        # Entropy calculation
├── web/
│   ├── static/               # Static web assets
│   └── templates/            # HTML templates
├── configs/
│   └── maltrail.yaml         # Default configuration
├── go.mod
├── go.sum
└── Makefile
```

---

## 9. Build and Deployment

### 9.1 Makefile

```makefile
.PHONY: build test clean sensor server all

BINARY_DIR=bin
GO=go
GOFLAGS=-ldflags="-s -w"

all: sensor server

sensor:
	$(GO) build $(GOFLAGS) -o $(BINARY_DIR)/maltrail-sensor ./cmd/sensor

server:
	$(GO) build $(GOFLAGS) -o $(BINARY_DIR)/maltrail-server ./cmd/server

test:
	$(GO) test -v -race ./...

bench:
	$(GO) test -bench=. -benchmem ./...

clean:
	rm -rf $(BINARY_DIR)

deps:
	$(GO) mod download
	$(GO) mod tidy

lint:
	golangci-lint run ./...
```

### 9.2 Docker Support

```dockerfile
# Build stage
FROM golang:1.22-alpine AS builder

RUN apk add --no-cache libpcap-dev gcc musl-dev

WORKDIR /app
COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=1 go build -o /maltrail-sensor ./cmd/sensor
RUN CGO_ENABLED=0 go build -o /maltrail-server ./cmd/server

# Sensor image
FROM alpine:3.19 AS sensor
RUN apk add --no-cache libpcap
COPY --from=builder /maltrail-sensor /usr/local/bin/
ENTRYPOINT ["maltrail-sensor"]

# Server image
FROM alpine:3.19 AS server
COPY --from=builder /maltrail-server /usr/local/bin/
COPY web/ /app/web/
ENTRYPOINT ["maltrail-server"]
```

---

## 10. Performance Considerations

### 10.1 Optimizations

1. **Zero-copy packet parsing** using gopacket's `DecodingLayerParser`
2. **Object pooling** for frequently allocated structures
3. **Lock-free data structures** where possible (sync/atomic)
4. **Batch processing** for event logging
5. **LRU caching** for trail lookups and results
6. **Memory-mapped files** for large trail databases

### 10.2 Benchmarks Targets

| Operation | Target | Notes |
|-----------|--------|-------|
| Packet parsing | <1μs | Using pre-allocated parsers |
| Trail lookup | <100ns | Hash map with string interning |
| Event logging | <10μs | Buffered async writes |
| HTTP API response | <10ms | Cached results |
| Memory per 1M trails | <100MB | Compressed storage |

---

## 11. Dependencies

```go
// go.mod
module maltrail

go 1.22

require (
    github.com/google/gopacket v1.1.19
    github.com/go-chi/chi/v5 v5.0.12
    github.com/spf13/viper v1.18.2
    github.com/spf13/cobra v1.8.0
    github.com/rs/zerolog v1.32.0
    github.com/mattn/go-sqlite3 v1.14.22
    gopkg.in/yaml.v3 v3.0.1
)
```
