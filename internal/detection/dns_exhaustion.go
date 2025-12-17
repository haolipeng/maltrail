package detection

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"maltrail/internal/capture"
	"maltrail/internal/event"
)

const (
	// DefaultDNSExhaustionThreshold is the default number of subdomains before flagging
	DefaultDNSExhaustionThreshold = 100
)

// DNSExhaustionDetector detects DNS exhaustion/enumeration attacks
type DNSExhaustionDetector struct {
	mu        sync.RWMutex
	threshold int

	// subdomains tracks subdomain queries by base domain
	// key: base domain, value: set of subdomains
	subdomains map[string]map[string]time.Time

	// alerts tracks whether an alert has been sent for a domain
	alerts map[string]bool
}

// NewDNSExhaustionDetector creates a new DNS exhaustion detector
func NewDNSExhaustionDetector() *DNSExhaustionDetector {
	return &DNSExhaustionDetector{
		threshold:  DefaultDNSExhaustionThreshold,
		subdomains: make(map[string]map[string]time.Time),
		alerts:     make(map[string]bool),
	}
}

// Detect checks for DNS exhaustion/enumeration
func (d *DNSExhaustionDetector) Detect(pkt *capture.PacketInfo, sensorName string) *event.Event {
	if pkt.DNS == nil || pkt.DNS.Query == "" {
		return nil
	}

	query := strings.ToLower(pkt.DNS.Query)

	// Extract base domain (last two parts, e.g., example.com from www.sub.example.com)
	baseDomain := extractBaseDomain(query)
	if baseDomain == "" {
		return nil
	}

	d.mu.Lock()
	defer d.mu.Unlock()

	// Get or create subdomain set for this base domain
	if d.subdomains[baseDomain] == nil {
		d.subdomains[baseDomain] = make(map[string]time.Time)
	}

	// Add this subdomain
	d.subdomains[baseDomain][query] = time.Now()

	// Check if we should trigger an alert
	if !d.alerts[baseDomain] && len(d.subdomains[baseDomain]) >= d.threshold {
		d.alerts[baseDomain] = true

		// Create event
		evt := event.NewEvent(event.EventTypeHeuristic, event.SeverityMedium, sensorName)
		evt.SourceIP = pkt.SrcIP
		evt.DestIP = pkt.DstIP
		evt.Protocol = event.ProtocolDNS
		evt.HeuristicType = "dns_exhaustion"
		evt.HeuristicReason = fmt.Sprintf("%d subdomain queries for %s",
			len(d.subdomains[baseDomain]),
			baseDomain)
		evt.DNSQuery = query
		evt.PacketCount = len(d.subdomains[baseDomain])

		return evt
	}

	return nil
}

// Cleanup removes old DNS records
func (d *DNSExhaustionDetector) Cleanup() {
	d.mu.Lock()
	defer d.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-10 * time.Minute)

	// Clean up old subdomain records
	for baseDomain, subdomains := range d.subdomains {
		for subdomain, timestamp := range subdomains {
			if timestamp.Before(cutoff) {
				delete(subdomains, subdomain)
			}
		}

		// If no subdomains left, remove the base domain
		if len(subdomains) == 0 {
			delete(d.subdomains, baseDomain)
			delete(d.alerts, baseDomain)
		}
	}
}

// extractBaseDomain extracts the base domain from a FQDN
// e.g., "www.sub.example.com" -> "example.com"
func extractBaseDomain(domain string) string {
	// Remove trailing dot if present
	domain = strings.TrimSuffix(domain, ".")

	parts := strings.Split(domain, ".")
	if len(parts) < 2 {
		return ""
	}

	// Return last two parts
	return strings.Join(parts[len(parts)-2:], ".")
}
