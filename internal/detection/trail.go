package detection

import (
	"strings"

	"maltrail/internal/capture"
	"maltrail/internal/event"
	"maltrail/internal/trails"
)

// detectTrails performs trail-based detection
func (d *Detector) detectTrails(pkt *capture.PacketInfo) []*event.Event {
	var events []*event.Event

	// 1. Check source IP
	if pkt.SrcIP != nil {
		if trail, found := d.checkIP(pkt.SrcIP.String()); found {
			evt := d.createTrailEvent(pkt, trail, pkt.SrcIP.String(), "source_ip")
			events = append(events, evt)
		}
	}

	// 2. Check destination IP
	if pkt.DstIP != nil {
		if trail, found := d.checkIP(pkt.DstIP.String()); found {
			evt := d.createTrailEvent(pkt, trail, pkt.DstIP.String(), "dest_ip")
			events = append(events, evt)
		}
	}

	// 3. Check DNS query
	if pkt.DNS != nil && pkt.DNS.Query != "" {
		if trail, matchedValue, found := d.checkDomain(pkt.DNS.Query); found {
			evt := d.createTrailEvent(pkt, trail, matchedValue, "dns_query")
			evt.DNSQuery = pkt.DNS.Query
			evt.DNSQueryType = pkt.DNS.QueryType
			events = append(events, evt)
		}
	}

	// 4. Check HTTP Host header
	if pkt.HTTP != nil && pkt.HTTP.Host != "" {
		if trail, matchedValue, found := d.checkDomain(pkt.HTTP.Host); found {
			evt := d.createTrailEvent(pkt, trail, matchedValue, "http_host")
			evt.HTTPHost = pkt.HTTP.Host
			evt.HTTPURI = pkt.HTTP.URI
			evt.HTTPMethod = pkt.HTTP.Method
			evt.HTTPUserAgent = pkt.HTTP.UserAgent
			events = append(events, evt)
		}
	}

	// 5. Check HTTP URL path
	if pkt.HTTP != nil && pkt.HTTP.Host != "" && pkt.HTTP.URI != "" {
		fullURL := pkt.HTTP.Host + pkt.HTTP.URI
		if trail, found := d.checkURL(fullURL); found {
			evt := d.createTrailEvent(pkt, trail, fullURL, "http_url")
			evt.HTTPHost = pkt.HTTP.Host
			evt.HTTPURI = pkt.HTTP.URI
			evt.HTTPMethod = pkt.HTTP.Method
			evt.HTTPUserAgent = pkt.HTTP.UserAgent
			events = append(events, evt)
		}
	}

	return events
}

// checkIP checks if an IP address matches a trail
func (d *Detector) checkIP(ip string) (*trails.Trail, bool) {
	trail, found := d.trailsDB.Get(ip)
	return trail, found
}

// checkDomain checks if a domain matches a trail (including subdomain matching)
func (d *Detector) checkDomain(domain string) (*trails.Trail, string, bool) {
	// Normalize domain (lowercase)
	domain = strings.ToLower(domain)

	// Remove port if present (e.g., example.com:8080)
	if idx := strings.Index(domain, ":"); idx > 0 {
		domain = domain[:idx]
	}

	// Check exact match first
	if trail, found := d.trailsDB.Get(domain); found {
		return trail, domain, true
	}

	// Check parent domains for subdomain matching
	// e.g., for "www.sub.example.com", check "sub.example.com", then "example.com"
	parts := strings.Split(domain, ".")
	for i := 1; i < len(parts); i++ {
		parentDomain := strings.Join(parts[i:], ".")
		if trail, found := d.trailsDB.Get(parentDomain); found {
			return trail, parentDomain, true
		}
	}

	return nil, "", false
}

// checkURL checks if a URL matches a trail
func (d *Detector) checkURL(url string) (*trails.Trail, bool) {
	// Normalize URL (lowercase)
	url = strings.ToLower(url)

	trail, found := d.trailsDB.Get(url)
	return trail, found
}

// createTrailEvent creates an event for a trail match
func (d *Detector) createTrailEvent(pkt *capture.PacketInfo, trail *trails.Trail, matchedValue, matchType string) *event.Event {
	// Determine severity based on trail info
	severity := event.SeverityHigh

	evt := event.NewEvent(event.EventTypeTrail, severity, d.config.SensorName)

	// Network information
	evt.SourceIP = pkt.SrcIP
	evt.DestIP = pkt.DstIP
	evt.SourcePort = pkt.SrcPort
	evt.DestPort = pkt.DstPort
	evt.Protocol = pkt.Protocol

	// Trail information
	evt.TrailValue = matchedValue
	evt.TrailType = trail.Type.String()
	evt.TrailInfo = trail.Info
	evt.TrailReference = trail.Reference

	// Add metadata
	evt.SetMetadata("match_type", matchType)
	if len(trail.FeedNames) > 0 {
		evt.SetMetadata("feeds", trail.FeedNames)
	}

	return evt
}
