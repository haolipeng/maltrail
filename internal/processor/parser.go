package processor

import (
	"bytes"
	"fmt"
	"strings"

	"github.com/google/gopacket"
	"github.com/google/gopacket/layers"

	"maltrail/internal/capture"
	"maltrail/internal/event"
)

// Parser parses protocol layers from packets
type Parser struct {
	// Pre-allocated layer objects for zero-copy parsing
	eth  layers.Ethernet
	ip4  layers.IPv4
	ip6  layers.IPv6
	tcp  layers.TCP
	udp  layers.UDP
	dns  layers.DNS
	icmp layers.ICMPv4

	decoded []gopacket.LayerType
	parser  *gopacket.DecodingLayerParser
}

// NewParser creates a new protocol parser
func NewParser() *Parser {
	p := &Parser{
		decoded: make([]gopacket.LayerType, 0, 10),
	}

	// Create decoding layer parser
	p.parser = gopacket.NewDecodingLayerParser(
		layers.LayerTypeEthernet,
		&p.eth,
		&p.ip4,
		&p.ip6,
		&p.tcp,
		&p.udp,
		&p.dns,
		&p.icmp,
	)
	p.parser.IgnoreUnsupported = true

	return p
}

// Parse parses protocol layers from a packet and fills in protocol-specific info
func (p *Parser) Parse(pkt *capture.PacketInfo) error {
	if pkt.Payload == nil || len(pkt.Payload) == 0 {
		return nil
	}

	// Parse DNS if it's a DNS packet (port 53)
	if pkt.DstPort == 53 || pkt.SrcPort == 53 {
		if pkt.Protocol == event.ProtocolUDP {
			return p.parseDNS(pkt)
		}
	}

	// Parse HTTP if it's HTTP traffic (port 80 or 443)
	if pkt.Protocol == event.ProtocolTCP {
		if pkt.DstPort == 80 || pkt.DstPort == 443 || pkt.SrcPort == 80 || pkt.SrcPort == 443 {
			return p.parseHTTP(pkt)
		}
	}

	return nil
}

// parseDNS parses DNS protocol information
func (p *Parser) parseDNS(pkt *capture.PacketInfo) error {
	if len(pkt.Payload) < 12 {
		// DNS header is at least 12 bytes
		return fmt.Errorf("payload too short for DNS")
	}

	// Reset DNS layer
	p.dns = layers.DNS{}

	// Try to decode DNS
	if err := p.dns.DecodeFromBytes(pkt.Payload, gopacket.NilDecodeFeedback); err != nil {
		return err
	}

	// Create DNS info
	dnsInfo := &capture.DNSInfo{
		IsResponse:   p.dns.QR,
		ResponseCode: uint8(p.dns.ResponseCode),
	}

	// Extract queries
	if len(p.dns.Questions) > 0 {
		question := p.dns.Questions[0]
		dnsInfo.Query = string(question.Name)
		dnsInfo.QueryType = question.Type.String()

		// Update protocol to DNS
		pkt.Protocol = event.ProtocolDNS
	}

	pkt.DNS = dnsInfo
	return nil
}

// parseHTTP parses HTTP protocol information
func (p *Parser) parseHTTP(pkt *capture.PacketInfo) error {
	payload := pkt.Payload

	// Check if payload looks like HTTP
	if !bytes.HasPrefix(payload, []byte("GET ")) &&
		!bytes.HasPrefix(payload, []byte("POST ")) &&
		!bytes.HasPrefix(payload, []byte("HEAD ")) &&
		!bytes.HasPrefix(payload, []byte("PUT ")) &&
		!bytes.HasPrefix(payload, []byte("DELETE ")) &&
		!bytes.HasPrefix(payload, []byte("OPTIONS ")) &&
		!bytes.HasPrefix(payload, []byte("HTTP/")) {
		return nil
	}

	// Update protocol
	if pkt.DstPort == 443 || pkt.SrcPort == 443 {
		pkt.Protocol = event.ProtocolHTTPS
	} else {
		pkt.Protocol = event.ProtocolHTTP
	}

	httpInfo := &capture.HTTPInfo{}

	// Parse HTTP request/response
	lines := bytes.Split(payload, []byte("\r\n"))
	if len(lines) == 0 {
		return nil
	}

	// Parse request line (e.g., "GET /path HTTP/1.1")
	requestLine := string(lines[0])
	parts := strings.Split(requestLine, " ")

	if len(parts) >= 3 {
		// This is an HTTP request
		httpInfo.Method = parts[0]
		httpInfo.URI = parts[1]

		// Parse headers
		for i := 1; i < len(lines); i++ {
			line := string(lines[i])
			if line == "" {
				break
			}

			// Split header into key and value
			colonIdx := strings.Index(line, ":")
			if colonIdx <= 0 {
				continue
			}

			key := strings.TrimSpace(line[:colonIdx])
			value := strings.TrimSpace(line[colonIdx+1:])

			switch strings.ToLower(key) {
			case "host":
				httpInfo.Host = value
			case "user-agent":
				httpInfo.UserAgent = value
			case "referer":
				httpInfo.Referer = value
			case "content-type":
				httpInfo.ContentType = value
			}
		}
	} else if strings.HasPrefix(requestLine, "HTTP/") {
		// This is an HTTP response
		// Parse response headers similarly
		for i := 1; i < len(lines); i++ {
			line := string(lines[i])
			if line == "" {
				break
			}

			colonIdx := strings.Index(line, ":")
			if colonIdx <= 0 {
				continue
			}

			key := strings.TrimSpace(line[:colonIdx])
			value := strings.TrimSpace(line[colonIdx+1:])

			switch strings.ToLower(key) {
			case "content-type":
				httpInfo.ContentType = value
			}
		}
	}

	pkt.HTTP = httpInfo
	return nil
}
