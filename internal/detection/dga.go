package detection

import (
	"math"
	"strings"
	"unicode"

	"maltrail/internal/capture"
	"maltrail/internal/event"
)

const (
	// DGA detection thresholds
	minDGALength    = 10  // Minimum length for DGA domain
	maxDGALength    = 30  // Maximum normal domain length
	minEntropyScore = 3.0 // Minimum entropy score for DGA
)

// DGADetector detects domain generation algorithm (DGA) domains
type DGADetector struct {
	// No state needed for DGA detection (stateless)
}

// NewDGADetector creates a new DGA detector
func NewDGADetector() *DGADetector {
	return &DGADetector{}
}

// Detect checks if a domain looks like a DGA-generated domain
func (d *DGADetector) Detect(pkt *capture.PacketInfo, sensorName string) *event.Event {
	if pkt.DNS == nil || pkt.DNS.Query == "" {
		return nil
	}

	query := strings.ToLower(pkt.DNS.Query)

	// Extract subdomain (everything before the base domain)
	subdomain := extractSubdomain(query)
	if subdomain == "" {
		return nil
	}

	// Check DGA characteristics
	if isDGADomain(subdomain) {
		evt := event.NewEvent(event.EventTypeHeuristic, event.SeverityMedium, sensorName)
		evt.SourceIP = pkt.SrcIP
		evt.DestIP = pkt.DstIP
		evt.Protocol = event.ProtocolDNS
		evt.HeuristicType = "dga_domain"
		evt.HeuristicReason = "Domain matches DGA pattern (high entropy, unusual length)"
		evt.DNSQuery = query

		return evt
	}

	return nil
}

// isDGADomain checks if a domain exhibits DGA characteristics
func isDGADomain(domain string) bool {
	// Check length
	if len(domain) < minDGALength || len(domain) > maxDGALength {
		return false
	}

	// Calculate entropy
	entropy := calculateEntropy(domain)
	if entropy < minEntropyScore {
		return false
	}

	// Check for unusual character patterns
	digitCount := 0
	letterCount := 0
	consonantCount := 0

	for _, ch := range domain {
		if unicode.IsDigit(ch) {
			digitCount++
		} else if unicode.IsLetter(ch) {
			letterCount++
			if !isVowel(ch) {
				consonantCount++
			}
		}
	}

	// High digit to letter ratio is suspicious
	if letterCount > 0 && float64(digitCount)/float64(letterCount) > 0.3 {
		return true
	}

	// High consonant ratio is suspicious (normal domains have ~60% consonants)
	if letterCount > 0 && float64(consonantCount)/float64(letterCount) > 0.8 {
		return true
	}

	return false
}

// calculateEntropy calculates Shannon entropy of a string
func calculateEntropy(s string) float64 {
	if len(s) == 0 {
		return 0
	}

	// Count character frequencies
	freq := make(map[rune]int)
	for _, ch := range s {
		freq[ch]++
	}

	// Calculate entropy
	var entropy float64
	length := float64(len(s))

	for _, count := range freq {
		p := float64(count) / length
		entropy -= p * math.Log2(p)
	}

	return entropy
}

// isVowel checks if a character is a vowel
func isVowel(ch rune) bool {
	ch = unicode.ToLower(ch)
	return ch == 'a' || ch == 'e' || ch == 'i' || ch == 'o' || ch == 'u'
}

// extractSubdomain extracts the subdomain part from a full domain
// e.g., "abc123xyz.example.com" -> "abc123xyz"
func extractSubdomain(domain string) string {
	// Remove trailing dot
	domain = strings.TrimSuffix(domain, ".")

	parts := strings.Split(domain, ".")
	if len(parts) < 3 {
		// No subdomain, just domain.tld
		if len(parts) == 2 {
			return parts[0]
		}
		return ""
	}

	// Return the leftmost part (subdomain)
	return parts[0]
}
