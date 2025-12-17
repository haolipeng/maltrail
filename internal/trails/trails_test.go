package trails

import (
	"testing"
	"time"
)

func TestNewTrailsDB(t *testing.T) {
	db := NewTrailsDB()

	if db == nil {
		t.Fatal("NewTrailsDB returned nil")
	}

	if db.Count() != 0 {
		t.Errorf("Expected empty database, got count %d", db.Count())
	}

	stats := db.Statistics()
	if stats.TotalTrails != 0 {
		t.Errorf("Expected 0 total trails, got %d", stats.TotalTrails)
	}
}

func TestAddAndGet(t *testing.T) {
	db := NewTrailsDB()

	trail := &Trail{
		Value:     "192.168.1.100",
		Type:      TrailTypeIP,
		Info:      "Test malicious IP",
		Reference: "http://example.com",
		FeedNames: []string{"test-feed"},
	}

	db.Add(trail)

	if db.Count() != 1 {
		t.Errorf("Expected count 1, got %d", db.Count())
	}

	retrieved, ok := db.Get("192.168.1.100")
	if !ok {
		t.Fatal("Trail not found")
	}

	if retrieved.Value != trail.Value {
		t.Errorf("Expected value %s, got %s", trail.Value, retrieved.Value)
	}
	if retrieved.Info != trail.Info {
		t.Errorf("Expected info %s, got %s", trail.Info, retrieved.Info)
	}
}

func TestHas(t *testing.T) {
	db := NewTrailsDB()

	trail := &Trail{
		Value: "malware.example.com",
		Type:  TrailTypeDomain,
		Info:  "Malware domain",
	}

	db.Add(trail)

	if !db.Has("malware.example.com") {
		t.Error("Expected trail to exist")
	}

	if db.Has("notfound.example.com") {
		t.Error("Expected trail not to exist")
	}
}

func TestRemove(t *testing.T) {
	db := NewTrailsDB()

	trail := &Trail{
		Value: "test.example.com",
		Type:  TrailTypeDomain,
		Info:  "Test domain",
	}

	db.Add(trail)

	if !db.Has("test.example.com") {
		t.Fatal("Trail should exist before removal")
	}

	removed := db.Remove("test.example.com")
	if !removed {
		t.Error("Expected Remove to return true")
	}

	if db.Has("test.example.com") {
		t.Error("Trail should not exist after removal")
	}

	if db.Count() != 0 {
		t.Errorf("Expected count 0, got %d", db.Count())
	}
}

func TestUpdateExistingTrail(t *testing.T) {
	db := NewTrailsDB()

	trail1 := &Trail{
		Value:     "192.168.1.100",
		Type:      TrailTypeIP,
		Info:      "Old info",
		FeedNames: []string{"feed1"},
	}

	db.Add(trail1)
	time.Sleep(10 * time.Millisecond)

	trail2 := &Trail{
		Value:     "192.168.1.100",
		Type:      TrailTypeIP,
		Info:      "New info",
		FeedNames: []string{"feed2"},
	}

	db.Add(trail2)

	// Count should still be 1
	if db.Count() != 1 {
		t.Errorf("Expected count 1, got %d", db.Count())
	}

	retrieved, _ := db.Get("192.168.1.100")

	// Info should be updated
	if retrieved.Info != "New info" {
		t.Errorf("Expected updated info, got %s", retrieved.Info)
	}

	// Feed names should be merged
	if len(retrieved.FeedNames) != 2 {
		t.Errorf("Expected 2 feeds, got %d", len(retrieved.FeedNames))
	}

	// LastSeen should be after FirstSeen
	if !retrieved.LastSeen.After(retrieved.FirstSeen) {
		t.Error("Expected LastSeen to be after FirstSeen")
	}
}

func TestStatistics(t *testing.T) {
	db := NewTrailsDB()

	// Add different types of trails
	db.Add(&Trail{Value: "192.168.1.100", Type: TrailTypeIP, Info: "IP 1"})
	db.Add(&Trail{Value: "192.168.1.101", Type: TrailTypeIP, Info: "IP 2"})
	db.Add(&Trail{Value: "malware.com", Type: TrailTypeDomain, Info: "Domain 1"})
	db.Add(&Trail{Value: "http://evil.com/path", Type: TrailTypeURL, Info: "URL 1"})

	stats := db.Statistics()

	if stats.TotalTrails != 4 {
		t.Errorf("Expected 4 total trails, got %d", stats.TotalTrails)
	}
	if stats.IPTrails != 2 {
		t.Errorf("Expected 2 IP trails, got %d", stats.IPTrails)
	}
	if stats.DomainTrails != 1 {
		t.Errorf("Expected 1 domain trail, got %d", stats.DomainTrails)
	}
	if stats.URLTrails != 1 {
		t.Errorf("Expected 1 URL trail, got %d", stats.URLTrails)
	}
}

func TestGetByType(t *testing.T) {
	db := NewTrailsDB()

	db.Add(&Trail{Value: "192.168.1.100", Type: TrailTypeIP, Info: "IP 1"})
	db.Add(&Trail{Value: "192.168.1.101", Type: TrailTypeIP, Info: "IP 2"})
	db.Add(&Trail{Value: "malware.com", Type: TrailTypeDomain, Info: "Domain 1"})

	ipTrails := db.GetByType(TrailTypeIP)
	if len(ipTrails) != 2 {
		t.Errorf("Expected 2 IP trails, got %d", len(ipTrails))
	}

	domainTrails := db.GetByType(TrailTypeDomain)
	if len(domainTrails) != 1 {
		t.Errorf("Expected 1 domain trail, got %d", len(domainTrails))
	}
}

func TestForEach(t *testing.T) {
	db := NewTrailsDB()

	db.Add(&Trail{Value: "test1.com", Type: TrailTypeDomain, Info: "Test 1"})
	db.Add(&Trail{Value: "test2.com", Type: TrailTypeDomain, Info: "Test 2"})
	db.Add(&Trail{Value: "test3.com", Type: TrailTypeDomain, Info: "Test 3"})

	count := 0
	db.ForEach(func(t *Trail) bool {
		count++
		return true
	})

	if count != 3 {
		t.Errorf("Expected to iterate over 3 trails, got %d", count)
	}

	// Test early termination
	count = 0
	db.ForEach(func(t *Trail) bool {
		count++
		return count < 2 // Stop after 2 iterations
	})

	if count != 2 {
		t.Errorf("Expected to iterate over 2 trails, got %d", count)
	}
}

func TestClear(t *testing.T) {
	db := NewTrailsDB()

	db.Add(&Trail{Value: "test1.com", Type: TrailTypeDomain, Info: "Test 1"})
	db.Add(&Trail{Value: "test2.com", Type: TrailTypeDomain, Info: "Test 2"})

	if db.Count() != 2 {
		t.Fatalf("Expected count 2, got %d", db.Count())
	}

	db.Clear()

	if db.Count() != 0 {
		t.Errorf("Expected count 0 after clear, got %d", db.Count())
	}

	stats := db.Statistics()
	if stats.TotalTrails != 0 {
		t.Errorf("Expected 0 total trails after clear, got %d", stats.TotalTrails)
	}
}

func TestTrailTypeString(t *testing.T) {
	tests := []struct {
		trailType TrailType
		expected  string
	}{
		{TrailTypeIP, "ip"},
		{TrailTypeDomain, "domain"},
		{TrailTypeURL, "url"},
		{TrailTypeUnknown, "unknown"},
	}

	for _, tt := range tests {
		if tt.trailType.String() != tt.expected {
			t.Errorf("Expected %s, got %s", tt.expected, tt.trailType.String())
		}
	}
}

func TestInferTrailType(t *testing.T) {
	tests := []struct {
		value    string
		expected TrailType
	}{
		{"192.168.1.100", TrailTypeIP},
		{"2001:db8::1", TrailTypeIP},
		{"example.com", TrailTypeDomain},
		{"http://example.com/path", TrailTypeURL},
		{"https://example.com/path?query=1", TrailTypeURL},
		{"/malicious/path", TrailTypeURL},
	}

	for _, tt := range tests {
		result := inferTrailType(tt.value)
		if result != tt.expected {
			t.Errorf("inferTrailType(%s) = %s, expected %s",
				tt.value, result.String(), tt.expected.String())
		}
	}
}

func TestLoadFromString(t *testing.T) {
	db := NewTrailsDB()

	csvData := `192.168.1.100,Malicious IP,http://example.com/ref,feed1,feed2
example.com,Malware domain,http://example.com/ref2,feed3
http://evil.com/path,Malicious URL,http://example.com/ref3,feed4`

	err := db.LoadFromString(csvData)
	if err != nil {
		t.Fatalf("Failed to load from string: %v", err)
	}

	if db.Count() != 3 {
		t.Errorf("Expected 3 trails, got %d", db.Count())
	}

	// Check first trail
	trail, ok := db.Get("192.168.1.100")
	if !ok {
		t.Fatal("Trail not found")
	}
	if trail.Info != "Malicious IP" {
		t.Errorf("Expected 'Malicious IP', got '%s'", trail.Info)
	}
	if len(trail.FeedNames) != 2 {
		t.Errorf("Expected 2 feed names, got %d", len(trail.FeedNames))
	}
}
