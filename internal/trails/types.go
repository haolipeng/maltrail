// Package trails provides trail database management for threat intelligence.
package trails

import (
	"sync"
	"time"
)

// TrailType represents the type of trail
type TrailType int

const (
	// TrailTypeUnknown represents an unknown trail type
	TrailTypeUnknown TrailType = iota

	// TrailTypeIP represents an IP address trail
	TrailTypeIP

	// TrailTypeDomain represents a domain name trail
	TrailTypeDomain

	// TrailTypeURL represents a URL trail
	TrailTypeURL
)

// String returns the string representation of a trail type
func (t TrailType) String() string {
	switch t {
	case TrailTypeIP:
		return "ip"
	case TrailTypeDomain:
		return "domain"
	case TrailTypeURL:
		return "url"
	default:
		return "unknown"
	}
}

// Trail represents a single threat intelligence trail entry
type Trail struct {
	// Value is the trail indicator (IP, domain, URL, etc.)
	Value string

	// Type is the trail type
	Type TrailType

	// Info is the descriptive information about the threat
	Info string

	// Reference is the source reference URL
	Reference string

	// FeedNames is the list of feed sources for this trail
	FeedNames []string

	// FirstSeen is when this trail was first observed
	FirstSeen time.Time

	// LastSeen is when this trail was last observed
	LastSeen time.Time
}

// TrailsDB is the main threat intelligence database
type TrailsDB struct {
	// trails stores all trail entries indexed by value
	trails map[string]*Trail

	// mu protects concurrent access to the database
	mu sync.RWMutex

	// stats tracks database statistics
	stats Statistics

	// lastUpdate is when the database was last updated
	lastUpdate time.Time
}

// Statistics holds trail database statistics
type Statistics struct {
	// TotalTrails is the total number of trails
	TotalTrails int

	// IPTrails is the number of IP address trails
	IPTrails int

	// DomainTrails is the number of domain trails
	DomainTrails int

	// URLTrails is the number of URL trails
	URLTrails int

	// LastUpdate is when stats were last computed
	LastUpdate time.Time
}

// NewTrailsDB creates a new trail database
func NewTrailsDB() *TrailsDB {
	return &TrailsDB{
		trails:     make(map[string]*Trail),
		stats:      Statistics{},
		lastUpdate: time.Now(),
	}
}

// Add adds or updates a trail in the database
func (db *TrailsDB) Add(trail *Trail) {
	db.mu.Lock()
	defer db.mu.Unlock()

	now := time.Now()

	// Check if trail already exists
	if existing, ok := db.trails[trail.Value]; ok {
		// Update existing trail
		existing.LastSeen = now
		existing.Info = trail.Info
		existing.Reference = trail.Reference

		// Merge feed names (avoid duplicates)
		feedMap := make(map[string]bool)
		for _, feed := range existing.FeedNames {
			feedMap[feed] = true
		}
		for _, feed := range trail.FeedNames {
			feedMap[feed] = true
		}
		existing.FeedNames = make([]string, 0, len(feedMap))
		for feed := range feedMap {
			existing.FeedNames = append(existing.FeedNames, feed)
		}
	} else {
		// Add new trail
		trail.FirstSeen = now
		trail.LastSeen = now
		db.trails[trail.Value] = trail

		// Update statistics
		db.stats.TotalTrails++
		switch trail.Type {
		case TrailTypeIP:
			db.stats.IPTrails++
		case TrailTypeDomain:
			db.stats.DomainTrails++
		case TrailTypeURL:
			db.stats.URLTrails++
		}
	}
}

// Get retrieves a trail by value
func (db *TrailsDB) Get(value string) (*Trail, bool) {
	db.mu.RLock()
	defer db.mu.RUnlock()

	trail, ok := db.trails[value]
	return trail, ok
}

// Has checks if a trail exists in the database
func (db *TrailsDB) Has(value string) bool {
	db.mu.RLock()
	defer db.mu.RUnlock()

	_, ok := db.trails[value]
	return ok
}

// Remove removes a trail from the database
func (db *TrailsDB) Remove(value string) bool {
	db.mu.Lock()
	defer db.mu.Unlock()

	if trail, ok := db.trails[value]; ok {
		delete(db.trails, value)

		// Update statistics
		db.stats.TotalTrails--
		switch trail.Type {
		case TrailTypeIP:
			db.stats.IPTrails--
		case TrailTypeDomain:
			db.stats.DomainTrails--
		case TrailTypeURL:
			db.stats.URLTrails--
		}
		return true
	}
	return false
}

// Clear removes all trails from the database
func (db *TrailsDB) Clear() {
	db.mu.Lock()
	defer db.mu.Unlock()

	db.trails = make(map[string]*Trail)
	db.stats = Statistics{}
	db.lastUpdate = time.Now()
}

// Count returns the total number of trails
func (db *TrailsDB) Count() int {
	db.mu.RLock()
	defer db.mu.RUnlock()

	return len(db.trails)
}

// Statistics returns the current database statistics
func (db *TrailsDB) Statistics() Statistics {
	db.mu.RLock()
	defer db.mu.RUnlock()

	stats := db.stats
	stats.LastUpdate = time.Now()
	return stats
}

// LastUpdate returns when the database was last updated
func (db *TrailsDB) LastUpdate() time.Time {
	db.mu.RLock()
	defer db.mu.RUnlock()

	return db.lastUpdate
}

// SetLastUpdate sets the last update timestamp
func (db *TrailsDB) SetLastUpdate(t time.Time) {
	db.mu.Lock()
	defer db.mu.Unlock()

	db.lastUpdate = t
}

// ForEach iterates over all trails in the database
// The callback function receives each trail and should return true to continue iteration
func (db *TrailsDB) ForEach(callback func(*Trail) bool) {
	db.mu.RLock()
	defer db.mu.RUnlock()

	for _, trail := range db.trails {
		if !callback(trail) {
			break
		}
	}
}

// Filter returns trails matching the given filter function
func (db *TrailsDB) Filter(filter func(*Trail) bool) []*Trail {
	db.mu.RLock()
	defer db.mu.RUnlock()

	var results []*Trail
	for _, trail := range db.trails {
		if filter(trail) {
			results = append(results, trail)
		}
	}
	return results
}

// GetByType returns all trails of a specific type
func (db *TrailsDB) GetByType(trailType TrailType) []*Trail {
	return db.Filter(func(t *Trail) bool {
		return t.Type == trailType
	})
}
