package server

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"maltrail/internal/event"
)

// MemoryStore implements EventStore using in-memory maps with indexes.
type MemoryStore struct {
	// Primary index: events by date
	eventsByDate map[string][]*event.Event

	// Secondary index: events by sensor name and date
	eventsBySensor map[string]map[string][]*event.Event

	// Secondary index: events by source IP
	eventsByIP map[string][]*event.Event

	// Retention period (days)
	maxDays int

	// Concurrency control
	mu sync.RWMutex

	// Statistics
	totalStored   int64
	totalReceived int64
}

// NewMemoryStore creates a new in-memory event store.
func NewMemoryStore(maxDays int) *MemoryStore {
	if maxDays <= 0 {
		maxDays = 7 // Default to 7 days retention
	}

	return &MemoryStore{
		eventsByDate:   make(map[string][]*event.Event),
		eventsBySensor: make(map[string]map[string][]*event.Event),
		eventsByIP:     make(map[string][]*event.Event),
		maxDays:        maxDays,
	}
}

// Store adds a single event to storage.
func (m *MemoryStore) Store(evt *event.Event) error {
	if evt == nil {
		return fmt.Errorf("event cannot be nil")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// Get date key
	dateKey := evt.Timestamp.Format("2006-01-02")

	// Add to primary index
	m.eventsByDate[dateKey] = append(m.eventsByDate[dateKey], evt)

	// Add to sensor index
	if evt.SensorName != "" {
		if m.eventsBySensor[evt.SensorName] == nil {
			m.eventsBySensor[evt.SensorName] = make(map[string][]*event.Event)
		}
		m.eventsBySensor[evt.SensorName][dateKey] = append(m.eventsBySensor[evt.SensorName][dateKey], evt)
	}

	// Add to IP index
	if evt.SourceIP != nil {
		ipKey := evt.SourceIP.String()
		m.eventsByIP[ipKey] = append(m.eventsByIP[ipKey], evt)
	}

	m.totalStored++
	return nil
}

// StoreUDP stores an event received from UDP.
func (m *MemoryStore) StoreUDP(data []byte) error {
	m.totalReceived++

	// Try to parse as JSON
	var evt event.Event
	if err := json.Unmarshal(data, &evt); err != nil {
		// Try to parse as CSV
		csvLine := string(data)
		parsedEvt, err := parseCSVEvent(csvLine)
		if err != nil {
			return fmt.Errorf("failed to parse UDP event: %w", err)
		}
		return m.Store(parsedEvt)
	}

	return m.Store(&evt)
}

// Query retrieves events matching the filter.
func (m *MemoryStore) Query(filter EventFilter) ([]*event.Event, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	// Parse date filter
	dates, err := parseDateFilter(filter.Date)
	if err != nil {
		return nil, err
	}

	var results []*event.Event

	// Query by date(s)
	for _, date := range dates {
		events := m.eventsByDate[date]
		results = append(results, events...)
	}

	// Apply additional filters
	if filter.SensorName != "" || filter.SourceIP != "" {
		results = applyFilters(results, filter)
	}

	// Apply limit and offset
	if filter.Offset > 0 && filter.Offset < len(results) {
		results = results[filter.Offset:]
	}

	if filter.Limit > 0 && filter.Limit < len(results) {
		results = results[:filter.Limit]
	}

	return results, nil
}

// QueryRange supports HTTP Range requests for large result sets.
func (m *MemoryStore) QueryRange(filter EventFilter, start, end int64) ([]byte, int64, error) {
	events, err := m.Query(filter)
	if err != nil {
		return nil, 0, err
	}

	// Convert to CSV
	var builder strings.Builder
	for _, evt := range events {
		builder.WriteString(evt.ToCSV())
		builder.WriteString("\n")
	}

	data := []byte(builder.String())
	totalSize := int64(len(data))

	// Handle range
	if end > totalSize {
		end = totalSize
	}
	if start < totalSize {
		data = data[start:end]
	}

	return data, totalSize, nil
}

// GetCounts returns event counts by date.
func (m *MemoryStore) GetCounts(from, to time.Time) (map[string]int, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	counts := make(map[string]int)

	// Iterate through date range
	for d := from; d.Before(to) || d.Equal(to); d = d.AddDate(0, 0, 1) {
		dateKey := d.Format("2006-01-02")
		if events, exists := m.eventsByDate[dateKey]; exists {
			counts[dateKey] = len(events)
		}
	}

	return counts, nil
}

// Persist writes events to disk.
func (m *MemoryStore) Persist(logDir string) error {
	m.mu.RLock()
	defer m.mu.RUnlock()

	// Create events directory
	eventsDir := filepath.Join(logDir, "events")
	if err := os.MkdirAll(eventsDir, 0755); err != nil {
		return fmt.Errorf("failed to create events directory: %w", err)
	}

	// Write each date to a separate file
	for date, events := range m.eventsByDate {
		filename := filepath.Join(eventsDir, fmt.Sprintf("%s.log", date))

		file, err := os.Create(filename)
		if err != nil {
			return fmt.Errorf("failed to create log file %s: %w", filename, err)
		}

		writer := bufio.NewWriter(file)
		for _, evt := range events {
			jsonData, err := json.Marshal(evt)
			if err != nil {
				continue // Skip invalid events
			}
			writer.Write(jsonData)
			writer.WriteByte('\n')
		}

		writer.Flush()
		file.Close()
	}

	return nil
}

// LoadFromDisk loads events from disk (last N days).
func (m *MemoryStore) LoadFromDisk(logDir string, days int) error {
	eventsDir := filepath.Join(logDir, "events")

	// Check if directory exists
	if _, err := os.Stat(eventsDir); os.IsNotExist(err) {
		return nil // No events directory, nothing to load
	}

	// Load last N days
	now := time.Now()
	for i := 0; i < days; i++ {
		date := now.AddDate(0, 0, -i)
		dateKey := date.Format("2006-01-02")
		filename := filepath.Join(eventsDir, fmt.Sprintf("%s.log", dateKey))

		if err := m.loadFile(filename); err != nil {
			// File might not exist for this date, continue
			continue
		}
	}

	return nil
}

// loadFile loads events from a single JSON Lines file.
func (m *MemoryStore) loadFile(filename string) error {
	file, err := os.Open(filename)
	if err != nil {
		return err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		var evt event.Event
		if err := json.Unmarshal(scanner.Bytes(), &evt); err != nil {
			continue // Skip invalid lines
		}

		m.Store(&evt)
	}

	return scanner.Err()
}

// Cleanup removes events older than retention period.
func (m *MemoryStore) Cleanup() int {
	m.mu.Lock()
	defer m.mu.Unlock()

	cutoffDate := time.Now().AddDate(0, 0, -m.maxDays)
	removed := 0

	// Remove old dates from primary index
	for dateKey := range m.eventsByDate {
		date, err := time.Parse("2006-01-02", dateKey)
		if err != nil {
			continue
		}

		if date.Before(cutoffDate) {
			removed += len(m.eventsByDate[dateKey])
			delete(m.eventsByDate, dateKey)

			// Remove from sensor index
			for sensor := range m.eventsBySensor {
				delete(m.eventsBySensor[sensor], dateKey)
			}
		}
	}

	// Rebuild IP index (remove old events)
	m.eventsByIP = make(map[string][]*event.Event)
	for _, events := range m.eventsByDate {
		for _, evt := range events {
			if evt.SourceIP != nil {
				ipKey := evt.SourceIP.String()
				m.eventsByIP[ipKey] = append(m.eventsByIP[ipKey], evt)
			}
		}
	}

	return removed
}

// parseDateFilter parses date filter string into list of date keys.
func parseDateFilter(dateFilter string) ([]string, error) {
	if dateFilter == "" {
		// No filter, return today
		return []string{time.Now().Format("2006-01-02")}, nil
	}

	// Check for date range (YYYY-MM-DD_YYYY-MM-DD)
	if strings.Contains(dateFilter, "_") {
		parts := strings.Split(dateFilter, "_")
		if len(parts) != 2 {
			return nil, fmt.Errorf("invalid date range format")
		}

		startDate, err := time.Parse("2006-01-02", parts[0])
		if err != nil {
			return nil, fmt.Errorf("invalid start date: %w", err)
		}

		endDate, err := time.Parse("2006-01-02", parts[1])
		if err != nil {
			return nil, fmt.Errorf("invalid end date: %w", err)
		}

		// Generate date list
		var dates []string
		for d := startDate; d.Before(endDate) || d.Equal(endDate); d = d.AddDate(0, 0, 1) {
			dates = append(dates, d.Format("2006-01-02"))
		}
		return dates, nil
	}

	// Single date
	if _, err := time.Parse("2006-01-02", dateFilter); err != nil {
		return nil, fmt.Errorf("invalid date format: %w", err)
	}

	return []string{dateFilter}, nil
}

// applyFilters applies sensor and IP filters to events.
func applyFilters(events []*event.Event, filter EventFilter) []*event.Event {
	var results []*event.Event

	for _, evt := range events {
		// Check sensor filter
		if filter.SensorName != "" && evt.SensorName != filter.SensorName {
			continue
		}

		// Check IP filter
		if filter.SourceIP != "" && (evt.SourceIP == nil || evt.SourceIP.String() != filter.SourceIP) {
			continue
		}

		results = append(results, evt)
	}

	return results
}

// parseCSVEvent parses a CSV line into an event (basic implementation).
func parseCSVEvent(csvLine string) (*event.Event, error) {
	// TODO: Implement CSV parsing based on maltrail format
	// For now, return error to force JSON format
	return nil, fmt.Errorf("CSV parsing not implemented")
}
