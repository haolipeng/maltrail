package trails

import (
	"bufio"
	"compress/gzip"
	"encoding/csv"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// LoadFromFile loads trails from a CSV file
func (db *TrailsDB) LoadFromFile(filePath string) error {
	file, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("failed to open trails file: %w", err)
	}
	defer file.Close()

	var reader io.Reader = file

	// Handle gzip compression
	if strings.HasSuffix(filePath, ".gz") {
		gzReader, err := gzip.NewReader(file)
		if err != nil {
			return fmt.Errorf("failed to create gzip reader: %w", err)
		}
		defer gzReader.Close()
		reader = gzReader
	}

	return db.loadFromReader(reader)
}

// loadFromReader loads trails from an io.Reader
func (db *TrailsDB) loadFromReader(reader io.Reader) error {
	csvReader := csv.NewReader(reader)
	csvReader.FieldsPerRecord = -1 // Variable number of fields
	csvReader.TrimLeadingSpace = true
	csvReader.Comment = '#'

	lineNum := 0
	for {
		record, err := csvReader.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("error reading CSV at line %d: %w", lineNum, err)
		}
		lineNum++

		// Skip empty records
		if len(record) == 0 || record[0] == "" {
			continue
		}

		// Parse trail record
		trail, err := parseTrailRecord(record)
		if err != nil {
			// Skip invalid records but continue processing
			continue
		}

		db.Add(trail)
	}

	db.SetLastUpdate(time.Now())
	return nil
}

// parseTrailRecord parses a CSV record into a Trail
// Expected format: value,type,info,reference[,feed1,feed2,...]
func parseTrailRecord(record []string) (*Trail, error) {
	if len(record) < 3 {
		return nil, fmt.Errorf("invalid record: need at least 3 fields")
	}

	value := strings.TrimSpace(record[0])
	if value == "" {
		return nil, fmt.Errorf("empty trail value")
	}

	// Determine trail type
	trailType := inferTrailType(value)

	info := strings.TrimSpace(record[1])
	reference := ""
	if len(record) >= 3 {
		reference = strings.TrimSpace(record[2])
	}

	// Extract feed names (remaining fields)
	var feedNames []string
	for i := 3; i < len(record); i++ {
		feed := strings.TrimSpace(record[i])
		if feed != "" {
			feedNames = append(feedNames, feed)
		}
	}

	trail := &Trail{
		Value:     value,
		Type:      trailType,
		Info:      info,
		Reference: reference,
		FeedNames: feedNames,
	}

	return trail, nil
}

// inferTrailType infers the trail type from the value
func inferTrailType(value string) TrailType {
	// Check if it's an IP address
	if net.ParseIP(value) != nil {
		return TrailTypeIP
	}

	// Check if it's a URL
	if strings.Contains(value, "://") || strings.HasPrefix(value, "http") {
		if _, err := url.Parse(value); err == nil {
			return TrailTypeURL
		}
	}

	// Check for URL path patterns
	if strings.Contains(value, "/") && !strings.Contains(value, " ") {
		return TrailTypeURL
	}

	// Default to domain
	return TrailTypeDomain
}

// SaveToFile saves trails to a CSV file
func (db *TrailsDB) SaveToFile(filePath string) error {
	// Create directory if it doesn't exist
	dir := filepath.Dir(filePath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("failed to create directory: %w", err)
	}

	// Create file
	file, err := os.Create(filePath)
	if err != nil {
		return fmt.Errorf("failed to create trails file: %w", err)
	}
	defer file.Close()

	var writer io.Writer = file

	// Handle gzip compression
	if strings.HasSuffix(filePath, ".gz") {
		gzWriter := gzip.NewWriter(file)
		defer gzWriter.Close()
		writer = gzWriter
	}

	return db.saveToWriter(writer)
}

// saveToWriter saves trails to an io.Writer
func (db *TrailsDB) saveToWriter(writer io.Writer) error {
	csvWriter := csv.NewWriter(writer)
	defer csvWriter.Flush()

	db.mu.RLock()
	defer db.mu.RUnlock()

	for _, trail := range db.trails {
		record := []string{
			trail.Value,
			trail.Info,
			trail.Reference,
		}
		record = append(record, trail.FeedNames...)

		if err := csvWriter.Write(record); err != nil {
			return fmt.Errorf("failed to write trail record: %w", err)
		}
	}

	return csvWriter.Error()
}

// LoadFromDirectory loads all trail files from a directory
func (db *TrailsDB) LoadFromDirectory(dirPath string) error {
	entries, err := os.ReadDir(dirPath)
	if err != nil {
		return fmt.Errorf("failed to read directory: %w", err)
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		name := entry.Name()
		if !strings.HasSuffix(name, ".csv") && !strings.HasSuffix(name, ".csv.gz") {
			continue
		}

		filePath := filepath.Join(dirPath, name)
		if err := db.LoadFromFile(filePath); err != nil {
			// Log error but continue processing other files
			fmt.Fprintf(os.Stderr, "Warning: failed to load %s: %v\n", filePath, err)
		}
	}

	return nil
}

// LoadFromString loads trails from a string (useful for testing)
func (db *TrailsDB) LoadFromString(data string) error {
	reader := strings.NewReader(data)
	return db.loadFromReader(reader)
}

// ExportToCSV exports trails to a CSV writer
func (db *TrailsDB) ExportToCSV(writer io.Writer) error {
	csvWriter := csv.NewWriter(writer)
	defer csvWriter.Flush()

	// Write header
	header := []string{"Value", "Type", "Info", "Reference", "Feeds", "FirstSeen", "LastSeen"}
	if err := csvWriter.Write(header); err != nil {
		return fmt.Errorf("failed to write header: %w", err)
	}

	db.mu.RLock()
	defer db.mu.RUnlock()

	for _, trail := range db.trails {
		record := []string{
			trail.Value,
			trail.Type.String(),
			trail.Info,
			trail.Reference,
			strings.Join(trail.FeedNames, "|"),
			trail.FirstSeen.Format(time.RFC3339),
			trail.LastSeen.Format(time.RFC3339),
		}

		if err := csvWriter.Write(record); err != nil {
			return fmt.Errorf("failed to write trail record: %w", err)
		}
	}

	return csvWriter.Error()
}

// ImportFromReader imports trails from a reader with progress callback
func (db *TrailsDB) ImportFromReader(reader io.Reader, progressCallback func(count int)) error {
	scanner := bufio.NewScanner(reader)
	count := 0

	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())

		// Skip empty lines and comments
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		// Parse simple format: value,info,reference
		parts := strings.SplitN(line, ",", 3)
		if len(parts) < 2 {
			continue
		}

		trail := &Trail{
			Value: strings.TrimSpace(parts[0]),
			Type:  inferTrailType(strings.TrimSpace(parts[0])),
			Info:  strings.TrimSpace(parts[1]),
		}

		if len(parts) >= 3 {
			trail.Reference = strings.TrimSpace(parts[2])
		}

		db.Add(trail)
		count++

		if progressCallback != nil && count%1000 == 0 {
			progressCallback(count)
		}
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("error reading input: %w", err)
	}

	if progressCallback != nil {
		progressCallback(count)
	}

	db.SetLastUpdate(time.Now())
	return nil
}
