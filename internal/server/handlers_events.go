package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// HandleGetEvents retrieves events for a given date or date range.
//
// GET /events?date=YYYY-MM-DD or date=YYYY-MM-DD_YYYY-MM-DD
// Supports HTTP Range header for large result sets
// Returns: CSV format (compatible with maltrail frontend)
func (s *Server) HandleGetEvents(w http.ResponseWriter, r *http.Request) {
	// Parse query parameters
	dateParam := r.URL.Query().Get("date")
	if dateParam == "" {
		// Default to today
		dateParam = time.Now().Format("2006-01-02")
	}

	sensorParam := r.URL.Query().Get("sensor")
	sourceIPParam := r.URL.Query().Get("source_ip")

	// Create filter
	filter := EventFilter{
		Date:       dateParam,
		SensorName: sensorParam,
		SourceIP:   sourceIPParam,
	}

	// Check for Range header
	rangeHeader := r.Header.Get("Range")
	if rangeHeader != "" {
		s.handleRangeRequest(w, r, filter, rangeHeader)
		return
	}

	// Normal request (no range)
	events, err := s.eventStore.Query(filter)
	if err != nil {
		log.Printf("[ERROR] Failed to query events: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// Convert to CSV format
	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", fmt.Sprintf("inline; filename=\"events-%s.csv\"", dateParam))

	// Write CSV data
	for _, evt := range events {
		csvLine := evt.ToCSV()
		fmt.Fprintf(w, "%s\n", csvLine)
	}

	log.Printf("[INFO] Returned %d events for date=%s", len(events), dateParam)
}

// handleRangeRequest handles HTTP Range requests for partial content.
func (s *Server) handleRangeRequest(w http.ResponseWriter, r *http.Request, filter EventFilter, rangeHeader string) {
	// Parse Range header: "bytes=start-end"
	start, end, err := parseRangeHeader(rangeHeader)
	if err != nil {
		http.Error(w, "Invalid Range header", http.StatusRequestedRangeNotSatisfiable)
		return
	}

	// Query with range
	data, totalSize, err := s.eventStore.QueryRange(filter, start, end)
	if err != nil {
		log.Printf("[ERROR] Failed to query range: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// Set headers for partial content
	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, start+int64(len(data))-1, totalSize))
	w.Header().Set("Accept-Ranges", "bytes")
	w.WriteHeader(http.StatusPartialContent)

	// Write data
	w.Write(data)

	log.Printf("[INFO] Returned range %d-%d (total %d bytes)", start, start+int64(len(data))-1, totalSize)
}

// HandleGetCounts returns event counts by date for a given date range.
//
// GET /counts?from=YYYY-MM-DD&to=YYYY-MM-DD
// Returns: JSON map of date -> count
func (s *Server) HandleGetCounts(w http.ResponseWriter, r *http.Request) {
	// Parse query parameters
	fromParam := r.URL.Query().Get("from")
	toParam := r.URL.Query().Get("to")

	// Default to last 90 days
	if fromParam == "" || toParam == "" {
		to := time.Now()
		from := to.AddDate(0, 0, -90)
		fromParam = from.Format("2006-01-02")
		toParam = to.Format("2006-01-02")
	}

	// Parse dates
	fromDate, err := time.Parse("2006-01-02", fromParam)
	if err != nil {
		http.Error(w, "Invalid 'from' date format", http.StatusBadRequest)
		return
	}

	toDate, err := time.Parse("2006-01-02", toParam)
	if err != nil {
		http.Error(w, "Invalid 'to' date format", http.StatusBadRequest)
		return
	}

	// Query counts
	counts, err := s.eventStore.GetCounts(fromDate, toDate)
	if err != nil {
		log.Printf("[ERROR] Failed to get counts: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// Return JSON
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(counts)

	log.Printf("[INFO] Returned counts for %s to %s (%d days)", fromParam, toParam, len(counts))
}

// HandleGetEventDetails returns detailed information for a specific event.
//
// GET /event/{id}
// Returns: JSON event details
func (s *Server) HandleGetEventDetails(w http.ResponseWriter, r *http.Request) {
	// TODO: Implement event details lookup by ID
	// For now, return not implemented
	http.Error(w, "Not implemented", http.StatusNotImplemented)
}

// parseRangeHeader parses HTTP Range header.
// Format: "bytes=start-end"
func parseRangeHeader(rangeHeader string) (start, end int64, err error) {
	// Remove "bytes=" prefix
	rangeHeader = strings.TrimPrefix(rangeHeader, "bytes=")

	// Split by "-"
	parts := strings.Split(rangeHeader, "-")
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("invalid range format")
	}

	// Parse start
	if parts[0] != "" {
		start, err = strconv.ParseInt(parts[0], 10, 64)
		if err != nil {
			return 0, 0, fmt.Errorf("invalid start: %w", err)
		}
	}

	// Parse end
	if parts[1] != "" {
		end, err = strconv.ParseInt(parts[1], 10, 64)
		if err != nil {
			return 0, 0, fmt.Errorf("invalid end: %w", err)
		}
		end++ // Make end exclusive
	} else {
		end = -1 // Read to the end
	}

	return start, end, nil
}
