package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
)

// HandleCheckIP performs IP reputation lookup.
//
// GET /check_ip?address=<IP>&callback=<jsonp_function>
// Returns: JSONP format (for cross-domain compatibility)
func (s *Server) HandleCheckIP(w http.ResponseWriter, r *http.Request) {
	// Parse query parameters
	address := r.URL.Query().Get("address")
	callback := r.URL.Query().Get("callback")

	if address == "" {
		http.Error(w, "Missing 'address' parameter", http.StatusBadRequest)
		return
	}

	// Validate IP address
	ip := net.ParseIP(address)
	if ip == nil {
		http.Error(w, "Invalid IP address", http.StatusBadRequest)
		return
	}

	// Query TrailsDB
	trail, found := s.trailsDB.Get(address)

	// Prepare response
	var response map[string]interface{}
	if found {
		response = map[string]interface{}{
			"trail_value": trail.Value,
			"trail_type":  string(trail.Type),
			"trail_info":  trail.Info,
			"reference":   trail.Reference,
		}
	} else {
		response = map[string]interface{}{
			"trail_value": address,
			"trail_type":  "",
			"trail_info":  "",
			"reference":   "",
		}
	}

	// Encode to JSON
	jsonData, err := json.Marshal(response)
	if err != nil {
		http.Error(w, "Failed to encode response", http.StatusInternalServerError)
		return
	}

	// Return as JSONP if callback specified
	if callback != "" {
		w.Header().Set("Content-Type", "application/javascript")
		fmt.Fprintf(w, "%s(%s)", callback, string(jsonData))
	} else {
		w.Header().Set("Content-Type", "application/json")
		w.Write(jsonData)
	}

	if found {
		log.Printf("[INFO] IP %s found in trails: %s", address, trail.Info)
	}
}

// HandleGetTrails downloads the complete Trail database.
//
// GET /trails
// Returns: trails.csv file
func (s *Server) HandleGetTrails(w http.ResponseWriter, r *http.Request) {
	// Try common locations
	possiblePaths := []string{
		"data/trails.csv",
		"trails.csv",
		filepath.Join(s.config.HTMLDir, "../data/trails.csv"),
	}

	var trailsPath string
	for _, path := range possiblePaths {
		if _, err := os.Stat(path); err == nil {
			trailsPath = path
			break
		}
	}

	if trailsPath == "" {
		http.Error(w, "Trails file not found", http.StatusNotFound)
		return
	}

	// Open file
	file, err := os.Open(trailsPath)
	if err != nil {
		log.Printf("[ERROR] Failed to open trails file: %v", err)
		http.Error(w, "Failed to read trails file", http.StatusInternalServerError)
		return
	}
	defer file.Close()

	// Get file info
	fileInfo, err := file.Stat()
	if err != nil {
		http.Error(w, "Failed to stat trails file", http.StatusInternalServerError)
		return
	}

	// Set headers
	w.Header().Set("Content-Type", "text/csv")
	w.Header().Set("Content-Disposition", "attachment; filename=\"trails.csv\"")
	w.Header().Set("Content-Length", fmt.Sprintf("%d", fileInfo.Size()))

	// Stream file to response
	http.ServeContent(w, r, "trails.csv", fileInfo.ModTime(), file)

	log.Printf("[INFO] Served trails file (%d bytes)", fileInfo.Size())
}

// HandleFail2Ban generates fail2ban blacklist (optional).
//
// GET /fail2ban
// Returns: Text list of malicious IPs
func (s *Server) HandleFail2Ban(w http.ResponseWriter, r *http.Request) {
	// TODO: Implement fail2ban blacklist generation
	// This would need TrailsDB to support iteration over IP-type trails
	http.Error(w, "Not implemented", http.StatusNotImplemented)
}

// HandleBlacklist generates dynamic blacklist (optional).
//
// GET /blacklist
// Returns: Text list of blocked IPs
func (s *Server) HandleBlacklist(w http.ResponseWriter, r *http.Request) {
	// Similar to fail2ban, but with different filtering
	// For now, return not implemented
	http.Error(w, "Not implemented", http.StatusNotImplemented)
}
