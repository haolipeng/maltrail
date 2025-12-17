// Package server implements the Maltrail web server component.
package server

import (
	"time"

	"maltrail/internal/event"
)

// Authenticator handles user authentication.
type Authenticator interface {
	// Authenticate verifies user credentials using SHA-256 double hashing + nonce
	Authenticate(username, hashedPassword, nonce string) (*UserInfo, bool, error)

	// ValidateNonce checks if nonce hasn't been used (replay attack prevention)
	ValidateNonce(nonce string) bool
}

// SessionManager manages user sessions.
type SessionManager interface {
	// CreateSession creates a new session for the user
	CreateSession(user *UserInfo, clientIP string) (*Session, error)

	// GetSession retrieves a session by ID with IP validation
	GetSession(sessionID string, clientIP string) (*Session, bool)

	// DeleteSession deletes a session by ID
	DeleteSession(sessionID string)

	// CleanupExpired removes expired sessions
	CleanupExpired()

	// Start starts the session manager (background cleanup)
	Start() error

	// Stop stops the session manager
	Stop() error

	// Count returns the number of active sessions
	Count() int
}

// EventStore handles event storage and querying.
type EventStore interface {
	// Store adds a single event to storage
	Store(evt *event.Event) error

	// StoreUDP stores an event received from UDP
	StoreUDP(data []byte) error

	// Query retrieves events matching the filter
	Query(filter EventFilter) ([]*event.Event, error)

	// QueryRange supports HTTP Range requests for large result sets
	QueryRange(filter EventFilter, start, end int64) ([]byte, int64, error)

	// GetCounts returns event counts by date
	GetCounts(from, to time.Time) (map[string]int, error)

	// Persist writes events to disk
	Persist(logDir string) error

	// LoadFromDisk loads events from disk (last N days)
	LoadFromDisk(logDir string, days int) error

	// Cleanup removes events older than retention period
	Cleanup() int
}


// UserInfo represents authenticated user information.
type UserInfo struct {
	Username   string   // Username
	UID        int      // User ID (0 = admin, >0 = regular user)
	NetFilters []string // Network filters (CIDR prefixes or "*" for all)
}

// Session represents an active user session.
type Session struct {
	ID         string     // Unique session ID
	User       *UserInfo  // Associated user
	ClientIP   string     // Client IP address
	Expiration time.Time  // Session expiration time
	CreatedAt  time.Time  // Session creation time
}

// EventFilter specifies criteria for querying events.
type EventFilter struct {
	Date       string // Date string: "YYYY-MM-DD" or "YYYY-MM-DD_YYYY-MM-DD" for range
	SensorName string // Filter by sensor name (empty = all)
	SourceIP   string // Filter by source IP (empty = all)
	Limit      int    // Maximum results (0 = unlimited)
	Offset     int    // Result offset for pagination
}
