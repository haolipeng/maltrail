package server

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"sync"
	"time"
)

// MemorySessionManager implements SessionManager using in-memory storage.
type MemorySessionManager struct {
	sessions          map[string]*Session
	expirationHours   int
	mu                sync.RWMutex
	cleanupTicker     *time.Ticker
	cleanupStopChan   chan bool
	cleanupWaitGroup  sync.WaitGroup
}

// NewMemorySessionManager creates a new in-memory session manager.
func NewMemorySessionManager(expirationHours int) *MemorySessionManager {
	if expirationHours <= 0 {
		expirationHours = 24 // Default to 24 hours
	}

	mgr := &MemorySessionManager{
		sessions:        make(map[string]*Session),
		expirationHours: expirationHours,
		cleanupStopChan: make(chan bool),
	}

	// Start automatic cleanup goroutine (every 5 minutes)
	mgr.cleanupTicker = time.NewTicker(5 * time.Minute)
	mgr.cleanupWaitGroup.Add(1)
	go mgr.cleanupLoop()

	return mgr
}

// CreateSession creates a new session for the user.
func (m *MemorySessionManager) CreateSession(user *UserInfo, clientIP string) (*Session, error) {
	if user == nil {
		return nil, fmt.Errorf("user cannot be nil")
	}

	// Generate secure session ID
	sessionID, err := generateSessionID()
	if err != nil {
		return nil, fmt.Errorf("failed to generate session ID: %w", err)
	}

	session := &Session{
		ID:         sessionID,
		User:       user,
		ClientIP:   clientIP,
		Expiration: time.Now().Add(time.Duration(m.expirationHours) * time.Hour),
		CreatedAt:  time.Now(),
	}

	m.mu.Lock()
	m.sessions[sessionID] = session
	m.mu.Unlock()

	return session, nil
}

// GetSession retrieves a session by ID with IP validation.
func (m *MemorySessionManager) GetSession(sessionID string, clientIP string) (*Session, bool) {
	m.mu.RLock()
	session, exists := m.sessions[sessionID]
	m.mu.RUnlock()

	if !exists {
		return nil, false
	}

	// Check expiration
	if time.Now().After(session.Expiration) {
		// Session expired, delete it
		m.DeleteSession(sessionID)
		return nil, false
	}

	// Validate client IP (session hijacking prevention)
	if session.ClientIP != clientIP {
		return nil, false
	}

	return session, true
}

// DeleteSession deletes a session by ID.
func (m *MemorySessionManager) DeleteSession(sessionID string) {
	m.mu.Lock()
	delete(m.sessions, sessionID)
	m.mu.Unlock()
}

// CleanupExpired removes expired sessions.
func (m *MemorySessionManager) CleanupExpired() {
	now := time.Now()
	toDelete := []string{}

	m.mu.RLock()
	for id, session := range m.sessions {
		if now.After(session.Expiration) {
			toDelete = append(toDelete, id)
		}
	}
	m.mu.RUnlock()

	if len(toDelete) > 0 {
		m.mu.Lock()
		for _, id := range toDelete {
			delete(m.sessions, id)
		}
		m.mu.Unlock()
	}
}

// cleanupLoop periodically cleans up expired sessions.
func (m *MemorySessionManager) cleanupLoop() {
	defer m.cleanupWaitGroup.Done()

	for {
		select {
		case <-m.cleanupTicker.C:
			m.CleanupExpired()
		case <-m.cleanupStopChan:
			return
		}
	}
}

// Start starts the session manager (background cleanup goroutine).
func (m *MemorySessionManager) Start() error {
	// Cleanup goroutine is already started in NewMemorySessionManager
	return nil
}

// Stop stops the session manager and cleanup goroutine.
func (m *MemorySessionManager) Stop() error {
	if m.cleanupTicker != nil {
		m.cleanupTicker.Stop()
	}
	if m.cleanupStopChan != nil {
		close(m.cleanupStopChan)
	}
	m.cleanupWaitGroup.Wait()
	return nil
}

// Count returns the number of active sessions.
func (m *MemorySessionManager) Count() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return len(m.sessions)
}

// generateSessionID generates a cryptographically secure random session ID.
func generateSessionID() (string, error) {
	// Generate 32 bytes of random data
	bytes := make([]byte, 32)
	if _, err := rand.Read(bytes); err != nil {
		return "", err
	}

	// Encode as base64 URL-safe string
	return base64.URLEncoding.EncodeToString(bytes), nil
}
