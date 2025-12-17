package server

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"
)

// LoginRequest represents login request parameters.
type LoginRequest struct {
	Username string
	Hash     string
	Nonce    string
}

// HandleLogin processes user login requests.
//
// POST /login
// Form params: username, hash, nonce
func (s *Server) HandleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}

	// Parse form data
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Invalid form data", http.StatusBadRequest)
		return
	}

	req := LoginRequest{
		Username: r.FormValue("username"),
		Hash:     r.FormValue("hash"),
		Nonce:    r.FormValue("nonce"),
	}

	// Validate input
	if req.Username == "" || req.Hash == "" || req.Nonce == "" {
		http.Error(w, "Missing required fields", http.StatusBadRequest)
		return
	}

	// Authenticate
	userInfo, authenticated, err := s.auth.Authenticate(req.Username, req.Hash, req.Nonce)
	if err != nil {
		log.Printf("[ERROR] Authentication error: %v", err)
		http.Error(w, "Authentication failed", http.StatusUnauthorized)
		return
	}

	if !authenticated {
		http.Error(w, "Invalid credentials", http.StatusUnauthorized)
		return
	}

	// Create session
	clientIP := getClientIP(r)
	session, err := s.sessionMgr.CreateSession(userInfo, clientIP)
	if err != nil {
		log.Printf("[ERROR] Failed to create session: %v", err)
		http.Error(w, "Internal server error", http.StatusInternalServerError)
		return
	}

	// Set session cookie
	cookie := &http.Cookie{
		Name:     "session",
		Value:    session.ID,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		MaxAge:   s.config.SessionExpirationHours * 3600,
	}

	// Add Secure flag if using HTTPS
	if s.config.UseSSL {
		cookie.Secure = true
	}

	http.SetCookie(w, cookie)

	// Return success
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, "OK")

	log.Printf("[INFO] User '%s' logged in from %s", userInfo.Username, clientIP)
}

// HandleLogout processes logout requests.
//
// GET /logout
func (s *Server) HandleLogout(w http.ResponseWriter, r *http.Request) {
	// Extract session from cookie
	cookie, err := r.Cookie("session")
	if err == nil {
		// Delete session
		s.sessionMgr.DeleteSession(cookie.Value)
	}

	// Clear cookie
	http.SetCookie(w, &http.Cookie{
		Name:     "session",
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		MaxAge:   -1, // Delete cookie
	})

	// Redirect to home page
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// HandleWhoAmI returns current user information.
//
// GET /whoami
// Returns: username or "?" if not authenticated
func (s *Server) HandleWhoAmI(w http.ResponseWriter, r *http.Request) {
	user, ok := getUserFromContext(r)
	if !ok {
		// Not authenticated
		fmt.Fprintf(w, "?")
		return
	}

	fmt.Fprintf(w, "%s", user.Username)
}

// HandlePing handles health check requests.
//
// GET /ping
// Returns: "pong"
func (s *Server) HandlePing(w http.ResponseWriter, r *http.Request) {
	fmt.Fprintf(w, "pong")
}

// HandleGetNonce generates a nonce for login (optional).
//
// GET /nonce
// Returns: JSON with nonce
func (s *Server) HandleGetNonce(w http.ResponseWriter, r *http.Request) {
	// Generate nonce (12 character random string)
	nonce, err := generateNonce()
	if err != nil {
		http.Error(w, "Failed to generate nonce", http.StatusInternalServerError)
		return
	}

	response := map[string]string{
		"nonce": nonce,
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(response)
}

// HandleStats returns server statistics (optional, for monitoring).
//
// GET /stats
func (s *Server) HandleStats(w http.ResponseWriter, r *http.Request) {
	// Only allow admin users
	user, ok := getUserFromContext(r)
	if !ok || user.UID != 0 {
		http.Error(w, "Forbidden", http.StatusForbidden)
		return
	}

	stats := map[string]interface{}{
		"uptime":          time.Since(time.Now()).String(), // TODO: track actual start time
		"active_sessions": s.sessionMgr.Count(),
	}

	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(stats)
}

// generateNonce generates a random nonce string.
func generateNonce() (string, error) {
	// Use session ID generation (already secure random)
	sessionID, err := generateSessionID()
	if err != nil {
		return "", err
	}

	// Take first 12 characters
	if len(sessionID) > 12 {
		return sessionID[:12], nil
	}
	return sessionID, nil
}
