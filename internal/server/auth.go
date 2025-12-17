package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"

	"maltrail/internal/config"
)

const (
	// MaxNonceCache is the maximum number of nonces to remember
	MaxNonceCache = 10000
)

// SimpleAuthenticator implements Authenticator using config-based users.
type SimpleAuthenticator struct {
	users     map[string]*UserInfo // username -> UserInfo
	passwords map[string]string    // username -> password hash
	nonces    sync.Map             // nonce -> bool (used nonces)
	nonceList []string             // ordered list of nonces for cleanup
	nonceMu   sync.Mutex           // protects nonceList
}

// NewSimpleAuthenticator creates a new authenticator from config users.
func NewSimpleAuthenticator(users []config.UserConfig) (*SimpleAuthenticator, error) {
	if len(users) == 0 {
		return nil, fmt.Errorf("no users configured")
	}

	auth := &SimpleAuthenticator{
		users:     make(map[string]*UserInfo),
		passwords: make(map[string]string),
		nonceList: make([]string, 0, MaxNonceCache),
	}

	// Load users from config
	for _, u := range users {
		userInfo := &UserInfo{
			Username:   u.Username,
			UID:        u.UID,
			NetFilters: []string{u.NetFilter},
		}
		auth.users[u.Username] = userInfo
		auth.passwords[u.Username] = u.PasswordHash
	}

	return auth, nil
}

// Authenticate verifies user credentials using SHA-256 double hashing + nonce.
//
// Protocol:
//  1. Client computes: hash = SHA256(SHA256(password) + nonce)
//  2. Server expects: SHA256(stored_hash + nonce)
//  3. Match: hash == expected
func (a *SimpleAuthenticator) Authenticate(username, hashedPassword, nonce string) (*UserInfo, bool, error) {
	// Validate nonce (replay attack prevention)
	if !a.ValidateNonce(nonce) {
		return nil, false, fmt.Errorf("invalid or used nonce")
	}

	// Get user
	userInfo, userExists := a.users[username]
	if !userExists {
		return nil, false, nil
	}

	// Get stored password hash
	storedHash, hashExists := a.passwords[username]
	if !hashExists {
		return nil, false, nil
	}

	// Compute expected hash: SHA256(stored_hash + nonce)
	expectedHash := computeSHA256(storedHash + nonce)

	// Verify
	if hashedPassword != expectedHash {
		return nil, false, nil
	}

	// Mark nonce as used
	a.markNonceUsed(nonce)

	return userInfo, true, nil
}

// ValidateNonce checks if nonce hasn't been used.
func (a *SimpleAuthenticator) ValidateNonce(nonce string) bool {
	if nonce == "" {
		return false
	}

	// Check if nonce has been used
	_, used := a.nonces.Load(nonce)
	return !used
}

// markNonceUsed marks a nonce as used and manages the cache size.
func (a *SimpleAuthenticator) markNonceUsed(nonce string) {
	a.nonces.Store(nonce, true)

	a.nonceMu.Lock()
	defer a.nonceMu.Unlock()

	a.nonceList = append(a.nonceList, nonce)

	// If cache is full, remove oldest 50%
	if len(a.nonceList) > MaxNonceCache {
		toRemove := len(a.nonceList) / 2
		for i := 0; i < toRemove; i++ {
			a.nonces.Delete(a.nonceList[i])
		}
		a.nonceList = a.nonceList[toRemove:]
	}
}

// GetUserInfo returns user information by username (for testing).
func (a *SimpleAuthenticator) GetUserInfo(username string) (*UserInfo, bool) {
	userInfo, exists := a.users[username]
	return userInfo, exists
}

// computeSHA256 computes SHA-256 hash of a string.
func computeSHA256(s string) string {
	hash := sha256.Sum256([]byte(s))
	return hex.EncodeToString(hash[:])
}
