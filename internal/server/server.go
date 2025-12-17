package server

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"maltrail/internal/config"
	"maltrail/internal/storage"
	"maltrail/internal/trails"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

// Server represents the Maltrail web server.
type Server struct {
	config      *config.ServerConfig
	router      chi.Router
	httpServer  *http.Server
	sessionMgr  SessionManager
	auth        Authenticator
	eventStore  EventStore
	trailsDB    *trails.TrailsDB
	udpReceiver *net.UDPConn
	persister   *storage.Persister
	ctx         context.Context
	cancel      context.CancelFunc
	startTime   time.Time
}

// ServerConfig holds all configuration needed to create a Server.
type ServerConfig struct {
	Server   *config.ServerConfig
	Users    []config.UserConfig
	TrailsDB *trails.TrailsDB
	LogDir   string
}

// NewServer creates a new Server instance.
func NewServer(cfg ServerConfig) (*Server, error) {
	if cfg.Server == nil {
		return nil, fmt.Errorf("server config cannot be nil")
	}
	if cfg.TrailsDB == nil {
		return nil, fmt.Errorf("trails database cannot be nil")
	}

	// Create context
	ctx, cancel := context.WithCancel(context.Background())

	// Initialize session manager
	sessionMgr := NewMemorySessionManager(cfg.Server.SessionExpirationHours)

	// Initialize authenticator
	auth, err := NewSimpleAuthenticator(cfg.Users)
	if err != nil {
		return nil, fmt.Errorf("failed to create authenticator: %w", err)
	}

	// Initialize event store
	eventStore := NewMemoryStore(7) // 7 days retention

	// Initialize persister
	persister := storage.NewPersister(eventStore, storage.PersisterConfig{
		LogDir:         cfg.LogDir,
		FlushInterval:  1 * time.Minute,
		FlushThreshold: 1000,
		RetentionDays:  7,
	})

	s := &Server{
		config:     cfg.Server,
		sessionMgr: sessionMgr,
		auth:       auth,
		eventStore: eventStore,
		trailsDB:   cfg.TrailsDB,
		persister:  persister,
		ctx:        ctx,
		cancel:     cancel,
		startTime:  time.Now(),
	}

	// Setup router
	s.router = s.setupRouter()

	return s, nil
}

// setupRouter configures the HTTP router with all endpoints.
func (s *Server) setupRouter() chi.Router {
	r := chi.NewRouter()

	// Global middleware
	r.Use(middleware.RequestID)
	r.Use(LoggingMiddleware)
	r.Use(middleware.Recoverer)
	r.Use(CSPMiddleware)

	// Public endpoints (no authentication required)
	r.Post("/login", s.HandleLogin)
	r.Get("/ping", s.HandlePing)
	r.Get("/nonce", s.HandleGetNonce)

	// Protected endpoints (authentication required)
	r.Group(func(r chi.Router) {
		r.Use(AuthMiddleware(s.sessionMgr))

		// Session management
		r.Get("/logout", s.HandleLogout)
		r.Get("/whoami", s.HandleWhoAmI)

		// Events API
		r.Get("/events", s.HandleGetEvents)
		r.Get("/counts", s.HandleGetCounts)
		r.Get("/event/{id}", s.HandleGetEventDetails)

		// Trails API
		r.Get("/check_ip", s.HandleCheckIP)
		r.Get("/trails", s.HandleGetTrails)

		// Optional endpoints
		r.Get("/fail2ban", s.HandleFail2Ban)
		r.Get("/blacklist", s.HandleBlacklist)

		// Admin-only endpoints
		r.Get("/stats", s.HandleStats)
	})

	// Static file serving (frontend)
	if s.config.HTMLDir != "" {
		// Resolve absolute path
		htmlDir, err := filepath.Abs(s.config.HTMLDir)
		if err != nil {
			log.Printf("[WARN] Failed to resolve HTML directory: %v", err)
		} else if _, err := os.Stat(htmlDir); err == nil {
			log.Printf("[INFO] Serving static files from: %s", htmlDir)
			fileServer := http.FileServer(http.Dir(htmlDir))
			r.Handle("/*", fileServer)
		} else {
			log.Printf("[WARN] HTML directory not found: %s", htmlDir)
		}
	}

	return r
}

// Start starts the HTTP server and all background services.
func (s *Server) Start() error {
	log.Printf("=== Maltrail Server Starting ===")

	// Load events from disk
	log.Printf("[INFO] Loading events from disk...")
	if err := s.persister.LoadFromDisk(7); err != nil {
		log.Printf("[WARN] Failed to load events from disk: %v", err)
	}

	// Start session cleanup
	if err := s.sessionMgr.Start(); err != nil {
		return fmt.Errorf("failed to start session manager: %w", err)
	}

	// Start persister
	if err := s.persister.Start(); err != nil {
		return fmt.Errorf("failed to start persister: %w", err)
	}

	// Start UDP receiver
	if s.config.UDPPort > 0 {
		if err := s.StartUDPReceiver(); err != nil {
			log.Printf("[WARN] Failed to start UDP receiver: %v", err)
		}
	}

	// Create HTTP server
	addr := fmt.Sprintf("%s:%d", s.config.HTTPAddress, s.config.HTTPPort)
	s.httpServer = &http.Server{
		Addr:         addr,
		Handler:      s.router,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	log.Printf("[INFO] HTTP server listening on %s", addr)
	log.Printf("=== Server Running ===")
	log.Printf("Access: http://%s", addr)
	log.Printf("Press Ctrl+C to stop")

	// Start HTTP server
	if s.config.UseSSL {
		if s.config.SSLCertFile == "" || s.config.SSLKeyFile == "" {
			return fmt.Errorf("SSL enabled but cert/key files not specified")
		}
		log.Printf("[INFO] Starting HTTPS server with cert: %s", s.config.SSLCertFile)
		return s.httpServer.ListenAndServeTLS(s.config.SSLCertFile, s.config.SSLKeyFile)
	}

	return s.httpServer.ListenAndServe()
}

// Shutdown gracefully shuts down the server.
func (s *Server) Shutdown(timeout time.Duration) error {
	log.Printf("=== Server Shutting Down ===")

	// Create shutdown context
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// Stop accepting new requests
	if s.httpServer != nil {
		log.Printf("[INFO] Stopping HTTP server...")
		if err := s.httpServer.Shutdown(ctx); err != nil {
			log.Printf("[ERROR] HTTP server shutdown error: %v", err)
		}
	}

	// Stop UDP receiver
	if err := s.StopUDPReceiver(); err != nil {
		log.Printf("[ERROR] UDP receiver shutdown error: %v", err)
	}

	// Stop persister (final flush)
	if s.persister != nil {
		log.Printf("[INFO] Stopping persister...")
		if err := s.persister.Stop(); err != nil {
			log.Printf("[ERROR] Persister shutdown error: %v", err)
		}
	}

	// Stop session manager
	if s.sessionMgr != nil {
		log.Printf("[INFO] Stopping session manager...")
		if err := s.sessionMgr.Stop(); err != nil {
			log.Printf("[ERROR] Session manager shutdown error: %v", err)
		}
	}

	// Cancel context
	s.cancel()

	uptime := time.Since(s.startTime)
	log.Printf("[INFO] Server stopped (uptime: %v)", uptime)
	log.Printf("=== Shutdown Complete ===")

	return nil
}

// GetStats returns server statistics.
func (s *Server) GetStats() ServerStats {
	sessionCount := s.sessionMgr.Count()
	persisterStats := s.persister.GetStats()

	return ServerStats{
		Uptime:          time.Since(s.startTime),
		ActiveSessions:  sessionCount,
		EventsPending:   persisterStats.EventsPending,
		LastFlush:       persisterStats.LastFlush,
	}
}

// ServerStats holds runtime statistics.
type ServerStats struct {
	Uptime         time.Duration
	ActiveSessions int
	EventsPending  int
	LastFlush      time.Time
}
