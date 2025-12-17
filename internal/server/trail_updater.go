package server

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"

	"maltrail/internal/trails"
)

// TrailUpdater manages periodic updates of the trails database.
type TrailUpdater struct {
	trailsDB      *trails.TrailsDB
	trailsFile    string
	updatePeriod  time.Duration
	enabled       bool
	ctx           context.Context
	cancel        context.CancelFunc
	wg            sync.WaitGroup
	lastUpdate    time.Time
	lastUpdateMu  sync.RWMutex
}

// TrailUpdaterConfig holds configuration for the trail updater.
type TrailUpdaterConfig struct {
	TrailsFile   string
	UpdatePeriod time.Duration // Default: 24 hours
	Enabled      bool
}

// NewTrailUpdater creates a new trail updater instance.
func NewTrailUpdater(trailsDB *trails.TrailsDB, config TrailUpdaterConfig) *TrailUpdater {
	// Set defaults
	if config.UpdatePeriod == 0 {
		config.UpdatePeriod = 24 * time.Hour
	}

	ctx, cancel := context.WithCancel(context.Background())

	return &TrailUpdater{
		trailsDB:     trailsDB,
		trailsFile:   config.TrailsFile,
		updatePeriod: config.UpdatePeriod,
		enabled:      config.Enabled,
		ctx:          ctx,
		cancel:       cancel,
		lastUpdate:   time.Time{}, // Zero time indicates never updated
	}
}

// Start begins the periodic update process.
func (u *TrailUpdater) Start() error {
	if !u.enabled {
		log.Printf("[INFO] Trail updater disabled")
		return nil
	}

	log.Printf("[INFO] Trail updater starting: update every %v", u.updatePeriod)

	u.wg.Add(1)
	go u.updateLoop()

	return nil
}

// Stop stops the trail updater.
func (u *TrailUpdater) Stop() error {
	if !u.enabled {
		return nil
	}

	log.Printf("[INFO] Trail updater stopping...")

	// Signal context cancellation
	u.cancel()

	// Wait for goroutine to finish
	u.wg.Wait()

	log.Printf("[INFO] Trail updater stopped")
	return nil
}

// updateLoop runs the periodic update logic.
func (u *TrailUpdater) updateLoop() {
	defer u.wg.Done()

	ticker := time.NewTicker(u.updatePeriod)
	defer ticker.Stop()

	for {
		select {
		case <-u.ctx.Done():
			return

		case <-ticker.C:
			if err := u.Update(); err != nil {
				log.Printf("[ERROR] Trail update failed: %v", err)
			}
		}
	}
}

// Update performs a single update of the trails database.
func (u *TrailUpdater) Update() error {
	log.Printf("[INFO] Updating trails database from: %s", u.trailsFile)

	start := time.Now()

	// Load trails from file
	if err := u.trailsDB.LoadFromFile(u.trailsFile); err != nil {
		return fmt.Errorf("failed to load trails: %w", err)
	}

	// Update last update time
	u.lastUpdateMu.Lock()
	u.lastUpdate = time.Now()
	u.lastUpdateMu.Unlock()

	duration := time.Since(start)
	count := u.trailsDB.Count()

	log.Printf("[INFO] Trail update completed: %d trails loaded in %v", count, duration)

	return nil
}

// ForceUpdate triggers an immediate update (useful for manual operations).
func (u *TrailUpdater) ForceUpdate() error {
	if !u.enabled {
		return fmt.Errorf("trail updater is disabled")
	}

	log.Printf("[INFO] Manual trail update triggered")
	return u.Update()
}

// GetStats returns current updater statistics.
func (u *TrailUpdater) GetStats() TrailUpdaterStats {
	u.lastUpdateMu.RLock()
	lastUpdate := u.lastUpdate
	u.lastUpdateMu.RUnlock()

	var timeSinceUpdate time.Duration
	var nextUpdate time.Time

	if !lastUpdate.IsZero() {
		timeSinceUpdate = time.Since(lastUpdate)
		nextUpdate = lastUpdate.Add(u.updatePeriod)
	}

	return TrailUpdaterStats{
		Enabled:         u.enabled,
		LastUpdate:      lastUpdate,
		TimeSinceUpdate: timeSinceUpdate,
		NextUpdate:      nextUpdate,
		UpdatePeriod:    u.updatePeriod,
		TrailCount:      u.trailsDB.Count(),
	}
}

// TrailUpdaterStats holds runtime statistics.
type TrailUpdaterStats struct {
	Enabled         bool
	LastUpdate      time.Time
	TimeSinceUpdate time.Duration
	NextUpdate      time.Time
	UpdatePeriod    time.Duration
	TrailCount      int
}
