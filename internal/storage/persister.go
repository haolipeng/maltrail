package storage

import (
	"context"
	"fmt"
	"log"
	"sync"
	"time"
)

// EventStore interface defines the storage operations needed by Persister.
type EventStore interface {
	Persist(logDir string) error
	LoadFromDisk(logDir string, days int) error
}

// Persister manages periodic persistence of events to disk.
type Persister struct {
	store             EventStore
	logDir            string
	flushInterval     time.Duration
	flushThreshold    int // Number of events to trigger flush
	ctx               context.Context
	cancel            context.CancelFunc
	wg                sync.WaitGroup
	eventCounter      int
	eventCounterMu    sync.Mutex
	lastFlush         time.Time
	lastFlushMu       sync.RWMutex
}

// PersisterConfig holds configuration for the Persister.
type PersisterConfig struct {
	LogDir         string
	FlushInterval  time.Duration // Default: 1 minute
	FlushThreshold int           // Default: 1000 events
	RetentionDays  int           // Default: 7 days
}

// NewPersister creates a new Persister instance.
func NewPersister(store EventStore, config PersisterConfig) *Persister {
	// Set defaults
	if config.FlushInterval == 0 {
		config.FlushInterval = 1 * time.Minute
	}
	if config.FlushThreshold == 0 {
		config.FlushThreshold = 1000
	}
	if config.RetentionDays == 0 {
		config.RetentionDays = 7
	}

	ctx, cancel := context.WithCancel(context.Background())

	return &Persister{
		store:          store,
		logDir:         config.LogDir,
		flushInterval:  config.FlushInterval,
		flushThreshold: config.FlushThreshold,
		ctx:            ctx,
		cancel:         cancel,
		lastFlush:      time.Now(),
	}
}

// Start begins the periodic persistence goroutine.
func (p *Persister) Start() error {
	log.Printf("[INFO] Persister starting: flush every %v or %d events", p.flushInterval, p.flushThreshold)

	p.wg.Add(1)
	go p.persistLoop()

	return nil
}

// Stop gracefully stops the persistence process.
func (p *Persister) Stop() error {
	log.Printf("[INFO] Persister stopping...")

	// Signal context cancellation
	p.cancel()

	// Wait for goroutines to finish
	p.wg.Wait()

	// Final flush
	if err := p.flush(); err != nil {
		log.Printf("[WARN] Final flush failed: %v", err)
		return err
	}

	log.Printf("[INFO] Persister stopped")
	return nil
}

// persistLoop runs the periodic persistence logic.
func (p *Persister) persistLoop() {
	defer p.wg.Done()

	ticker := time.NewTicker(p.flushInterval)
	defer ticker.Stop()

	for {
		select {
		case <-p.ctx.Done():
			return

		case <-ticker.C:
			// Check if flush is needed based on time
			p.lastFlushMu.RLock()
			timeSinceFlush := time.Since(p.lastFlush)
			p.lastFlushMu.RUnlock()

			if timeSinceFlush >= p.flushInterval {
				if err := p.flush(); err != nil {
					log.Printf("[ERROR] Periodic flush failed: %v", err)
				}
			}
		}
	}
}

// flush persists the current events to disk.
func (p *Persister) flush() error {
	start := time.Now()

	if err := p.store.Persist(p.logDir); err != nil {
		return fmt.Errorf("failed to persist events: %w", err)
	}

	// Update last flush time
	p.lastFlushMu.Lock()
	p.lastFlush = time.Now()
	p.lastFlushMu.Unlock()

	// Reset event counter
	p.eventCounterMu.Lock()
	eventCount := p.eventCounter
	p.eventCounter = 0
	p.eventCounterMu.Unlock()

	duration := time.Since(start)
	log.Printf("[INFO] Persisted events to disk (%d events, %v)", eventCount, duration)

	return nil
}

// NotifyEvent should be called when a new event is stored.
// It triggers a flush if the threshold is reached.
func (p *Persister) NotifyEvent() {
	p.eventCounterMu.Lock()
	p.eventCounter++
	count := p.eventCounter
	p.eventCounterMu.Unlock()

	// Check if threshold reached
	if count >= p.flushThreshold {
		log.Printf("[INFO] Event threshold reached (%d events), triggering flush", count)
		if err := p.flush(); err != nil {
			log.Printf("[ERROR] Threshold flush failed: %v", err)
		}
	}
}

// LoadFromDisk loads events from disk on startup.
func (p *Persister) LoadFromDisk(days int) error {
	if days <= 0 {
		days = 7 // Default to 7 days
	}

	log.Printf("[INFO] Loading events from disk (last %d days)", days)

	start := time.Now()

	if err := p.store.LoadFromDisk(p.logDir, days); err != nil {
		return fmt.Errorf("failed to load events from disk: %w", err)
	}

	duration := time.Since(start)
	log.Printf("[INFO] Loaded events from disk (%v)", duration)

	return nil
}

// GetStats returns current persister statistics.
func (p *Persister) GetStats() PersisterStats {
	p.eventCounterMu.Lock()
	eventCount := p.eventCounter
	p.eventCounterMu.Unlock()

	p.lastFlushMu.RLock()
	lastFlush := p.lastFlush
	p.lastFlushMu.RUnlock()

	return PersisterStats{
		EventsPending:   eventCount,
		LastFlush:       lastFlush,
		TimeSinceFlush:  time.Since(lastFlush),
		FlushInterval:   p.flushInterval,
		FlushThreshold:  p.flushThreshold,
	}
}

// PersisterStats holds runtime statistics for the Persister.
type PersisterStats struct {
	EventsPending   int
	LastFlush       time.Time
	TimeSinceFlush  time.Duration
	FlushInterval   time.Duration
	FlushThreshold  int
}

// ForceFlush triggers an immediate flush (useful for testing or manual operations).
func (p *Persister) ForceFlush() error {
	log.Printf("[INFO] Manual flush triggered")
	return p.flush()
}
