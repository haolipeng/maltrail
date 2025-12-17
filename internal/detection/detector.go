// Package detection provides threat detection functionality.
package detection

import (
	"maltrail/internal/capture"
	"maltrail/internal/config"
	"maltrail/internal/event"
	"maltrail/internal/trails"
)

// Detector performs threat detection on packets
type Detector struct {
	trailsDB *trails.TrailsDB
	config   *config.SensorConfig

	// Heuristic engine (if enabled)
	heuristics *HeuristicEngine
}

// New creates a new detector
func New(db *trails.TrailsDB, cfg *config.SensorConfig) *Detector {
	d := &Detector{
		trailsDB: db,
		config:   cfg,
	}

	// Initialize heuristic engine if enabled
	if cfg.UseHeuristics {
		d.heuristics = NewHeuristicEngine(cfg)
	}

	return d
}

// Detect performs detection on a packet and returns any generated events
func (d *Detector) Detect(pkt *capture.PacketInfo) []*event.Event {
	var events []*event.Event

	// 1. Trail-based detection
	trailEvents := d.detectTrails(pkt)
	events = append(events, trailEvents...)

	// 2. Heuristic detection (if enabled)
	if d.heuristics != nil {
		heuristicEvents := d.heuristics.Detect(pkt)
		events = append(events, heuristicEvents...)
	}

	return events
}

// Close cleans up detector resources
func (d *Detector) Close() error {
	if d.heuristics != nil {
		return d.heuristics.Close()
	}
	return nil
}
