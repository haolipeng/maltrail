// Package processor provides concurrent packet processing functionality.
package processor

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"

	"maltrail/internal/capture"
	"maltrail/internal/event"
)

// Processor processes packets concurrently using a worker pool
type Processor struct {
	// Configuration
	workerCount int

	// Channels
	packetsChan chan *capture.PacketInfo
	eventsChan  chan *event.Event

	// Worker pool management
	wg     sync.WaitGroup
	ctx    context.Context
	cancel context.CancelFunc

	// Components
	parser *Parser

	// Statistics (atomic counters)
	packetsProcessed uint64
	packetsDropped   uint64
	eventsGenerated  uint64

	// Detector interface (will be set by user)
	detectFunc DetectFunc
}

// DetectFunc is the function signature for packet detection
// It takes a PacketInfo and returns a slice of Events
type DetectFunc func(*capture.PacketInfo) []*event.Event

// Config holds processor configuration
type Config struct {
	// WorkerCount is the number of worker goroutines
	WorkerCount int

	// PacketsChannelSize is the size of the packets channel buffer
	PacketsChannelSize int

	// EventsChannelSize is the size of the events channel buffer
	EventsChannelSize int
}

// New creates a new packet processor
func New(cfg Config) *Processor {
	// Set defaults
	if cfg.WorkerCount == 0 {
		cfg.WorkerCount = 4 // Default to 4 workers
	}
	if cfg.PacketsChannelSize == 0 {
		cfg.PacketsChannelSize = 10000
	}
	if cfg.EventsChannelSize == 0 {
		cfg.EventsChannelSize = 1000
	}

	ctx, cancel := context.WithCancel(context.Background())

	p := &Processor{
		workerCount: cfg.WorkerCount,
		packetsChan: make(chan *capture.PacketInfo, cfg.PacketsChannelSize),
		eventsChan:  make(chan *event.Event, cfg.EventsChannelSize),
		ctx:         ctx,
		cancel:      cancel,
		parser:      NewParser(),
	}

	return p
}

// SetDetectFunc sets the detection function
func (p *Processor) SetDetectFunc(fn DetectFunc) {
	p.detectFunc = fn
}

// Start starts the worker pool
func (p *Processor) Start() error {
	// Start worker goroutines
	for i := 0; i < p.workerCount; i++ {
		p.wg.Add(1)
		go p.worker(i)
	}

	return nil
}

// Stop stops the processor and waits for workers to finish
func (p *Processor) Stop() error {
	// Cancel context to signal workers to stop
	p.cancel()

	// Wait for all workers to finish
	p.wg.Wait()

	// Close events channel
	close(p.eventsChan)

	return nil
}

// PacketsChan returns the packets input channel
func (p *Processor) PacketsChan() chan<- *capture.PacketInfo {
	return p.packetsChan
}

// EventsChan returns the events output channel
func (p *Processor) EventsChan() <-chan *event.Event {
	return p.eventsChan
}

// Stats returns processor statistics
func (p *Processor) Stats() ProcessorStats {
	return ProcessorStats{
		PacketsProcessed: atomic.LoadUint64(&p.packetsProcessed),
		PacketsDropped:   atomic.LoadUint64(&p.packetsDropped),
		EventsGenerated:  atomic.LoadUint64(&p.eventsGenerated),
		QueueDepth:       len(p.packetsChan),
	}
}

// ProcessorStats holds processor statistics
type ProcessorStats struct {
	PacketsProcessed uint64
	PacketsDropped   uint64
	EventsGenerated  uint64
	QueueDepth       int
}

// worker is the main worker goroutine
func (p *Processor) worker(id int) {
	defer p.wg.Done()

	for {
		select {
		case <-p.ctx.Done():
			return

		case pkt, ok := <-p.packetsChan:
			if !ok {
				return
			}

			// Process the packet
			p.processPacket(pkt)
		}
	}
}

// processPacket processes a single packet
func (p *Processor) processPacket(pkt *capture.PacketInfo) {
	atomic.AddUint64(&p.packetsProcessed, 1)

	// Parse protocol layers
	if err := p.parser.Parse(pkt); err != nil {
		// Parsing error, skip packet
		return
	}

	// Run detection if detector is set
	if p.detectFunc != nil {
		events := p.detectFunc(pkt)

		// Send events to events channel
		for _, evt := range events {
			select {
			case p.eventsChan <- evt:
				atomic.AddUint64(&p.eventsGenerated, 1)
			default:
				// Events channel full, drop event
				atomic.AddUint64(&p.packetsDropped, 1)
			}
		}
	}
}

// SubmitPacket submits a packet for processing (non-blocking)
func (p *Processor) SubmitPacket(pkt *capture.PacketInfo) error {
	select {
	case p.packetsChan <- pkt:
		return nil
	default:
		atomic.AddUint64(&p.packetsDropped, 1)
		return fmt.Errorf("packets queue full")
	}
}
