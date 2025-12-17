// Package logger provides event logging functionality for Maltrail.
package logger

import (
	"maltrail/internal/event"
)

// Logger is the interface for event loggers
type Logger interface {
	// Log logs an event
	Log(event *event.Event) error

	// Close closes the logger and releases resources
	Close() error

	// Flush flushes any buffered log entries
	Flush() error
}

// MultiLogger logs events to multiple loggers
type MultiLogger struct {
	loggers []Logger
}

// NewMultiLogger creates a new multi-logger
func NewMultiLogger(loggers ...Logger) *MultiLogger {
	return &MultiLogger{
		loggers: loggers,
	}
}

// Log logs an event to all registered loggers
func (m *MultiLogger) Log(evt *event.Event) error {
	for _, logger := range m.loggers {
		if err := logger.Log(evt); err != nil {
			// Continue logging to other loggers even if one fails
			// Consider adding error handling/logging here
			continue
		}
	}
	return nil
}

// Close closes all registered loggers
func (m *MultiLogger) Close() error {
	for _, logger := range m.loggers {
		if err := logger.Close(); err != nil {
			// Continue closing other loggers
			continue
		}
	}
	return nil
}

// Flush flushes all registered loggers
func (m *MultiLogger) Flush() error {
	for _, logger := range m.loggers {
		if err := logger.Flush(); err != nil {
			// Continue flushing other loggers
			continue
		}
	}
	return nil
}

// AddLogger adds a logger to the multi-logger
func (m *MultiLogger) AddLogger(logger Logger) {
	m.loggers = append(m.loggers, logger)
}
