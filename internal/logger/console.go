package logger

import (
	"fmt"
	"io"
	"os"
	"sync"

	"maltrail/internal/event"
)

// ConsoleLogger logs events to the console
type ConsoleLogger struct {
	mu     sync.Mutex
	writer io.Writer
	format string
	color  bool
}

// ConsoleLoggerConfig holds configuration for console logger
type ConsoleLoggerConfig struct {
	// Writer is the output writer (default: os.Stdout)
	Writer io.Writer

	// Format is the log format (json, text, csv)
	Format string

	// Color enables colored output
	Color bool
}

// NewConsoleLogger creates a new console logger
func NewConsoleLogger(config ConsoleLoggerConfig) *ConsoleLogger {
	// Set defaults
	if config.Writer == nil {
		config.Writer = os.Stdout
	}
	if config.Format == "" {
		config.Format = "text"
	}

	return &ConsoleLogger{
		writer: config.Writer,
		format: config.Format,
		color:  config.Color,
	}
}

// Log logs an event to the console
func (l *ConsoleLogger) Log(evt *event.Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	var output string
	var err error

	switch l.format {
	case "json":
		output, err = evt.ToJSON()
		if err != nil {
			return fmt.Errorf("failed to format event as JSON: %w", err)
		}
	case "csv":
		output = evt.ToCSV()
	case "cef":
		output = evt.ToSyslogCEF()
	default:
		output = evt.String()
	}

	// Add color if enabled
	if l.color {
		output = l.colorize(evt, output)
	}

	// Write to console
	if _, err := fmt.Fprintln(l.writer, output); err != nil {
		return fmt.Errorf("failed to write to console: %w", err)
	}

	return nil
}

// Flush flushes the console logger (no-op for console)
func (l *ConsoleLogger) Flush() error {
	// Console is unbuffered, nothing to flush
	return nil
}

// Close closes the console logger
func (l *ConsoleLogger) Close() error {
	// Nothing to close for console logger
	return nil
}

// colorize adds ANSI color codes based on severity
func (l *ConsoleLogger) colorize(evt *event.Event, output string) string {
	const (
		colorReset    = "\033[0m"
		colorRed      = "\033[31m"
		colorYellow   = "\033[33m"
		colorBlue     = "\033[34m"
		colorMagenta  = "\033[35m"
		colorCyan     = "\033[36m"
		colorGray     = "\033[90m"
		colorBoldRed  = "\033[1;31m"
	)

	var color string
	switch evt.Severity {
	case event.SeverityCritical:
		color = colorBoldRed
	case event.SeverityHigh:
		color = colorRed
	case event.SeverityMedium:
		color = colorYellow
	case event.SeverityLow:
		color = colorCyan
	default:
		color = colorGray
	}

	return fmt.Sprintf("%s%s%s", color, output, colorReset)
}
