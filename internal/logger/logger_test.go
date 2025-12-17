package logger

import (
	"bytes"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"maltrail/internal/event"
)

func TestFileLogger(t *testing.T) {
	tmpDir := t.TempDir()

	config := FileLoggerConfig{
		LogDir:        tmpDir,
		RotateDaily:   false,
		Compress:      false,
		BufferSize:    1024,
		FlushInterval: 100 * time.Millisecond,
		Format:        "json",
	}

	logger, err := NewFileLogger(config)
	if err != nil {
		t.Fatalf("Failed to create file logger: %v", err)
	}
	defer logger.Close()

	// Create test event
	evt := event.NewEvent(event.EventTypeTrail, event.SeverityHigh, "test-sensor")
	evt.SourceIP = net.ParseIP("192.168.1.100")
	evt.DestIP = net.ParseIP("10.0.0.1")
	evt.TrailValue = "malware.com"
	evt.TrailInfo = "Test malware domain"

	// Log event
	if err := logger.Log(evt); err != nil {
		t.Fatalf("Failed to log event: %v", err)
	}

	// Flush to ensure data is written
	if err := logger.Flush(); err != nil {
		t.Fatalf("Failed to flush logger: %v", err)
	}

	// Read log file
	logFile := logger.GetCurrentLogFile()
	if logFile == "" {
		t.Fatal("Expected log file to be set")
	}

	data, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("Failed to read log file: %v", err)
	}

	content := string(data)
	if !strings.Contains(content, "malware.com") {
		t.Error("Expected log file to contain trail value")
	}
	if !strings.Contains(content, "192.168.1.100") {
		t.Error("Expected log file to contain source IP")
	}
}

func TestFileLoggerFormats(t *testing.T) {
	formats := []string{"json", "csv", "text", "cef"}

	for _, format := range formats {
		t.Run(format, func(t *testing.T) {
			tmpDir := t.TempDir()

			config := FileLoggerConfig{
				LogDir:        tmpDir,
				RotateDaily:   false,
				Compress:      false,
				BufferSize:    1024,
				FlushInterval: 100 * time.Millisecond,
				Format:        format,
			}

			logger, err := NewFileLogger(config)
			if err != nil {
				t.Fatalf("Failed to create file logger: %v", err)
			}
			defer logger.Close()

			evt := event.NewEvent(event.EventTypeTrail, event.SeverityHigh, "test-sensor")
			evt.SourceIP = net.ParseIP("192.168.1.100")
			evt.DestIP = net.ParseIP("10.0.0.1")
			evt.TrailValue = "test.com"

			if err := logger.Log(evt); err != nil {
				t.Fatalf("Failed to log event: %v", err)
			}

			if err := logger.Flush(); err != nil {
				t.Fatalf("Failed to flush logger: %v", err)
			}

			// Verify file was created
			logFile := logger.GetCurrentLogFile()
			if _, err := os.Stat(logFile); os.IsNotExist(err) {
				t.Errorf("Log file does not exist: %s", logFile)
			}
		})
	}
}

func TestFileLoggerRotation(t *testing.T) {
	tmpDir := t.TempDir()

	config := FileLoggerConfig{
		LogDir:        tmpDir,
		RotateDaily:   true,
		Compress:      false,
		BufferSize:    1024,
		FlushInterval: 100 * time.Millisecond,
		Format:        "json",
	}

	logger, err := NewFileLogger(config)
	if err != nil {
		t.Fatalf("Failed to create file logger: %v", err)
	}
	defer logger.Close()

	firstFile := logger.GetCurrentLogFile()
	if firstFile == "" {
		t.Fatal("Expected log file to be set")
	}

	// Check that filename contains date
	currentDate := time.Now().Format("2006-01-02")
	if !strings.Contains(firstFile, currentDate) {
		t.Errorf("Expected filename to contain date %s, got %s", currentDate, firstFile)
	}

	// Log an event
	evt := event.NewEvent(event.EventTypeTrail, event.SeverityHigh, "test-sensor")
	evt.SourceIP = net.ParseIP("192.168.1.100")
	evt.DestIP = net.ParseIP("10.0.0.1")

	if err := logger.Log(evt); err != nil {
		t.Fatalf("Failed to log event: %v", err)
	}

	if err := logger.Flush(); err != nil {
		t.Fatalf("Failed to flush logger: %v", err)
	}
}

func TestConsoleLogger(t *testing.T) {
	// Create buffer to capture output
	var buf bytes.Buffer

	config := ConsoleLoggerConfig{
		Writer: &buf,
		Format: "text",
		Color:  false,
	}

	logger := NewConsoleLogger(config)

	evt := event.NewEvent(event.EventTypeTrail, event.SeverityHigh, "test-sensor")
	evt.SourceIP = net.ParseIP("192.168.1.100")
	evt.DestIP = net.ParseIP("10.0.0.1")
	evt.TrailValue = "malware.com"
	evt.TrailInfo = "Test malware domain"

	if err := logger.Log(evt); err != nil {
		t.Fatalf("Failed to log to console: %v", err)
	}

	output := buf.String()

	if !strings.Contains(output, "192.168.1.100") {
		t.Error("Expected console output to contain source IP")
	}
	if !strings.Contains(output, "malware.com") {
		t.Error("Expected console output to contain trail value")
	}
}

func TestConsoleLoggerWithColor(t *testing.T) {
	var buf bytes.Buffer

	config := ConsoleLoggerConfig{
		Writer: &buf,
		Format: "text",
		Color:  true,
	}

	logger := NewConsoleLogger(config)

	// Test different severity levels
	severities := []event.Severity{
		event.SeverityLow,
		event.SeverityMedium,
		event.SeverityHigh,
		event.SeverityCritical,
	}

	for _, severity := range severities {
		buf.Reset()

		evt := event.NewEvent(event.EventTypeTrail, severity, "test-sensor")
		evt.SourceIP = net.ParseIP("192.168.1.100")
		evt.DestIP = net.ParseIP("10.0.0.1")

		if err := logger.Log(evt); err != nil {
			t.Fatalf("Failed to log with severity %s: %v", severity, err)
		}

		output := buf.String()

		// Should contain ANSI color codes
		if !strings.Contains(output, "\033[") {
			t.Errorf("Expected colored output for severity %s", severity)
		}
	}
}

func TestMultiLogger(t *testing.T) {
	tmpDir := t.TempDir()

	// Create file logger
	fileConfig := FileLoggerConfig{
		LogDir:        tmpDir,
		RotateDaily:   false,
		Compress:      false,
		BufferSize:    1024,
		FlushInterval: 100 * time.Millisecond,
		Format:        "json",
	}

	fileLogger, err := NewFileLogger(fileConfig)
	if err != nil {
		t.Fatalf("Failed to create file logger: %v", err)
	}
	defer fileLogger.Close()

	// Create console logger
	var buf bytes.Buffer
	consoleConfig := ConsoleLoggerConfig{
		Writer: &buf,
		Format: "text",
		Color:  false,
	}
	consoleLogger := NewConsoleLogger(consoleConfig)

	// Create multi-logger
	multiLogger := NewMultiLogger(fileLogger, consoleLogger)

	// Log event
	evt := event.NewEvent(event.EventTypeTrail, event.SeverityHigh, "test-sensor")
	evt.SourceIP = net.ParseIP("192.168.1.100")
	evt.DestIP = net.ParseIP("10.0.0.1")
	evt.TrailValue = "malware.com"

	if err := multiLogger.Log(evt); err != nil {
		t.Fatalf("Failed to log with multi-logger: %v", err)
	}

	// Flush all loggers
	if err := multiLogger.Flush(); err != nil {
		t.Fatalf("Failed to flush multi-logger: %v", err)
	}

	// Verify file logger received the event
	logFile := fileLogger.GetCurrentLogFile()
	fileData, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("Failed to read log file: %v", err)
	}

	if !strings.Contains(string(fileData), "malware.com") {
		t.Error("Expected file log to contain trail value")
	}

	// Verify console logger received the event
	consoleOutput := buf.String()
	if !strings.Contains(consoleOutput, "malware.com") {
		t.Error("Expected console log to contain trail value")
	}
}

func TestFileLoggerAutoFlush(t *testing.T) {
	tmpDir := t.TempDir()

	config := FileLoggerConfig{
		LogDir:        tmpDir,
		RotateDaily:   false,
		Compress:      false,
		BufferSize:    1024,
		FlushInterval: 50 * time.Millisecond, // Short interval for testing
		Format:        "json",
	}

	logger, err := NewFileLogger(config)
	if err != nil {
		t.Fatalf("Failed to create file logger: %v", err)
	}
	defer logger.Close()

	evt := event.NewEvent(event.EventTypeTrail, event.SeverityHigh, "test-sensor")
	evt.SourceIP = net.ParseIP("192.168.1.100")
	evt.DestIP = net.ParseIP("10.0.0.1")

	if err := logger.Log(evt); err != nil {
		t.Fatalf("Failed to log event: %v", err)
	}

	// Wait for auto-flush
	time.Sleep(150 * time.Millisecond)

	// Read log file
	logFile := logger.GetCurrentLogFile()
	data, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("Failed to read log file: %v", err)
	}

	if len(data) == 0 {
		t.Error("Expected log file to contain data after auto-flush")
	}
}

func TestFileLoggerCompression(t *testing.T) {
	tmpDir := t.TempDir()

	config := FileLoggerConfig{
		LogDir:        tmpDir,
		RotateDaily:   false,
		Compress:      true,
		BufferSize:    1024,
		FlushInterval: 100 * time.Millisecond,
		Format:        "json",
	}

	logger, err := NewFileLogger(config)
	if err != nil {
		t.Fatalf("Failed to create file logger: %v", err)
	}
	defer logger.Close()

	evt := event.NewEvent(event.EventTypeTrail, event.SeverityHigh, "test-sensor")
	evt.SourceIP = net.ParseIP("192.168.1.100")
	evt.DestIP = net.ParseIP("10.0.0.1")

	if err := logger.Log(evt); err != nil {
		t.Fatalf("Failed to log event: %v", err)
	}

	if err := logger.Flush(); err != nil {
		t.Fatalf("Failed to flush logger: %v", err)
	}

	// Note: With compression enabled, the file won't be directly readable
	// This test just verifies that compression doesn't cause errors
}

func TestArchiveOldLogs(t *testing.T) {
	tmpDir := t.TempDir()

	// Create some old log files
	oldDate := time.Now().AddDate(0, 0, -10)
	oldLogFile := filepath.Join(tmpDir, "old.log")

	if err := os.WriteFile(oldLogFile, []byte("old log data"), 0644); err != nil {
		t.Fatalf("Failed to create old log file: %v", err)
	}

	// Set modification time to 10 days ago
	if err := os.Chtimes(oldLogFile, oldDate, oldDate); err != nil {
		t.Fatalf("Failed to set old file time: %v", err)
	}

	config := FileLoggerConfig{
		LogDir:        tmpDir,
		RotateDaily:   false,
		Compress:      false,
		BufferSize:    1024,
		FlushInterval: 100 * time.Millisecond,
		Format:        "json",
	}

	logger, err := NewFileLogger(config)
	if err != nil {
		t.Fatalf("Failed to create file logger: %v", err)
	}
	defer logger.Close()

	// Archive logs older than 5 days
	if err := logger.ArchiveOldLogs(5); err != nil {
		t.Fatalf("Failed to archive old logs: %v", err)
	}

	// Check that old log was compressed
	compressedFile := oldLogFile + ".gz"
	if _, err := os.Stat(compressedFile); os.IsNotExist(err) {
		t.Error("Expected compressed log file to exist")
	}

	// Check that original file was removed
	if _, err := os.Stat(oldLogFile); !os.IsNotExist(err) {
		t.Error("Expected original log file to be removed")
	}
}
