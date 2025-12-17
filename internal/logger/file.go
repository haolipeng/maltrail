package logger

import (
	"bufio"
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"

	"maltrail/internal/event"
)

// FileLoggerConfig holds configuration for file logger
type FileLoggerConfig struct {
	// LogDir is the directory for log files
	LogDir string

	// RotateDaily enables daily log rotation
	RotateDaily bool

	// Compress enables gzip compression for rotated logs
	Compress bool

	// BufferSize is the size of the write buffer (0 = unbuffered)
	BufferSize int

	// FlushInterval is the interval for automatic flushing
	FlushInterval time.Duration

	// Format is the log format (json, csv, text)
	Format string
}

// FileLogger logs events to files
type FileLogger struct {
	config FileLoggerConfig

	mu          sync.Mutex
	file        *os.File
	writer      *bufio.Writer
	gzWriter    *gzip.Writer
	currentDate string

	stopChan chan struct{}
	doneChan chan struct{}
}

// NewFileLogger creates a new file logger
func NewFileLogger(config FileLoggerConfig) (*FileLogger, error) {
	// Set defaults
	if config.LogDir == "" {
		config.LogDir = "./logs"
	}
	if config.BufferSize == 0 {
		config.BufferSize = 64 * 1024 // 64KB default buffer
	}
	if config.FlushInterval == 0 {
		config.FlushInterval = 5 * time.Second
	}
	if config.Format == "" {
		config.Format = "json"
	}

	// Create log directory
	if err := os.MkdirAll(config.LogDir, 0755); err != nil {
		return nil, fmt.Errorf("failed to create log directory: %w", err)
	}

	logger := &FileLogger{
		config:   config,
		stopChan: make(chan struct{}),
		doneChan: make(chan struct{}),
	}

	// Open initial log file
	if err := logger.rotate(); err != nil {
		return nil, fmt.Errorf("failed to open log file: %w", err)
	}

	// Start auto-flush goroutine
	go logger.autoFlush()

	return logger, nil
}

// Log logs an event
func (l *FileLogger) Log(evt *event.Event) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	// Check if we need to rotate
	if l.config.RotateDaily {
		currentDate := time.Now().Format("2006-01-02")
		if currentDate != l.currentDate {
			if err := l.rotate(); err != nil {
				return fmt.Errorf("failed to rotate log: %w", err)
			}
		}
	}

	// Format the event
	var line string
	var err error

	switch l.config.Format {
	case "json":
		line, err = evt.ToJSON()
		if err != nil {
			return fmt.Errorf("failed to format event as JSON: %w", err)
		}
	case "csv":
		line = evt.ToCSV()
	case "text":
		line = evt.String()
	case "cef":
		line = evt.ToSyslogCEF()
	default:
		line, err = evt.ToJSON()
		if err != nil {
			return fmt.Errorf("failed to format event: %w", err)
		}
	}

	// Write to file
	if _, err := l.writer.WriteString(line + "\n"); err != nil {
		return fmt.Errorf("failed to write log entry: %w", err)
	}

	return nil
}

// Flush flushes buffered log entries
func (l *FileLogger) Flush() error {
	l.mu.Lock()
	defer l.mu.Unlock()

	return l.flush()
}

// flush flushes without locking (internal use)
func (l *FileLogger) flush() error {
	if l.writer != nil {
		if err := l.writer.Flush(); err != nil {
			return fmt.Errorf("failed to flush buffer: %w", err)
		}
	}

	if l.gzWriter != nil {
		if err := l.gzWriter.Flush(); err != nil {
			return fmt.Errorf("failed to flush gzip writer: %w", err)
		}
	}

	if l.file != nil {
		if err := l.file.Sync(); err != nil {
			return fmt.Errorf("failed to sync file: %w", err)
		}
	}

	return nil
}

// Close closes the logger
func (l *FileLogger) Close() error {
	// Stop auto-flush goroutine
	close(l.stopChan)
	<-l.doneChan

	l.mu.Lock()
	defer l.mu.Unlock()

	// Flush any remaining data
	if err := l.flush(); err != nil {
		return err
	}

	// Close writers
	if l.gzWriter != nil {
		if err := l.gzWriter.Close(); err != nil {
			return fmt.Errorf("failed to close gzip writer: %w", err)
		}
	}

	if l.file != nil {
		if err := l.file.Close(); err != nil {
			return fmt.Errorf("failed to close log file: %w", err)
		}
	}

	return nil
}

// rotate rotates the log file
func (l *FileLogger) rotate() error {
	// Close existing file
	if l.file != nil {
		l.flush()

		if l.gzWriter != nil {
			l.gzWriter.Close()
			l.gzWriter = nil
		}

		l.file.Close()
	}

	// Generate filename
	now := time.Now()
	l.currentDate = now.Format("2006-01-02")

	var filename string
	if l.config.RotateDaily {
		filename = filepath.Join(l.config.LogDir, fmt.Sprintf("events-%s.log", l.currentDate))
	} else {
		filename = filepath.Join(l.config.LogDir, "events.log")
	}

	// Open new file
	file, err := os.OpenFile(filename, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		return fmt.Errorf("failed to open log file: %w", err)
	}

	l.file = file

	// Setup writers
	var writer io.Writer = file

	if l.config.Compress {
		l.gzWriter = gzip.NewWriter(file)
		writer = l.gzWriter
	}

	l.writer = bufio.NewWriterSize(writer, l.config.BufferSize)

	return nil
}

// autoFlush automatically flushes the buffer at regular intervals
func (l *FileLogger) autoFlush() {
	ticker := time.NewTicker(l.config.FlushInterval)
	defer ticker.Stop()
	defer close(l.doneChan)

	for {
		select {
		case <-ticker.C:
			l.Flush()
		case <-l.stopChan:
			return
		}
	}
}

// GetCurrentLogFile returns the current log file path
func (l *FileLogger) GetCurrentLogFile() string {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.file != nil {
		return l.file.Name()
	}
	return ""
}

// ArchiveOldLogs archives old log files by compressing them
func (l *FileLogger) ArchiveOldLogs(daysOld int) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	cutoff := time.Now().AddDate(0, 0, -daysOld)

	entries, err := os.ReadDir(l.config.LogDir)
	if err != nil {
		return fmt.Errorf("failed to read log directory: %w", err)
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		info, err := entry.Info()
		if err != nil {
			continue
		}

		// Check if file is old enough
		if info.ModTime().After(cutoff) {
			continue
		}

		// Skip already compressed files
		if filepath.Ext(entry.Name()) == ".gz" {
			continue
		}

		// Compress the file
		filePath := filepath.Join(l.config.LogDir, entry.Name())
		if err := compressFile(filePath); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: failed to compress %s: %v\n", filePath, err)
		}
	}

	return nil
}

// DeleteOldLogs deletes old log files
func (l *FileLogger) DeleteOldLogs(daysOld int) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	cutoff := time.Now().AddDate(0, 0, -daysOld)

	entries, err := os.ReadDir(l.config.LogDir)
	if err != nil {
		return fmt.Errorf("failed to read log directory: %w", err)
	}

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		info, err := entry.Info()
		if err != nil {
			continue
		}

		// Check if file is old enough
		if info.ModTime().After(cutoff) {
			continue
		}

		// Delete the file
		filePath := filepath.Join(l.config.LogDir, entry.Name())
		if err := os.Remove(filePath); err != nil {
			fmt.Fprintf(os.Stderr, "Warning: failed to delete %s: %v\n", filePath, err)
		}
	}

	return nil
}

// compressFile compresses a file using gzip and removes the original
func compressFile(filePath string) error {
	// Open source file
	srcFile, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("failed to open source file: %w", err)
	}
	defer srcFile.Close()

	// Create destination file
	dstPath := filePath + ".gz"
	dstFile, err := os.Create(dstPath)
	if err != nil {
		return fmt.Errorf("failed to create destination file: %w", err)
	}
	defer dstFile.Close()

	// Create gzip writer
	gzWriter := gzip.NewWriter(dstFile)
	defer gzWriter.Close()

	// Copy data
	if _, err := io.Copy(gzWriter, srcFile); err != nil {
		return fmt.Errorf("failed to compress file: %w", err)
	}

	// Close writers to flush
	if err := gzWriter.Close(); err != nil {
		return fmt.Errorf("failed to close gzip writer: %w", err)
	}

	if err := dstFile.Close(); err != nil {
		return fmt.Errorf("failed to close destination file: %w", err)
	}

	// Remove original file
	if err := os.Remove(filePath); err != nil {
		return fmt.Errorf("failed to remove original file: %w", err)
	}

	return nil
}
