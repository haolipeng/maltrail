package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestDefaultConfig(t *testing.T) {
	cfg := DefaultConfig()

	if cfg == nil {
		t.Fatal("DefaultConfig returned nil")
	}

	// Verify sensor defaults
	if cfg.Sensor.WorkerCount <= 0 {
		t.Error("Expected positive worker count")
	}
	if cfg.Sensor.SnapLen <= 0 {
		t.Error("Expected positive snap length")
	}
	if !cfg.Sensor.UseHeuristics {
		t.Error("Expected heuristics to be enabled by default")
	}

	// Verify server defaults
	if cfg.Server.HTTPPort <= 0 {
		t.Error("Expected positive HTTP port")
	}

	// Verify logging defaults
	if cfg.Logging.LogDir == "" {
		t.Error("Expected log directory to be set")
	}

	// Verify trails defaults
	if cfg.Trails.UpdatePeriod <= 0 {
		t.Error("Expected positive update period")
	}
}

func TestLoadFromYAML(t *testing.T) {
	// Create temporary config file
	tmpDir := t.TempDir()
	configPath := filepath.Join(tmpDir, "test-config.yaml")

	yamlContent := `
sensor:
  monitor_interfaces:
    - eth0
    - eth1
  worker_count: 4
  use_heuristics: false

server:
  http_port: 9999

logging:
  log_dir: /tmp/test-logs
  console: true

trails:
  update_period: 1h
`

	if err := os.WriteFile(configPath, []byte(yamlContent), 0644); err != nil {
		t.Fatalf("Failed to write test config: %v", err)
	}

	// Load config
	cfg, err := Load(configPath)
	if err != nil {
		t.Fatalf("Failed to load config: %v", err)
	}

	// Verify loaded values
	if len(cfg.Sensor.MonitorInterfaces) != 2 {
		t.Errorf("Expected 2 interfaces, got %d", len(cfg.Sensor.MonitorInterfaces))
	}
	if cfg.Sensor.MonitorInterfaces[0] != "eth0" {
		t.Errorf("Expected eth0, got %s", cfg.Sensor.MonitorInterfaces[0])
	}
	if cfg.Sensor.WorkerCount != 4 {
		t.Errorf("Expected worker count 4, got %d", cfg.Sensor.WorkerCount)
	}
	if cfg.Sensor.UseHeuristics {
		t.Error("Expected heuristics to be disabled")
	}
	if cfg.Server.HTTPPort != 9999 {
		t.Errorf("Expected port 9999, got %d", cfg.Server.HTTPPort)
	}
	if cfg.Logging.LogDir != "/tmp/test-logs" {
		t.Errorf("Expected /tmp/test-logs, got %s", cfg.Logging.LogDir)
	}
	if !cfg.Logging.Console {
		t.Error("Expected console to be enabled")
	}
	if cfg.Trails.UpdatePeriod != time.Hour {
		t.Errorf("Expected 1h update period, got %v", cfg.Trails.UpdatePeriod)
	}
}

func TestConfigValidation(t *testing.T) {
	tests := []struct {
		name      string
		modify    func(*Config)
		expectErr bool
	}{
		{
			name: "valid config",
			modify: func(c *Config) {
				// No modifications, should be valid
			},
			expectErr: false,
		},
		{
			name: "invalid worker count",
			modify: func(c *Config) {
				c.Sensor.WorkerCount = 0
			},
			expectErr: true,
		},
		{
			name: "invalid snap len",
			modify: func(c *Config) {
				c.Sensor.SnapLen = 0
			},
			expectErr: true,
		},
		{
			name: "invalid HTTP port",
			modify: func(c *Config) {
				c.Server.HTTPPort = 99999
			},
			expectErr: true,
		},
		{
			name: "SSL without cert file",
			modify: func(c *Config) {
				c.Server.UseSSL = true
				c.Server.SSLCertFile = ""
			},
			expectErr: true,
		},
		{
			name: "invalid update period",
			modify: func(c *Config) {
				c.Trails.UpdatePeriod = 30 * time.Second
			},
			expectErr: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			tt.modify(cfg)

			err := cfg.Validate()
			if tt.expectErr && err == nil {
				t.Error("Expected validation error but got none")
			}
			if !tt.expectErr && err != nil {
				t.Errorf("Expected no validation error but got: %v", err)
			}
		})
	}
}

func TestUserConfigMethods(t *testing.T) {
	admin := UserConfig{
		Username: "admin",
		UID:      0,
		NetFilter: "*",
	}

	user := UserConfig{
		Username: "user",
		UID:      1,
		NetFilter: "192.168.1,10.0.0",
	}

	// Test IsAdmin
	if !admin.IsAdmin() {
		t.Error("Expected admin to be admin")
	}
	if user.IsAdmin() {
		t.Error("Expected user not to be admin")
	}

	// Test HasNetworkAccess
	if !admin.HasNetworkAccess("any.network.123") {
		t.Error("Expected admin to have access to any network")
	}

	if !user.HasNetworkAccess("192.168.1.100") {
		t.Error("Expected user to have access to 192.168.1.100")
	}

	if user.HasNetworkAccess("172.16.0.1") {
		t.Error("Expected user not to have access to 172.16.0.1")
	}
}
