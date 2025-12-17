package config

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/spf13/viper"
)

// DefaultConfig returns a configuration with default values
func DefaultConfig() *Config {
	hostname, _ := os.Hostname()
	if hostname == "" {
		hostname = "maltrail-sensor"
	}

	homeDir, _ := os.UserHomeDir()
	trailsFile := filepath.Join(homeDir, ".maltrail", "trails.csv")

	return &Config{
		Sensor: SensorConfig{
			MonitorInterfaces: []string{"any"},
			CaptureBufferSize: 10 * 1024 * 1024, // 10MB
			WorkerCount:       runtime.NumCPU(),
			CaptureFilter:     "udp or (tcp and (tcp[tcpflags] == tcp-syn or port 80 or port 443))",
			UseHeuristics:     true,
			CheckHostDomains:  true,
			CheckMissingHost:  true,
			SnapLen:           65535,
			CaptureTimeout:    100 * time.Millisecond,
			SensorName:        hostname,
			Plugins:           []string{},
		},
		Server: ServerConfig{
			HTTPAddress:            "0.0.0.0",
			HTTPPort:               8338,
			UseSSL:                 false,
			SSLCertFile:            "",
			SSLKeyFile:             "",
			UDPAddress:             "0.0.0.0",
			UDPPort:                8337,
			UpdateTrails:           false,
			SessionExpirationHours: 24,
			HTMLDir:                "./html",
		},
		Logging: LoggingConfig{
			LogDir:              "./logs",
			LogServer:           "",
			SyslogServer:        "",
			LogstashServer:      "",
			DisableLocalStorage: false,
			Console:             false,
			RemoteSeverityRegex: "",
		},
		Trails: TrailsConfig{
			TrailsFile:      trailsFile,
			UpdatePeriod:    24 * time.Hour,
			UpdateServer:    "",
			CustomTrailsDir: "./trails/custom",
			CustomTrailsURL: "",
			DisabledFeeds:   []string{},
			IPMinimumFeeds:  3,
			UseFeedUpdates:  true,
		},
		Users: []UserConfig{
			{
				Username:     "admin",
				PasswordHash: "9ab3cd9d67bf49d01f6a2e33571f9bf638b7e32953c4c688cf39064b6586e9b2", // changeme!
				UID:          0,
				NetFilter:    "*",
			},
		},
	}
}

// Load loads configuration from file and environment variables
func Load(configPath string) (*Config, error) {
	v := viper.New()

	// Set default values
	setDefaults(v)

	// Configure viper
	v.SetConfigType("yaml")
	v.SetEnvPrefix("MALTRAIL")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()

	// Load config file if specified
	if configPath != "" {
		v.SetConfigFile(configPath)
	} else {
		// Search in common locations
		v.SetConfigName("maltrail")
		v.AddConfigPath(".")
		v.AddConfigPath("./configs")
		v.AddConfigPath("/etc/maltrail")

		homeDir, err := os.UserHomeDir()
		if err == nil {
			v.AddConfigPath(filepath.Join(homeDir, ".maltrail"))
		}
	}

	// Read config file
	if err := v.ReadInConfig(); err != nil {
		if _, ok := err.(viper.ConfigFileNotFoundError); !ok {
			return nil, fmt.Errorf("failed to read config file: %w", err)
		}
		// Config file not found, use defaults
	}

	// Unmarshal into config struct
	cfg := &Config{}
	if err := v.Unmarshal(cfg); err != nil {
		return nil, fmt.Errorf("failed to unmarshal config: %w", err)
	}

	// Apply auto-detection for certain fields
	cfg.applyAutoDetection()

	// Expand paths
	cfg.expandPaths()

	// Validate config
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	return cfg, nil
}

// LoadWithDefaults loads configuration with fallback to defaults
func LoadWithDefaults(configPath string) *Config {
	cfg, err := Load(configPath)
	if err != nil {
		return DefaultConfig()
	}
	return cfg
}

// setDefaults sets default values in viper
func setDefaults(v *viper.Viper) {
	defaults := DefaultConfig()

	// Sensor defaults
	v.SetDefault("sensor.monitor_interfaces", defaults.Sensor.MonitorInterfaces)
	v.SetDefault("sensor.capture_buffer_size", defaults.Sensor.CaptureBufferSize)
	v.SetDefault("sensor.worker_count", defaults.Sensor.WorkerCount)
	v.SetDefault("sensor.capture_filter", defaults.Sensor.CaptureFilter)
	v.SetDefault("sensor.use_heuristics", defaults.Sensor.UseHeuristics)
	v.SetDefault("sensor.check_host_domains", defaults.Sensor.CheckHostDomains)
	v.SetDefault("sensor.check_missing_host", defaults.Sensor.CheckMissingHost)
	v.SetDefault("sensor.snap_len", defaults.Sensor.SnapLen)
	v.SetDefault("sensor.capture_timeout", defaults.Sensor.CaptureTimeout)
	v.SetDefault("sensor.sensor_name", defaults.Sensor.SensorName)
	v.SetDefault("sensor.plugins", defaults.Sensor.Plugins)

	// Server defaults
	v.SetDefault("server.http_address", defaults.Server.HTTPAddress)
	v.SetDefault("server.http_port", defaults.Server.HTTPPort)
	v.SetDefault("server.use_ssl", defaults.Server.UseSSL)
	v.SetDefault("server.ssl_cert_file", defaults.Server.SSLCertFile)
	v.SetDefault("server.ssl_key_file", defaults.Server.SSLKeyFile)
	v.SetDefault("server.udp_address", defaults.Server.UDPAddress)
	v.SetDefault("server.udp_port", defaults.Server.UDPPort)
	v.SetDefault("server.update_trails", defaults.Server.UpdateTrails)
	v.SetDefault("server.session_expiration_hours", defaults.Server.SessionExpirationHours)
	v.SetDefault("server.html_dir", defaults.Server.HTMLDir)

	// Logging defaults
	v.SetDefault("logging.log_dir", defaults.Logging.LogDir)
	v.SetDefault("logging.log_server", defaults.Logging.LogServer)
	v.SetDefault("logging.syslog_server", defaults.Logging.SyslogServer)
	v.SetDefault("logging.logstash_server", defaults.Logging.LogstashServer)
	v.SetDefault("logging.disable_local_storage", defaults.Logging.DisableLocalStorage)
	v.SetDefault("logging.console", defaults.Logging.Console)
	v.SetDefault("logging.remote_severity_regex", defaults.Logging.RemoteSeverityRegex)

	// Trails defaults
	v.SetDefault("trails.trails_file", defaults.Trails.TrailsFile)
	v.SetDefault("trails.update_period", defaults.Trails.UpdatePeriod)
	v.SetDefault("trails.update_server", defaults.Trails.UpdateServer)
	v.SetDefault("trails.custom_trails_dir", defaults.Trails.CustomTrailsDir)
	v.SetDefault("trails.custom_trails_url", defaults.Trails.CustomTrailsURL)
	v.SetDefault("trails.disabled_feeds", defaults.Trails.DisabledFeeds)
	v.SetDefault("trails.ip_minimum_feeds", defaults.Trails.IPMinimumFeeds)
	v.SetDefault("trails.use_feed_updates", defaults.Trails.UseFeedUpdates)

	// Users defaults
	v.SetDefault("users", defaults.Users)
}

// applyAutoDetection applies automatic detection for certain config fields
func (c *Config) applyAutoDetection() {
	// Auto-detect worker count if set to 0
	if c.Sensor.WorkerCount == 0 {
		c.Sensor.WorkerCount = runtime.NumCPU()
	}

	// Auto-detect sensor name if empty
	if c.Sensor.SensorName == "" {
		hostname, _ := os.Hostname()
		if hostname != "" {
			c.Sensor.SensorName = hostname
		} else {
			c.Sensor.SensorName = "maltrail-sensor"
		}
	}
}

// expandPaths expands ~ and environment variables in path fields
func (c *Config) expandPaths() {
	c.Logging.LogDir = expandPath(c.Logging.LogDir)
	c.Trails.TrailsFile = expandPath(c.Trails.TrailsFile)
	c.Trails.CustomTrailsDir = expandPath(c.Trails.CustomTrailsDir)
	c.Server.HTMLDir = expandPath(c.Server.HTMLDir)
	c.Server.SSLCertFile = expandPath(c.Server.SSLCertFile)
	c.Server.SSLKeyFile = expandPath(c.Server.SSLKeyFile)
}

// expandPath expands ~ and environment variables in a path
func expandPath(path string) string {
	if path == "" {
		return path
	}

	// Expand ~
	if strings.HasPrefix(path, "~/") {
		homeDir, err := os.UserHomeDir()
		if err == nil {
			path = filepath.Join(homeDir, path[2:])
		}
	}

	// Expand environment variables
	path = os.ExpandEnv(path)

	return path
}

// Validate validates the configuration
func (c *Config) Validate() error {
	// Validate sensor config
	if c.Sensor.WorkerCount <= 0 {
		return fmt.Errorf("sensor.worker_count must be positive")
	}
	if c.Sensor.SnapLen <= 0 {
		return fmt.Errorf("sensor.snap_len must be positive")
	}
	if c.Sensor.CaptureTimeout <= 0 {
		return fmt.Errorf("sensor.capture_timeout must be positive")
	}

	// Validate server config
	if c.Server.HTTPPort <= 0 || c.Server.HTTPPort > 65535 {
		return fmt.Errorf("server.http_port must be between 1 and 65535")
	}
	if c.Server.UDPPort <= 0 || c.Server.UDPPort > 65535 {
		return fmt.Errorf("server.udp_port must be between 1 and 65535")
	}
	if c.Server.UseSSL {
		if c.Server.SSLCertFile == "" {
			return fmt.Errorf("server.ssl_cert_file is required when use_ssl is true")
		}
		if c.Server.SSLKeyFile == "" {
			return fmt.Errorf("server.ssl_key_file is required when use_ssl is true")
		}
	}

	// Validate trails config
	if c.Trails.UpdatePeriod < time.Minute {
		return fmt.Errorf("trails.update_period must be at least 1 minute")
	}
	if c.Trails.IPMinimumFeeds < 1 {
		return fmt.Errorf("trails.ip_minimum_feeds must be at least 1")
	}

	return nil
}

// IsAdmin checks if a user has admin privileges
func (u *UserConfig) IsAdmin() bool {
	return u.UID == 0
}

// HasNetworkAccess checks if user can access the given network
func (u *UserConfig) HasNetworkAccess(network string) bool {
	if u.NetFilter == "*" {
		return true
	}
	// Simple prefix matching for network filters
	filters := strings.Split(u.NetFilter, ",")
	for _, filter := range filters {
		filter = strings.TrimSpace(filter)
		if filter == "*" || strings.HasPrefix(network, filter) {
			return true
		}
	}
	return false
}
