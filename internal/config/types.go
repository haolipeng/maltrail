// Package config provides configuration management for Maltrail.
package config

import (
	"time"
)

// Config represents the main configuration structure
type Config struct {
	Sensor  SensorConfig  `yaml:"sensor" mapstructure:"sensor"`
	Server  ServerConfig  `yaml:"server" mapstructure:"server"`
	Logging LoggingConfig `yaml:"logging" mapstructure:"logging"`
	Trails  TrailsConfig  `yaml:"trails" mapstructure:"trails"`
	Users   []UserConfig  `yaml:"users" mapstructure:"users"`
}

// SensorConfig holds sensor-specific configuration
type SensorConfig struct {
	// MonitorInterfaces is a list of network interfaces to monitor
	MonitorInterfaces []string `yaml:"monitor_interfaces" mapstructure:"monitor_interfaces"`

	// CaptureBufferSize is the size of the capture buffer in bytes
	CaptureBufferSize int64 `yaml:"capture_buffer_size" mapstructure:"capture_buffer_size"`

	// WorkerCount is the number of packet processing workers
	WorkerCount int `yaml:"worker_count" mapstructure:"worker_count"`

	// CaptureFilter is the BPF filter expression
	CaptureFilter string `yaml:"capture_filter" mapstructure:"capture_filter"`

	// UseHeuristics enables heuristic detection
	UseHeuristics bool `yaml:"use_heuristics" mapstructure:"use_heuristics"`

	// CheckHostDomains enables Host header domain checking
	CheckHostDomains bool `yaml:"check_host_domains" mapstructure:"check_host_domains"`

	// CheckMissingHost flags requests without Host header
	CheckMissingHost bool `yaml:"check_missing_host" mapstructure:"check_missing_host"`

	// SnapLen is the maximum bytes to capture per packet
	SnapLen int `yaml:"snap_len" mapstructure:"snap_len"`

	// CaptureTimeout is the packet capture timeout
	CaptureTimeout time.Duration `yaml:"capture_timeout" mapstructure:"capture_timeout"`

	// SensorName is the identifier for this sensor
	SensorName string `yaml:"sensor_name" mapstructure:"sensor_name"`

	// Plugins is a list of plugin names to load
	Plugins []string `yaml:"plugins" mapstructure:"plugins"`
}

// ServerConfig holds server-specific configuration
type ServerConfig struct {
	// HTTPAddress is the HTTP server bind address
	HTTPAddress string `yaml:"http_address" mapstructure:"http_address"`

	// HTTPPort is the HTTP server port
	HTTPPort int `yaml:"http_port" mapstructure:"http_port"`

	// UseSSL enables HTTPS
	UseSSL bool `yaml:"use_ssl" mapstructure:"use_ssl"`

	// SSLCertFile is the path to the SSL certificate
	SSLCertFile string `yaml:"ssl_cert_file" mapstructure:"ssl_cert_file"`

	// SSLKeyFile is the path to the SSL private key
	SSLKeyFile string `yaml:"ssl_key_file" mapstructure:"ssl_key_file"`

	// UDPAddress is the UDP log receiver bind address
	UDPAddress string `yaml:"udp_address" mapstructure:"udp_address"`

	// UDPPort is the UDP log receiver port
	UDPPort int `yaml:"udp_port" mapstructure:"udp_port"`

	// UpdateTrails enables trail updates on the server
	UpdateTrails bool `yaml:"update_trails" mapstructure:"update_trails"`

	// SessionExpirationHours is the session timeout in hours
	SessionExpirationHours int `yaml:"session_expiration_hours" mapstructure:"session_expiration_hours"`

	// HTMLDir is the directory containing web assets
	HTMLDir string `yaml:"html_dir" mapstructure:"html_dir"`
}

// LoggingConfig holds logging configuration
type LoggingConfig struct {
	// LogDir is the directory for log files
	LogDir string `yaml:"log_dir" mapstructure:"log_dir"`

	// LogServer is the remote log server address (host:port)
	LogServer string `yaml:"log_server" mapstructure:"log_server"`

	// SyslogServer is the syslog server address (host:port)
	SyslogServer string `yaml:"syslog_server" mapstructure:"syslog_server"`

	// LogstashServer is the Logstash server address (host:port)
	LogstashServer string `yaml:"logstash_server" mapstructure:"logstash_server"`

	// DisableLocalStorage disables local log storage
	DisableLocalStorage bool `yaml:"disable_local_storage" mapstructure:"disable_local_storage"`

	// Console enables console output
	Console bool `yaml:"console" mapstructure:"console"`

	// RemoteSeverityRegex is the regex for severity extraction
	RemoteSeverityRegex string `yaml:"remote_severity_regex" mapstructure:"remote_severity_regex"`
}

// TrailsConfig holds trail management configuration
type TrailsConfig struct {
	// TrailsFile is the path to the trails database
	TrailsFile string `yaml:"trails_file" mapstructure:"trails_file"`

	// UpdatePeriod is the trail update interval
	UpdatePeriod time.Duration `yaml:"update_period" mapstructure:"update_period"`

	// UpdateServer is the remote trails server URL
	UpdateServer string `yaml:"update_server" mapstructure:"update_server"`

	// CustomTrailsDir is the path to custom trails directory
	CustomTrailsDir string `yaml:"custom_trails_dir" mapstructure:"custom_trails_dir"`

	// CustomTrailsURL is the URL to remote custom trails
	CustomTrailsURL string `yaml:"custom_trails_url" mapstructure:"custom_trails_url"`

	// DisabledFeeds is a list of disabled feed names
	DisabledFeeds []string `yaml:"disabled_feeds" mapstructure:"disabled_feeds"`

	// IPMinimumFeeds is the minimum number of feeds for IP trails
	IPMinimumFeeds int `yaml:"ip_minimum_feeds" mapstructure:"ip_minimum_feeds"`

	// UseFeedUpdates enables online feed updates
	UseFeedUpdates bool `yaml:"use_feed_updates" mapstructure:"use_feed_updates"`
}

// UserConfig represents a user configuration entry
type UserConfig struct {
	// Username is the user's login name
	Username string `yaml:"username" mapstructure:"username"`

	// PasswordHash is the SHA-256 hash of the password
	PasswordHash string `yaml:"password_hash" mapstructure:"password_hash"`

	// UID is the user ID (0 = admin)
	UID int `yaml:"uid" mapstructure:"uid"`

	// NetFilter is the network filter for this user (* = all networks)
	NetFilter string `yaml:"net_filter" mapstructure:"net_filter"`
}
