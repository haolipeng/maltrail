# Maltrail Product Requirements Document (PRD)

## 1. Overview

**Product Name:** Maltrail
**Version:** 0.88
**Project URL:** https://maltrail.github.io
**License:** MIT

Maltrail is a malicious traffic detection system that utilizes publicly available (blacklists, threat intelligence feeds) and custom lists containing malicious and/or suspicious trails (IP addresses, domains, URLs). The system consists of two main components: a **Sensor** that captures and analyzes network traffic, and a **Server** that provides a web-based reporting interface.

---

## 2. Architecture Overview

### 2.1 Component Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                           Network Traffic                                │
└─────────────────────────┬───────────────────────────────────────────────┘
                          │
                          ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                          SENSOR COMPONENT                                │
│  ┌─────────────┐  ┌──────────────┐  ┌─────────────────┐                 │
│  │   Packet    │  │    Trail     │  │    Heuristic    │                 │
│  │  Capture    │──▶│   Matching   │──▶│    Detection    │                │
│  │  (pcapy)    │  │              │  │                 │                 │
│  └─────────────┘  └──────────────┘  └─────────────────┘                 │
│         │                                     │                          │
│         │              ┌──────────────────────┘                          │
│         ▼              ▼                                                 │
│  ┌─────────────────────────────────────┐                                 │
│  │           Event Logging              │                                │
│  │  (Local/Remote/Syslog/Logstash)     │                                │
│  └─────────────────────────────────────┘                                 │
└─────────────────────────────────────────────────────────────────────────┘
                          │
                          │ UDP (optional)
                          ▼
┌─────────────────────────────────────────────────────────────────────────┐
│                          SERVER COMPONENT                                │
│  ┌─────────────┐  ┌──────────────┐  ┌─────────────────┐                 │
│  │    HTTP     │  │    Trail     │  │      Web        │                 │
│  │   Server    │  │   Updates    │  │   Dashboard     │                 │
│  │ (Optional   │  │              │  │                 │                 │
│  │    SSL)     │  │              │  │                 │                 │
│  └─────────────┘  └──────────────┘  └─────────────────┘                 │
└─────────────────────────────────────────────────────────────────────────┘
```

### 2.2 Deployment Models

1. **Standalone Mode:** Sensor and Server run on the same machine
2. **Distributed Mode:** Multiple Sensors report to a centralized Server
3. **Sensor-only Mode:** Sensor logs locally or to external systems (Syslog/Logstash)

---

## 3. Core Features

### 3.1 Sensor Component

#### 3.1.1 Packet Capture

- **Live Capture:** Real-time network traffic monitoring via pcapy/pcapy-ng
- **Offline Analysis:** PCAP file analysis for forensic investigation
- **Multi-interface Support:** Monitor multiple network interfaces simultaneously
- **BPF Filter Support:** Apply Berkeley Packet Filter for targeted capture
- **Protocol Support:**
  - IPv4 and IPv6
  - TCP, UDP, ICMP, ICMPv6
  - Various link-layer types (Ethernet, PPP, RAW, NULL, etc.)
  - VLAN tagged traffic (802.1Q)

#### 3.1.2 Trail Detection

**Trail Types:**
| Trail Type | Description | Example |
|------------|-------------|---------|
| `IP` | Malicious IP address | `192.168.1.100` |
| `IPORT` | IP:Port combination | `192.168.1.100:8080` |
| `DNS` | Malicious domain name | `malware.example.com` |
| `URL` | Malicious URL path | `example.com/malware.exe` |
| `HTTP` | HTTP-based indicators | HTTP headers, content |
| `UA` | Suspicious User-Agent | `Mozilla/4.0 (compatible; MSIE 6.0)` |
| `PATH` | URL path patterns | `/wp-admin/admin-ajax.php` |
| `PORT` | Port-based detection | Port scanning detection |

**Detection Methods:**
1. **Exact Match:** Direct trail lookup in the trails database
2. **Regex Match:** Pattern-based matching for complex trails
3. **Subdomain Match:** Hierarchical domain matching

#### 3.1.3 Heuristic Detection

When `USE_HEURISTICS` is enabled, the sensor performs advanced behavioral analysis:

| Heuristic | Description | Threshold |
|-----------|-------------|-----------|
| Port Scanning | Detects hosts scanning multiple ports | >10 ports/second |
| Web Scanning | Detects automated web scanning | >10 paths/second |
| Potential Infection | Detects lateral movement patterns | >32 connections to infection ports |
| DNS Exhaustion | Detects DNS tunneling/DGA | >1000 subdomains/hour |
| Long Domain Names | Suspicious algorithmically generated domains | >24 characters |
| High Entropy Domains | DGA detection via entropy analysis | >3.5 bits |
| Consonant Threshold | DGA detection via consonant analysis | >9 consecutive consonants |
| Sinkhole Detection | Identifies sinkholed domains | Pattern matching |
| Suspicious User-Agents | Detects malware User-Agent patterns | Regex matching |
| Direct IP URL Access | Suspicious IoT malware patterns | Pattern matching |
| Missing Host Header | Malformed HTTP requests | Header analysis |
| Suspicious Content-Types | Dangerous MIME types | Whitelist matching |
| Proxy Probe Detection | Open proxy scanning | Pattern matching |

**Attack Pattern Detection:**
- SQL Injection
- XSS Injection
- PHP Injection
- LDAP Injection
- XXE Injection
- SSTI Injection
- Remote Code Execution
- Directory Traversal
- DNS Changer Attempts

#### 3.1.4 Multiprocessing Support

- Configurable worker processes for high-throughput environments
- Shared memory buffer for inter-process communication
- CPU affinity optimization (Linux)
- Memory-mapped capture buffer with configurable size

### 3.2 Server Component

#### 3.2.1 HTTP/HTTPS Server

- Built-in multi-threaded HTTP server
- Optional SSL/TLS support (Python 3 native, PyOpenSSL for Python 2)
- IPv4 and IPv6 support
- Gzip compression for responses
- Session-based authentication with cookie management
- Content Security Policy (CSP) headers

#### 3.2.2 Authentication & Authorization

- Multi-user support with configurable permissions
- Password hashing with SHA-256 + nonce (replay attack prevention)
- Session expiration (configurable, default 24 hours)
- IP-based network filtering per user (netmask support)
- Custom data masking for multi-tenant deployments

#### 3.2.3 Web Dashboard

**Features:**
- Real-time event visualization
- Date-based log browsing (single day or date range)
- Event filtering and search
- IP reputation lookup (IPCAT integration)
- Worst ASN identification

**API Endpoints:**
| Endpoint | Method | Description |
|----------|--------|-------------|
| `/login` | POST | User authentication |
| `/logout` | GET | Session termination |
| `/whoami` | GET | Current user info |
| `/events` | GET | Retrieve events (supports Range header) |
| `/counts` | GET | Event counts by date |
| `/trails` | GET | Download trails database |
| `/check_ip` | GET | IP reputation lookup |
| `/ping` | GET | Health check |
| `/fail2ban` | GET | Fail2ban integration |
| `/blacklist` | GET | Dynamic blacklist generation |

#### 3.2.4 UDP Log Receiver

- Centralized log collection from distributed sensors
- IPv4/IPv6 support
- Timestamp synchronization

### 3.3 Trail Management

#### 3.3.1 Trail Sources

**Built-in Feed Sources (50+):**
- abuse.ch (URLhaus, Feodo Tracker)
- AlienVault OTX
- Blocklist.de
- Binary Defense
- Emerging Threats
- Tor Exit Nodes
- Proxy Lists
- And many more...

**Custom Trail Sources:**
- Local custom trails directory
- Remote custom trails URL
- Static malware trails (bundled)

#### 3.3.2 Trail Update System

- Automatic periodic updates (configurable interval)
- Offline mode support
- Trail deduplication with source tracking
- Priority-based trail merging
- Whitelist filtering
- Bogon/CDN IP filtering
- IDNA (internationalized domain) support

#### 3.3.3 Trail Storage

- CSV-based persistent storage
- Memory-optimized TrailsDict with index compression
- Regex trail compilation for pattern matching

### 3.4 Logging & Integration

#### 3.4.1 Local Logging

- Daily rotating log files (`YYYY-MM-DD.log`)
- Configurable log directory
- Error logging with separate error.log

#### 3.4.2 Remote Logging Options

| Method | Format | Use Case |
|--------|--------|----------|
| UDP to Server | Maltrail native | Centralized Maltrail deployment |
| Syslog | CEF (Common Event Format) | SIEM integration |
| Logstash | JSON | ELK Stack integration |
| Console | Plain text | Debugging/Docker |

#### 3.4.3 Event Condensation

- Groups related events to reduce log volume
- Configurable flush period (default 10 seconds)
- Preserves event details while reducing duplication

### 3.5 Plugin System

- Event-based plugin hooks
- Access to full packet data
- Example plugins:
  - `peek.py`: Packet content viewer
  - `strings.py`: String extraction

---

## 4. Configuration

### 4.1 Configuration File (maltrail.conf)

**Sensor Settings:**
| Option | Description | Default |
|--------|-------------|---------|
| `MONITOR_INTERFACE` | Network interface(s) to monitor | Required |
| `CAPTURE_BUFFER` | Memory buffer size | Required |
| `PROCESS_COUNT` | Worker processes | CPU cores |
| `CAPTURE_FILTER` | BPF filter expression | None |
| `USE_HEURISTICS` | Enable heuristic detection | true |
| `CHECK_HOST_DOMAINS` | Check Host headers | true |
| `CHECK_MISSING_HOST` | Flag missing Host header | false |

**Server Settings:**
| Option | Description | Default |
|--------|-------------|---------|
| `HTTP_ADDRESS` | Bind address | 0.0.0.0 |
| `HTTP_PORT` | HTTP port | 8338 |
| `USE_SSL` | Enable HTTPS | false |
| `SSL_PEM` | SSL certificate path | None |
| `UPDATE_PERIOD` | Trail update interval | 86400 |

**Logging Settings:**
| Option | Description | Default |
|--------|-------------|---------|
| `LOG_DIR` | Log storage directory | Required |
| `LOG_SERVER` | Remote log server (host:port) | None |
| `SYSLOG_SERVER` | Syslog server (host:port) | None |
| `LOGSTASH_SERVER` | Logstash server (host:port) | None |
| `SENSOR_NAME` | Sensor identifier | hostname |

**Trail Settings:**
| Option | Description | Default |
|--------|-------------|---------|
| `TRAILS_FILE` | Trails database path | ~/.maltrail/trails.csv |
| `UPDATE_SERVER` | Remote trails server | None |
| `CUSTOM_TRAILS_DIR` | Custom trails directory | None |
| `CUSTOM_TRAILS_URL` | Remote custom trails | None |
| `DISABLED_FEEDS` | Disabled feed names | None |
| `IP_MINIMUM_FEEDS` | Minimum feeds for IP trails | 3 |

### 4.2 User Configuration

```
USERS
    admin:sha256_hash:0:*
    analyst:sha256_hash:1000:192.168.1.0/24
```

Format: `username:password_hash:uid:netfilter`

### 4.3 Whitelist Configuration

- File-based whitelist (misc/whitelist.txt)
- User whitelist (USER_WHITELIST config)
- Supports IPs, domains, and CIDR notation

### 4.4 Event Ignore Rules

- File-based ignore rules (misc/ignore_events.txt)
- Format: `src_ip;src_port;dst_ip;dst_port`
- Wildcard support with `*`

---

## 5. Command Line Interface

### 5.1 Sensor (sensor.py)

```bash
python sensor.py [options]

Options:
  -c CONFIG     Configuration file (default: maltrail.conf)
  -r PCAP       PCAP file for offline analysis
  -p PLUGINS    Plugin(s) to use per event
  -q, --quiet   Suppress regular output
  --console     Print events to console
  --offline     Disable online trail updates
```

### 5.2 Server (server.py)

```bash
python server.py [options]

Options:
  -c CONFIG     Configuration file (default: maltrail.conf)
```

### 5.3 Trail Update (core/update.py)

```bash
python -m core.update [options]

Options:
  -c CONFIG     Configuration file
  --offline     Offline mode (static trails only)
  --console     Print trails to console
  -r            Generate reputation list
```

---

## 6. Performance Specifications

### 6.1 Resource Requirements

| Component | Minimum | Recommended |
|-----------|---------|-------------|
| CPU | 1 core | 2+ cores |
| RAM | 512 MB | 2+ GB |
| Storage | 1 GB | 10+ GB |
| Network | 100 Mbps | 1+ Gbps |

### 6.2 Performance Tuning

- `CAPTURE_BUFFER`: Larger buffer for high-throughput (supports %, MB, GB notation)
- `PROCESS_COUNT`: Match to CPU cores for parallel processing
- `schedtool`: CPU affinity optimization (Linux)
- LRU caching for result deduplication (1000 entries default)

---

## 7. Security Considerations

### 7.1 Sensor Security

- Requires root/sudo privileges for packet capture
- Optional sudo check disable (`DISABLE_CHECK_SUDO`)
- CPU affinity to prevent DoS

### 7.2 Server Security

- Session-based authentication with HttpOnly cookies
- Nonce-based replay attack prevention
- Configurable SameSite cookie flag
- IP-based access filtering
- Secure password storage (SHA-256)
- CSP headers for XSS prevention

### 7.3 Data Protection

- Configurable data masking for multi-tenant
- Network-filtered event access
- Audit logging via syslog

---

## 8. Integration Capabilities

### 8.1 SIEM Integration

- CEF format syslog output
- JSON Logstash output
- Fail2ban integration endpoint
- Dynamic blacklist generation

### 8.2 External Tools

- IPCAT database integration
- Worst ASN database
- CDN range filtering
- Bogon IP filtering

---

## 9. Platform Support

- **Operating Systems:** Linux, macOS, Windows
- **Python Versions:** Python 2.6+, Python 3.x
- **Dependencies:**
  - pcapy or pcapy-ng (packet capture)
  - PyOpenSSL (Python 2 SSL support)

---

## 10. Event Data Format

### 10.1 Log Entry Format

```
TIMESTAMP SENSOR_NAME SRC_IP SRC_PORT DST_IP DST_PORT PROTO TYPE TRAIL INFO REFERENCE
```

### 10.2 Field Descriptions

| Field | Description |
|-------|-------------|
| TIMESTAMP | Event time (YYYY-MM-DD HH:MM:SS.uuuuuu) |
| SENSOR_NAME | Sensor identifier |
| SRC_IP | Source IP address |
| SRC_PORT | Source port |
| DST_IP | Destination IP address |
| DST_PORT | Destination port |
| PROTO | Protocol (TCP/UDP/ICMP) |
| TYPE | Trail type (IP/DNS/URL/etc.) |
| TRAIL | Matched trail value |
| INFO | Threat description |
| REFERENCE | Trail source reference |

---

## 11. Severity Levels

| Level | Description |
|-------|-------------|
| none | Informational |
| low | Low priority threat |
| medium | Medium priority threat |
| high | High priority threat |
| critical | Critical threat |

Severity is determined by regex matching against the INFO field via `REMOTE_SEVERITY_REGEX`.
