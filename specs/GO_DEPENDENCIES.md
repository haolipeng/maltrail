# Maltrail Go 实现 - 第三方库对照表

本文档对比 Maltrail Python 版使用的第三方库与 Go 语言等效的开源库。

---

## 1. Python vs Go 第三方库对照表

| 功能 | Python (Maltrail) | Go 推荐库 | 说明 |
|------|-------------------|-----------|------|
| **网络抓包** | `pcapy` / `pcapy-ng` | `github.com/google/gopacket` | Google 官方维护，性能优秀 |
| **数据包解析** | `pcapy` + 手动解析 | `github.com/google/gopacket/layers` | 支持 200+ 协议层解析 |
| **HTTP 服务器** | `BaseHTTPServer` (stdlib) | `net/http` (stdlib) + `github.com/go-chi/chi/v5` | chi 轻量且高性能 |
| **SSL/TLS** | `OpenSSL` / `ssl` (stdlib) | `crypto/tls` (stdlib) | Go 原生支持 |
| **SQLite** | `sqlite3` (stdlib) | `github.com/mattn/go-sqlite3` | CGO 实现，完整功能 |
| **配置文件** | 自定义解析 | `github.com/spf13/viper` | 支持 YAML/JSON/TOML 等 |
| **命令行** | `optparse` (stdlib) | `github.com/spf13/cobra` | 业界标准 CLI 框架 |
| **日志** | `print` / 文件写入 | `github.com/rs/zerolog` | 零分配高性能日志 |
| **Gzip 压缩** | `gzip` (stdlib) | `compress/gzip` (stdlib) | 原生支持 |
| **正则表达式** | `re` (stdlib) | `regexp` (stdlib) | 原生支持 |
| **JSON** | `json` (stdlib) | `encoding/json` (stdlib) | 原生支持 |
| **CSV** | `csv` (stdlib) | `encoding/csv` (stdlib) | 原生支持 |
| **多进程/并发** | `multiprocessing` | goroutine + channel (原生) | Go 天然优势 |
| **共享内存** | `mmap` | `golang.org/x/exp/mmap` 或 `syscall.Mmap` | 内存映射文件 |
| **URL 解析** | `urllib` (stdlib) | `net/url` (stdlib) | 原生支持 |
| **DNS 解析** | 手动解析 UDP | `github.com/miekg/dns` | 功能完整的 DNS 库 |
| **HTTP 客户端** | `urllib` (stdlib) | `net/http` (stdlib) | 原生高性能 |
| **有序字典** | `thirdparty/odict` | `github.com/elliotchance/orderedmap/v2` | 泛型有序 map |
| **IPv6 处理** | `socket` (stdlib) | `net` (stdlib) | 原生支持 |

---

## 2. 详细库推荐

### 2.1 核心网络功能

```go
// go.mod
require (
    // 数据包捕获和解析 - 必需
    github.com/google/gopacket v1.1.19

    // DNS 协议完整支持（可选，gopacket 也支持基本 DNS）
    github.com/miekg/dns v1.1.58
)
```

**gopacket 功能覆盖：**

| 功能 | API |
|------|-----|
| 实时网络抓包 | `pcap.OpenLive()` |
| PCAP 文件读取 | `pcap.OpenOffline()` |
| BPF 过滤器 | `handle.SetBPFFilter()` |
| 协议层解析 | Ethernet, IP, TCP, UDP, DNS, HTTP 等 |
| 零拷贝解析 | `DecodingLayerParser` |

### 2.2 Web 服务器

```go
require (
    // HTTP 路由（推荐）
    github.com/go-chi/chi/v5 v5.0.12

    // 或者使用其他选择：
    // github.com/gin-gonic/gin v1.9.1        // 功能丰富，性能好
    // github.com/labstack/echo/v4 v4.11.4    // 简洁易用
    // github.com/gofiber/fiber/v2 v2.52.0    // 极致性能
)
```

**Web 框架对比：**

| 框架 | 特点 | Star 数 |
|------|------|---------|
| chi | 轻量、兼容 net/http、中间件丰富 | 17k+ |
| gin | 功能全面、性能优秀、社区活跃 | 75k+ |
| echo | 简洁易用、性能好 | 28k+ |
| fiber | 极致性能、类 Express 风格 | 31k+ |

### 2.3 配置和 CLI

```go
require (
    // 配置管理
    github.com/spf13/viper v1.18.2

    // 命令行接口
    github.com/spf13/cobra v1.8.0
)
```

**Viper 支持的配置格式：**
- YAML
- JSON
- TOML
- HCL
- ENV 环境变量
- 命令行参数

### 2.4 日志系统

```go
require (
    // 高性能结构化日志（推荐）
    github.com/rs/zerolog v1.32.0

    // 或者：
    // go.uber.org/zap v1.27.0              // Uber 出品，高性能
    // github.com/sirupsen/logrus v1.9.3   // 使用广泛，功能丰富
)
```

**日志库对比：**

| 库 | 性能 | 特点 |
|------|------|------|
| zerolog | 最快 | 零分配、JSON 输出 |
| zap | 很快 | Uber 出品、结构化日志 |
| logrus | 一般 | 使用最广泛、功能丰富 |

### 2.5 数据存储

```go
require (
    // SQLite（用于 IPCAT 数据库）- CGO 实现
    github.com/mattn/go-sqlite3 v1.14.22

    // 或者纯 Go 实现（无需 CGO）：
    // modernc.org/sqlite v1.29.1
)
```

**SQLite 库对比：**

| 库 | 需要 CGO | 性能 | 兼容性 |
|------|----------|------|--------|
| go-sqlite3 | 是 | 最佳 | 完整 |
| modernc.org/sqlite | 否 | 略慢 | 完整 |

### 2.6 辅助工具

```go
require (
    // 有序 Map（用于保持事件字段顺序）
    github.com/elliotchance/orderedmap/v2 v2.4.0

    // LRU 缓存
    github.com/hashicorp/golang-lru/v2 v2.0.7

    // 速率限制（可选）
    golang.org/x/time v0.5.0
)
```

---

## 3. 完整 go.mod 示例

```go
module maltrail-go

go 1.22

require (
    // ========== 核心 - 网络抓包 ==========
    github.com/google/gopacket v1.1.19

    // ========== Web 服务器 ==========
    github.com/go-chi/chi/v5 v5.0.12

    // ========== 配置和 CLI ==========
    github.com/spf13/viper v1.18.2
    github.com/spf13/cobra v1.8.0

    // ========== 日志 ==========
    github.com/rs/zerolog v1.32.0

    // ========== 数据库 ==========
    github.com/mattn/go-sqlite3 v1.14.22

    // ========== 工具库 ==========
    github.com/hashicorp/golang-lru/v2 v2.0.7
    github.com/elliotchance/orderedmap/v2 v2.4.0

    // ========== DNS（可选增强）==========
    github.com/miekg/dns v1.1.58

    // ========== 配置文件格式 ==========
    gopkg.in/yaml.v3 v3.0.1
)
```

---

## 4. 功能映射代码示例

### 4.1 数据包捕获对比

**Python (pcapy):**
```python
import pcapy

# 打开网络接口
cap = pcapy.open_live(interface, 65535, True, 100)

# 设置过滤器
cap.setfilter("tcp or udp")

# 读取数据包
while True:
    (header, packet) = cap.next()
    # 处理数据包...
```

**Go (gopacket):**
```go
package main

import (
    "log"
    "github.com/google/gopacket"
    "github.com/google/gopacket/pcap"
    "github.com/google/gopacket/layers"
)

func main() {
    // 打开网络接口
    handle, err := pcap.OpenLive(iface, 65535, true, pcap.BlockForever)
    if err != nil {
        log.Fatal(err)
    }
    defer handle.Close()

    // 设置过滤器
    handle.SetBPFFilter("tcp or udp")

    // 读取数据包
    packetSource := gopacket.NewPacketSource(handle, handle.LinkType())
    for packet := range packetSource.Packets() {
        // 解析 IP 层
        if ipLayer := packet.Layer(layers.LayerTypeIPv4); ipLayer != nil {
            ip, _ := ipLayer.(*layers.IPv4)
            log.Printf("From %s to %s", ip.SrcIP, ip.DstIP)
        }

        // 解析 TCP 层
        if tcpLayer := packet.Layer(layers.LayerTypeTCP); tcpLayer != nil {
            tcp, _ := tcpLayer.(*layers.TCP)
            log.Printf("Port %d -> %d", tcp.SrcPort, tcp.DstPort)
        }
    }
}
```

### 4.2 HTTP 服务器对比

**Python (BaseHTTPServer):**
```python
from BaseHTTPServer import HTTPServer, BaseHTTPRequestHandler

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == '/ping':
            self.send_response(200)
            self.send_header('Content-Type', 'text/plain')
            self.end_headers()
            self.wfile.write(b'pong')
        else:
            self.send_response(404)
            self.end_headers()

server = HTTPServer(('0.0.0.0', 8338), Handler)
server.serve_forever()
```

**Go (chi):**
```go
package main

import (
    "net/http"
    "github.com/go-chi/chi/v5"
    "github.com/go-chi/chi/v5/middleware"
)

func main() {
    r := chi.NewRouter()

    // 中间件
    r.Use(middleware.Logger)
    r.Use(middleware.Recoverer)

    // 路由
    r.Get("/ping", func(w http.ResponseWriter, r *http.Request) {
        w.Header().Set("Content-Type", "text/plain")
        w.Write([]byte("pong"))
    })

    r.Get("/events", handleEvents)
    r.Post("/login", handleLogin)

    http.ListenAndServe(":8338", r)
}
```

### 4.3 配置文件读取对比

**Python (自定义解析):**
```python
def read_config(config_file):
    config = {}
    with open(config_file, 'r') as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith('#'):
                continue
            name, value = line.split(' ', 1)
            config[name.upper()] = value.strip()
    return config
```

**Go (viper):**
```go
package main

import (
    "github.com/spf13/viper"
)

type Config struct {
    Sensor struct {
        MonitorInterface string `mapstructure:"monitor_interface"`
        CaptureBuffer    string `mapstructure:"capture_buffer"`
    } `mapstructure:"sensor"`
    Server struct {
        HTTPPort int  `mapstructure:"http_port"`
        UseSSL   bool `mapstructure:"use_ssl"`
    } `mapstructure:"server"`
}

func LoadConfig(path string) (*Config, error) {
    viper.SetConfigFile(path)
    viper.SetConfigType("yaml")

    if err := viper.ReadInConfig(); err != nil {
        return nil, err
    }

    var config Config
    if err := viper.Unmarshal(&config); err != nil {
        return nil, err
    }

    return &config, nil
}
```

### 4.4 日志记录对比

**Python:**
```python
import time

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

def log_event(event):
    timestamp = time.strftime(TIME_FORMAT, time.localtime())
    msg = "%s %s %s:%s -> %s:%s" % (
        timestamp, event.sensor,
        event.src_ip, event.src_port,
        event.dst_ip, event.dst_port
    )
    with open(log_file, 'a') as f:
        f.write(msg + '\n')
```

**Go (zerolog):**
```go
package main

import (
    "os"
    "github.com/rs/zerolog"
    "github.com/rs/zerolog/log"
)

func init() {
    // 配置日志输出
    zerolog.TimeFieldFormat = "2006-01-02 15:04:05"
    log.Logger = log.Output(zerolog.ConsoleWriter{Out: os.Stderr})
}

func logEvent(event *Event) {
    log.Info().
        Str("sensor", event.Sensor).
        Str("src_ip", event.SrcIP).
        Int("src_port", event.SrcPort).
        Str("dst_ip", event.DstIP).
        Int("dst_port", event.DstPort).
        Str("trail", event.Trail).
        Str("info", event.Info).
        Msg("threat detected")
}
```

### 4.5 并发处理对比

**Python (multiprocessing):**
```python
import multiprocessing

def worker(buffer, n, offset, mod, process_packet):
    while True:
        if (count % mod) == offset:
            content = read_block(buffer, count)
            if content is None:
                break
            process_packet(content)
        count += 1

if __name__ == '__main__':
    processes = []
    for i in range(PROCESS_COUNT):
        p = multiprocessing.Process(target=worker, args=(buffer, n, i, PROCESS_COUNT, process_packet))
        p.start()
        processes.append(p)

    for p in processes:
        p.join()
```

**Go (goroutine + channel):**
```go
package main

import (
    "context"
    "sync"
)

func main() {
    ctx, cancel := context.WithCancel(context.Background())
    defer cancel()

    packets := make(chan *Packet, 10000)
    events := make(chan *Event, 1000)

    var wg sync.WaitGroup

    // 启动多个 worker
    for i := 0; i < workerCount; i++ {
        wg.Add(1)
        go func(id int) {
            defer wg.Done()
            worker(ctx, id, packets, events)
        }(i)
    }

    // 启动事件处理
    go func() {
        for event := range events {
            logEvent(event)
        }
    }()

    // 捕获数据包
    for packet := range packetSource.Packets() {
        packets <- packet
    }

    close(packets)
    wg.Wait()
    close(events)
}

func worker(ctx context.Context, id int, packets <-chan *Packet, events chan<- *Event) {
    for {
        select {
        case <-ctx.Done():
            return
        case pkt, ok := <-packets:
            if !ok {
                return
            }
            if event := processPacket(pkt); event != nil {
                events <- event
            }
        }
    }
}
```

---

## 5. Go 语言优势对比

| 方面 | Python 实现 | Go 实现 |
|------|-------------|---------|
| **并发模型** | `multiprocessing` + 共享内存 | goroutine + channel（更简洁） |
| **GIL 问题** | 需要多进程避免 GIL | 无 GIL，原生高并发 |
| **部署** | 需要 Python 环境 + 依赖 | 单一静态二进制文件 |
| **内存占用** | 较高 | 较低（通常 1/3 ~ 1/5） |
| **启动速度** | 慢（解释执行） | 快（编译执行） |
| **类型检查** | 运行时错误 | 编译时类型检查 |
| **包管理** | pip + requirements.txt | go mod（官方标准） |
| **交叉编译** | 复杂 | 简单（GOOS/GOARCH） |

---

## 6. 安装依赖

### 6.1 系统依赖

```bash
# Ubuntu/Debian
sudo apt-get install libpcap-dev

# CentOS/RHEL
sudo yum install libpcap-devel

# macOS
brew install libpcap

# Windows
# 需要安装 Npcap: https://npcap.com/
```

### 6.2 Go 依赖

```bash
# 初始化模块
go mod init maltrail-go

# 安装依赖
go get github.com/google/gopacket
go get github.com/go-chi/chi/v5
go get github.com/spf13/viper
go get github.com/spf13/cobra
go get github.com/rs/zerolog
go get github.com/mattn/go-sqlite3
go get github.com/hashicorp/golang-lru/v2
go get github.com/miekg/dns

# 整理依赖
go mod tidy
```

---

## 7. 参考链接

| 库 | GitHub | 文档 |
|------|--------|------|
| gopacket | https://github.com/google/gopacket | https://pkg.go.dev/github.com/google/gopacket |
| chi | https://github.com/go-chi/chi | https://go-chi.io/ |
| viper | https://github.com/spf13/viper | https://pkg.go.dev/github.com/spf13/viper |
| cobra | https://github.com/spf13/cobra | https://cobra.dev/ |
| zerolog | https://github.com/rs/zerolog | https://pkg.go.dev/github.com/rs/zerolog |
| go-sqlite3 | https://github.com/mattn/go-sqlite3 | https://pkg.go.dev/github.com/mattn/go-sqlite3 |
| miekg/dns | https://github.com/miekg/dns | https://pkg.go.dev/github.com/miekg/dns |
| golang-lru | https://github.com/hashicorp/golang-lru | https://pkg.go.dev/github.com/hashicorp/golang-lru/v2 |
