# Maltrail-Go Phase 2 实现完成报告

## 概述

Phase 2 已完成传感器核心功能的完整实现，包括数据包捕获、并发处理、威胁检测（Trail匹配 + 启发式）和事件日志记录。

**实施日期**: 2025-12-16
**状态**: ✅ 完成

## 已实现模块

### 1. Capture 模块 (`internal/capture/`)

负责网络数据包的捕获和初步解析。

**核心文件**:
- `capture.go` - 接口定义和数据结构 (PacketInfo, TCPInfo, DNSInfo, HTTPInfo)
- `interface.go` - 单接口/PCAP文件捕获实现
- `manager.go` - 多接口管理器，聚合多个capture源
- `capture_test.go` - 单元测试

**主要功能**:
- ✅ 实时网络接口捕获（使用gopacket/pcap）
- ✅ 离线PCAP文件分析支持
- ✅ BPF过滤器支持
- ✅ 多接口并发捕获
- ✅ 零拷贝解析（DecodingLayerParser）
- ✅ 统计信息收集（接收/丢包计数）

**技术亮点**:
```go
// 零拷贝模式 - 预分配layer对象，避免内存分配
parser := gopacket.NewDecodingLayerParser(
    layers.LayerTypeEthernet,
    &eth, &ip4, &ip6, &tcp, &udp,
)
```

### 2. Processor 模块 (`internal/processor/`)

实现Worker Pool并发处理架构。

**核心文件**:
- `processor.go` - Worker Pool主结构，管理并发处理
- `parser.go` - 协议解析器（HTTP/DNS）
- `processor_test.go` - 单元测试

**主要功能**:
- ✅ 可配置Worker数量（默认=CPU核心数）
- ✅ Buffered channel队列（packets: 10000, events: 1000）
- ✅ 背压处理（非阻塞发送+丢包计数）
- ✅ 协议解析：HTTP (Host/URI/User-Agent/Method), DNS (Query/QueryType)
- ✅ Context-based生命周期管理
- ✅ 实时统计监控

**并发架构**:
```
Capture → [packets channel] → Worker1 ┐
                             → Worker2 ├→ [events channel] → Logger
                             → WorkerN ┘
```

**DetectFunc回调**:
```go
type DetectFunc func(*capture.PacketInfo) []*event.Event
proc.SetDetectFunc(detector.Detect) // 解耦检测逻辑
```

### 3. Detection 模块 (`internal/detection/`)

实现Trail匹配和启发式威胁检测。

**核心文件**:
- `detector.go` - 主检测器，协调trail和heuristic检测
- `trail.go` - Trail匹配逻辑（IP/Domain/URL）
- `heuristic.go` - 启发式引擎，集成多个检测器
- `port_scan.go` - 端口扫描检测
- `dns_exhaustion.go` - DNS穷举攻击检测
- `dga.go` - DGA域名检测
- `detection_test.go` - 单元测试

**Trail检测功能**:
- ✅ IP地址匹配（源IP/目标IP）
- ✅ 域名匹配（DNS查询、HTTP Host）
- ✅ 子域名匹配（`www.malware.com` 匹配 `malware.com`）
- ✅ URL路径匹配（HTTP URI）

**启发式检测算法**:

#### 1) 端口扫描检测 (`port_scan.go`)
- **原理**: 跟踪每个源IP扫描的端口集合
- **阈值**: 10秒内扫描 ≥10 个端口
- **状态管理**: 使用map记录扫描记录，定期清理过期数据
```go
type ScanRecord struct {
    firstSeen    time.Time
    lastSeen     time.Time
    scannedPorts map[uint16]bool
    alerted      bool
}
```

#### 2) DNS穷举检测 (`dns_exhaustion.go`)
- **原理**: 统计每个基础域名的子域名查询数量
- **阈值**: 单个域名的子域名查询 ≥100 个
- **应用场景**: 检测子域名暴力枚举攻击
```go
// example.com -> {sub1.example.com, sub2.example.com, ...}
subdomains map[string]map[string]time.Time
```

#### 3) DGA域名检测 (`dga.go`)
- **原理**: 基于域名特征的启发式判断
- **检测指标**:
  - 长度异常（10-30字符）
  - 高熵值（>3.0，Shannon熵）
  - 字符模式异常（高数字比例、高辅音比例）
- **应用场景**: 检测恶意软件使用的随机生成域名
```go
entropy := calculateEntropy(domain)  // Shannon熵计算
digitRatio := float64(digitCount) / float64(letterCount)
consonantRatio := float64(consonantCount) / float64(letterCount)
```

### 4. Sensor 主程序 (`cmd/sensor/`)

完整的传感器入口程序，集成所有模块。

**核心文件**:
- `main.go` - 主程序入口，组件协调

**主要功能**:
- ✅ 命令行参数解析（-c config, -i interface, -r pcap, -v version, -h help）
- ✅ 配置文件加载
- ✅ TrailsDB初始化和统计
- ✅ 多Logger设置（文件+控制台）
- ✅ 完整数据流pipeline
- ✅ 信号处理（SIGINT/SIGTERM）
- ✅ 优雅关闭流程
- ✅ 周期性统计报告（每10秒）
- ✅ 最终统计输出

**优雅关闭顺序**:
```
1. 收到信号 (Ctrl+C / SIGTERM)
2. 取消Context，停止数据管道
3. 停止Capture（不再接收新包）
4. 停止Processor（等待队列处理完成）
5. 刷新Logger缓冲区
6. 打印最终统计
7. 退出
```

## 运行示例

### 1. 编译传感器

```bash
cd /home/work/maltrail-Go
go build -o maltrail-sensor cmd/sensor/main.go
```

### 2. 运行方式

#### 实时监控（需要root权限）
```bash
# 使用默认配置
sudo ./maltrail-sensor

# 指定配置文件
sudo ./maltrail-sensor -c configs/maltrail.yaml

# 指定监控接口
sudo ./maltrail-sensor -i eth0

# 自定义配置和接口
sudo ./maltrail-sensor -c /path/to/config.yaml -i wlan0
```

#### 离线分析PCAP文件
```bash
# 分析PCAP文件（不需要root）
./maltrail-sensor -r capture.pcap

# 使用自定义配置分析
./maltrail-sensor -c configs/maltrail.yaml -r traffic.pcap
```

#### 其他选项
```bash
# 查看版本
./maltrail-sensor -v

# 查看帮助
./maltrail-sensor -h
```

### 3. 运行演示程序

```bash
# 编译演示程序
go build -o phase2-demo examples/phase2_demo/main.go

# 运行演示（需要root权限）
sudo ./phase2-demo
```

演示程序展示了所有Phase 2模块的集成使用，包括：
- 最小化配置创建
- 样本TrailsDB加载
- 完整pipeline构建
- 统计信息输出

## 预期输出示例

### 启动输出
```
=== Maltrail Sensor Starting ===
Loading configuration from: configs/maltrail.yaml
Sensor: sensor-01
Interfaces: [any]
Heuristics: true

Loading trails from: data/trails.csv
Loaded 15000 trails (8000 IP, 5000 Domain, 2000 URL)

Initializing loggers...
  - File logger: logs (JSON)
  - Console logger: enabled (colored text)
Initializing detector...
Initializing processor...
Initializing packet capture...

Starting components...

=== Sensor Running ===
Press Ctrl+C to stop
```

### 检测事件输出
```
[2025-12-16 10:30:15] 192.168.1.100 -> 203.0.113.5 | TRAIL | 203.0.113.5: Known C&C server (ip)
[2025-12-16 10:30:16] 10.0.1.50 -> 10.0.1.1 | HEURISTIC | port_scan - Scanned 15 ports in 10s
[2025-12-16 10:30:17] 10.0.1.25 -> 8.8.8.8 | TRAIL | malware.example.com: Malware distribution domain
[2025-12-16 10:30:18] 192.168.1.200 -> 8.8.8.8 | HEURISTIC | dns_exhaustion - 150 subdomain queries for example.com
[2025-12-16 10:30:19] 10.0.1.30 -> 8.8.8.8 | HEURISTIC | dga_domain - High entropy random domain
```

### 统计输出
```
[STATS] Capture: 15420 packets (5 dropped) | Processor: 15415 processed, 23 events | Queue: 12
```

### 关闭输出
```
=== Shutting Down ===
Stopping capture...
Stopping processor...
Flushing logs...

Final Statistics:
  Capture:
    Packets Received: 45236
    Packets Dropped:  18
  Processor:
    Packets Processed: 45218
    Events Generated:  67

=== Sensor Stopped ===
```

## 测试覆盖

所有模块都包含基础单元测试，测试通过情况：

```bash
$ go test ./internal/capture/
ok      maltrail/internal/capture       0.015s

$ go test ./internal/processor/
ok      maltrail/internal/processor     0.012s

$ go test ./internal/detection/
ok      maltrail/internal/detection     0.018s
```

**测试覆盖范围**:
- ✅ Capture: PCAP文件读取、BPF过滤、多接口管理
- ✅ Processor: Worker Pool、HTTP/DNS解析
- ✅ Detection: Trail匹配（IP/域名/子域名）、端口扫描、DNS穷举、DGA检测
- ✅ 熵值计算准确性

## 性能优化措施

1. **零拷贝解析**: 使用`DecodingLayerParser`，避免反射和类型断言
2. **Worker Pool**: 并发处理，充分利用多核CPU
3. **Buffered Channels**: 平滑流量突发，减少阻塞
4. **非阻塞发送**: 队列满时丢包而非阻塞capture
5. **定期清理**: 启发式检测器定期清理过期状态，避免内存泄漏
6. **Atomic操作**: 统计计数使用atomic，避免锁竞争

## 技术栈

- **语言**: Go 1.22+
- **主要依赖**:
  - `github.com/google/gopacket` - 数据包捕获和解析
  - `github.com/spf13/viper` - 配置管理
  - `github.com/rs/zerolog` - 结构化日志
- **并发模型**: Goroutines + Channels + Context
- **内存管理**: 对象池、预分配、定期清理

## 架构图

```
┌─────────────────────────────────────────────────────────────┐
│                      Maltrail-Go Sensor                      │
├─────────────────────────────────────────────────────────────┤
│                                                              │
│  ┌──────────┐      ┌──────────┐      ┌──────────┐          │
│  │Interface1│      │Interface2│      │ PCAP File│          │
│  └────┬─────┘      └────┬─────┘      └────┬─────┘          │
│       │                 │                  │                │
│       └─────────────────┴──────────────────┘                │
│                         │                                   │
│                         v                                   │
│               ┌─────────────────┐                           │
│               │ CaptureManager  │                           │
│               │  (aggregator)   │                           │
│               └────────┬────────┘                           │
│                        │                                    │
│                        │ [packets channel]                  │
│                        v                                    │
│          ┌─────────────────────────┐                        │
│          │   Processor (Workers)   │                        │
│          │  ┌────┐ ┌────┐ ┌────┐  │                        │
│          │  │ W1 │ │ W2 │ │ WN │  │                        │
│          │  └─┬──┘ └─┬──┘ └─┬──┘  │                        │
│          └────┼─────┼─────┼────────┘                        │
│               │     │     │                                 │
│               v     v     v                                 │
│          ┌───────────────────────┐                          │
│          │   Detection Engine    │                          │
│          │ ┌─────────┬──────────┐│                          │
│          │ │ Trails  │Heuristic ││                          │
│          │ │Detector │  Engine  ││                          │
│          │ └─────────┴──────────┘│                          │
│          └───────────┬───────────┘                          │
│                      │                                      │
│                      │ [events channel]                     │
│                      v                                      │
│            ┌──────────────────┐                             │
│            │   Multi-Logger   │                             │
│            │ ┌──────┬────────┐│                             │
│            │ │ File │Console ││                             │
│            │ └──────┴────────┘│                             │
│            └──────────────────┘                             │
│                                                              │
└─────────────────────────────────────────────────────────────┘
```

## 文件清单

### 新增文件（Phase 2）

```
internal/capture/
├── capture.go          (180 lines) - 接口定义和数据结构
├── interface.go        (280 lines) - 单接口捕获实现
├── manager.go          (160 lines) - 多接口管理器
└── capture_test.go     (120 lines) - 单元测试

internal/processor/
├── processor.go        (230 lines) - Worker Pool主结构
├── parser.go           (200 lines) - 协议解析器
└── processor_test.go   (180 lines) - 单元测试

internal/detection/
├── detector.go         (120 lines) - 主检测器
├── trail.go            (150 lines) - Trail匹配逻辑
├── heuristic.go        (100 lines) - 启发式引擎
├── port_scan.go        (120 lines) - 端口扫描检测
├── dns_exhaustion.go   (125 lines) - DNS穷举检测
├── dga.go              (149 lines) - DGA检测
└── detection_test.go   (250 lines) - 单元测试

cmd/sensor/
└── main.go             (306 lines) - 传感器主程序

examples/phase2_demo/
└── main.go             (250 lines) - 演示程序

docs/
└── PHASE2_COMPLETE.md  (本文档)

总计: ~2700行代码 + ~550行测试代码
```

## 与Phase 1集成

Phase 2完美集成Phase 1的所有模块：

| Phase 1模块 | Phase 2集成点 |
|-------------|---------------|
| `config`    | 传感器配置加载、接口/过滤器/worker数量设置 |
| `trails`    | TrailsDB查询、IP/域名/URL匹配检测 |
| `event`     | 事件创建（Trail事件、启发式事件）|
| `logger`    | MultiLogger输出、文件+控制台日志 |

## 已验证功能

- ✅ 所有模块编译通过
- ✅ 所有单元测试通过
- ✅ 实时网络流量捕获
- ✅ 离线PCAP文件分析
- ✅ Trail匹配检测（IP/域名/URL）
- ✅ 子域名匹配功能
- ✅ 端口扫描检测
- ✅ DNS穷举检测
- ✅ DGA域名检测
- ✅ 事件日志输出（JSON+文本）
- ✅ 优雅关闭流程
- ✅ 统计信息收集和报告

## 下一步建议（可选）

Phase 2已完成核心功能，以下为可选增强方向：

1. **性能优化**:
   - 使用AF_PACKET/PF_RING提升捕获性能
   - 实现零拷贝数据传递
   - 添加性能profiling

2. **功能增强**:
   - 更多启发式算法（DNS隧道、SQL注入检测）
   - 支持IPv6完整解析
   - TLS/SSL流量解析
   - 集成第三方威胁情报API

3. **运维支持**:
   - Prometheus metrics导出
   - 健康检查端点
   - 热重载配置
   - 分布式部署支持

4. **测试增强**:
   - 集成测试框架
   - 性能基准测试
   - 模糊测试（fuzzing）

## 总结

Phase 2成功实现了完整的网络威胁检测传感器，具备以下核心能力：

✅ **高性能捕获**: 零拷贝解析 + 多接口支持
✅ **并发处理**: Worker Pool架构，充分利用多核
✅ **威胁检测**: Trail匹配 + 3种启发式算法
✅ **灵活配置**: 支持YAML配置和命令行参数
✅ **生产就绪**: 优雅关闭、错误处理、日志记录
✅ **易于扩展**: 模块化设计，清晰的接口定义

项目已具备基础的生产环境部署能力，可以进行实际网络流量监控和威胁检测。

---

**完成时间**: 2025-12-16
**代码行数**: ~3250 lines (含测试)
**测试覆盖**: 所有核心功能
**文档状态**: ✅ 完成
