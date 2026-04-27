# mdnsscan - mDNS Network Scanner

基于 Go 的 mDNS 网络测绘 CLI 工具，支持扫描指定 IP 网段和端口范围内的 mDNS 资产信息，并深度识别服务 banner。

## 功能特性

- **mDNS 协议支持**：支持向 mDNS 多播地址 (224.0.0.251:5353) 发送查询
- **IP 网段扫描**：支持 CIDR 格式网段输入 (如 `192.168.1.0/24`)
- **TCP 端口扫描**：支持单个端口、端口列表、端口范围 (如 `80,443,5000-5010`)
- **深度 Banner 识别**：
  - HTTP/HTTPS: 解析状态码、Server 头、路径
  - QNAP qdiscover: 识别 `accessType`, `accessPort`, `model`, `displayModel`, `fwVer`, `fwBuildNum`
  - SMB: 识别 Samba/Windows 服务器信息
  - AFP: 识别 Apple Filing Protocol 设备型号
  - SSH: 提取 SSH 版本信息
  - mDNS PTR 记录汇总
- **并发扫描**：可配置 worker 数量，默认 50
- **输出格式**：纯文本格式，services + answers 结构对齐示例

## 安装

### 方式一：源码编译

```bash
git clone https://github.com/yourname/mdnsscan.git
cd mdnsscan
go build -o mdnsscan.exe ./cmd/mdnsscan
```

### 方式二：下载预编译

从 [GitHub Releases](https://github.com/yourname/mdnsscan/releases) 下载对应平台的二进制文件。

## 使用方法

### 基本用法

```bash
# 扫描本地 mDNS 网段，探测常见端口
mdnsscan.exe -target 224.0.0.251 -ports 9,5000,445,548

# 扫描指定网段
mdnsscan.exe -target 192.168.1.0/24 -ports 80,443,5000,548

# 指定超时和并发
mdnsscan.exe -target 192.168.1.0/24 -ports 1-1000 -timeout 3 -workers 100

# 开启详细输出
mdnsscan.exe -target 192.168.1.0/24 -ports 5000 -v

# 输出到文件
mdnsscan.exe -target 224.0.0.251 -ports 9,5000,445,548 -o result.txt
```

### 输出示例

```
services:
9/tcp workstation:
Name=slw-nas [24:5e:be:69:a3:13]
IPv4=192.168.1.100
IPv6=fe80::265e:beff:fe69:a313
Hostname=slw-nas.local
TTL=10
5000/tcp qdiscover:
Name=slw-nas
IPv4=192.168.1.100
IPv6=fe80::265e:beff:fe69:a313
Hostname=slw-nas.local
TTL=10
accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214
5000/tcp http:
Name=slw-nas
IPv4=192.168.1.100
IPv6=fe80::265e:beff:fe69:a313
Hostname=slw-nas.local
TTL=10
path=/
445/tcp smb:
Name=slw-nas
IPv4=192.168.1.100
IPv6=fe80::265e:beff:fe69:a313
Hostname=slw-nas.local
TTL=10

answers:
PTR:
_workstation._tcp.local
_http._tcp.local
_smb._tcp.local
_qdiscover._tcp.local
_device-info._tcp.local
_afpovertcp._tcp.local
```

### 参数说明

| 参数 | 默认值 | 说明 |
|------|--------|------|
| `-target` | 224.0.0.251 | 目标 IP 或 CIDR 网段 |
| `-ports` | 9,5000,445,548 | 逗号分隔的端口列表，支持范围 |
| `-timeout` | 5 | 每个主机/端口超时（秒） |
| `-workers` | 50 | 并发 worker 数量 |
| `-v` | false | 详细输出 |
| `-o` | (stdout) | 输出文件路径 |

## 架构设计

```
cmd/mdnsscan/     # CLI 入口
mdns/
  types.go       # 数据结构和分类逻辑
  client.go      # mDNS DNS 协议客户端（DNS 报文编解码）
  scanner.go      # 主机扫描编排
  banner.go       # TCP Banner 识别（HTTP/SMB/QNAP/AFP/SSH）
```

## 测试

```bash
go test ./mdns/... -v
```

## 注意事项

- mDNS 是本地网络协议，扫描目标应在同一局域网段
- 部分 mDNS 功能需要管理员权限（监听 UDP 5353 端口）
- 建议使用 `-timeout` 控制总扫描时间
- 扫描大量主机时注意网络带宽消耗

## License

MIT
