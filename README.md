# gost2-lite (SS-2022 Pad)

轻量级、低内存占用的纯 Go TCP 代理与端口转发工具，命令行参数与路由配置兼容 [gost v2](https://github.com/ginuerzh/gost)。
SS 协议支持基于 [go-gost/go-shadowsocks2](https://github.com/go-gost/go-shadowsocks2)，并新增可选的 SS-2022 早期数据帧随机填充扩展。

## 特性

- **协议支持（仅 TCP）**：`socks5`、`http`（`CONNECT` / 明文转发 / WebSocket `Upgrade`）、`ss`（AEAD v1 & SS-2022）、`tcp`（静态端口转发），支持任意多级 `-F` 代理链
- **多后端高可用与动态目标**：`-F` 与 `-L tcp://` 均支持多后端负载均衡（`failover` / `rr` / `random`）、端口范围随机（`lo-hi`）及 IPv6 CIDR 随机后缀（`[prefix/len]:port`）；支持后台 **TCP**（默认 `SO_LINGER=0` RST 断连）与 **ICMP / ICMPv6** 探活（Linux 优先非特权 `SOCK_DGRAM`，失败回退 `SOCK_RAW`，统一继承出口绑定）
- **无锁后台 DNS 与双栈调度**：域名后端采用“后台单写、前台无锁只读”架构，支持多自定义 DNS 并行解析（`merge` 合并去重 / `fastest` 竞速）、`ip-prefer` 协议族偏好（`auto` / `v4` / `v6` / `v4only` / `v6only`）、多 IP 并发探活（单域名最多 8 个 IP 并保留双栈配额）、建连失败即时唤醒重解析（不加速消耗 `check-fall` 计数）、新 IP 不可达时自动复测保底旧健康 IP，以及未达 `check-fall` 前保留缓存抗抖动
- **SS-2022 扩展填充（可选）**：支持通过 `0x8000` 帧长标记对连接初期前 N 帧（默认 8 帧，`64–900 B`）附加随机填充，默认关闭保持 100% 标准 SIP022 兼容，支持单边仅接收模式（`ext-pad=true&pad-chunks=0`）
- **低内存与高吞吐**：
  - 转发层采用 `4 KiB ↔ 32766 B`（对齐两条 SS 记录，对接 SS-2022 大帧按需升 `72 KiB`）动态升降档共享缓冲池
  - Shadowsocks 路径全量池化读侧自适应预读与回退缓冲，支持原地 AEAD 加解密与非阻塞多帧合并读；防重放表采用零分配无指针双代哈希表
  - 非 SS 纯 TCP 转发在 Linux 上默认启用 `splice(2)` 内核零拷贝
  - 支持 SS 首包合并（0-RTT），并针对服务端先发协议（SSH/SMTP/MySQL 等）自动跳过等待
- **连接可靠性与出口控制**：分方向半关闭超时、目标提前响应/RST 短超时保活与 `-error-close` 开关、空闲超时、TCP KeepAlive 与自动联动的 Linux `TCP_USER_TIMEOUT`；支持出口网卡（`SO_BINDTODEVICE`）、单/双栈源 IP（Linux 启用 `IP_BIND_ADDRESS_NO_PORT`）、Linux `SO_MARK` 及直连出口 IP/CIDR 黑白名单
- **JSON5 配置**：支持 `//`、`/* */` 注释、尾随逗号与大小写不敏感键名

## 构建

需要 Go 1.26+：

```bash
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o gost2-lite .
```

## 快速开始

### 命令行用法

```bash
# 本地 SOCKS5 / HTTP 代理（支持认证）
./gost2-lite -L socks5://:1080 -L http://user:pass@:8080

# SS-2022 服务端（开启早期帧随机填充，搭配黑名单拦截本机及内网）
./gost2-lite -L "ss://2022-blake3-aes-256-gcm:BASE64_KEY@:8388?ext-pad=true" -blacklist /etc/gost2/blacklist.txt

# 本地 SOCKS5 经 SS-2022 多后端转发（主备故障转移 + 多 DNS 并行合并 + 双栈优先 + 后台探活）
./gost2-lite -L socks5://127.0.0.1:1080 \
  -F "ss://2022-blake3-aes-256-gcm:BASE64_KEY@hk1.example.com:8388,hk2.example.com:8388?ext-pad=true&lb=failover&dns=1.1.1.1,8.8.8.8&dns-mode=merge&ip-prefer=v4"

# 多级代理链：本地 HTTP/SOCKS5 -> SS -> 上游 SOCKS5 -> 目标
./gost2-lite -L socks5://127.0.0.1:1080 -L http://127.0.0.1:8080 \
  -F "ss://2022-blake3-aes-256-gcm:BASE64_KEY@1.2.3.4:8388?ext-pad=true" \
  -F socks5://user:pass@5.6.7.8:1080

# TCP 端口转发（多目标轮询、ICMP 探活、端口范围、IPv6 CIDR 随机后缀）
./gost2-lite -L "tcp://:9000/10.0.0.2:443,10.0.0.3:443?lb=rr&check-mode=icmp&check-interval=5s"
./gost2-lite -L "tcp://:9001/[2001:db8::/64]:10000-20000?ipv6-rand=64"

# 使用配置文件
./gost2-lite -C config.json
```

### 节点语法

通用格式：`scheme://[user:pass@]host:port[/path][?k=v&...]`（**必须显式指定 `scheme://`**；密码中含 `@ : / ? #` 会自动转义）。

- `-L` 监听地址仅支持单个固定地址；
- `-F` 节点地址与 `-L tcp://` 远端路径支持逗号或竖线分隔多后端、端口范围（`host:10000-20000`）及 IPv6 CIDR（`[2001:db8::/64]:443`）；
- 仅第一跳 `-F` 与无 `-F` 的直连 `-L tcp://` 启用本地后台探活与域名解析，后续跳与经 `-F` 转发的 `tcp://` 目标仅做被动 LB 选路，不做本地 DNS 解析与直连探活。

| Scheme | 别名 | 用途 | 专属 URL 查询参数与可用值 |
|---|---|---|---|
| `socks5` | `socks`, `socks5h` | `-L` / `-F` | 支持无认证与 `user:pass@` 认证（仅 `CONNECT`；带账密的 `-F` 仅通告密码认证 `0x02`） |
| `http` | `http-proxy` | `-L` / `-F` | `mode=connect`（作 `-F` 末端时强制普通 HTTP 也走 `CONNECT` 隧道） |
| `ss` | `shadowsocks` | `-L` / `-F` | `ext-pad=true/false`（默认 `false`）、`pad-chunks=N`（`>=0`，默认 `8`；`0` 仅接收不填充）、`min-pad=N`（`0–16380`，默认 `64`）、`max-pad=N`（`0–16380`，默认 `900`；`pad-chunks>0` 时须 `max-pad>0` 且 `min-pad<=max-pad`） |
| `tcp` | — | `-L` / `-F` | `-L` 路径为远端目标列表（支持多后端/探活/端口范围/IPv6 CIDR）；`-F` 为纯 TCP 转发跳 |

**支持的 Shadowsocks 加密方法**（支持 `method:pass@` 与 `base64(method:pass)@`）：
- AEAD v1：`aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`
- SS-2022：`2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`（扩展填充参数仅对 SS-2022 生效，通信两端需同时开启 `ext-pad=true`）

## 配置文件（JSON5）

- 顶层无 `ServeNodes`/`ChainNodes` 时，顶层路由参数作为所有 `Routes` 的默认值向下继承；顶层存在节点时视为一条独立路由（`debug`、`replay-cap` 始终全局生效）。
- 覆盖优先级：**节点 URL 查询参数 > 单条 Route > 命令行显式参数 > 顶层默认 > 内置默认**（出口 `interface` / `laddr` / `mark` 以第一跳 `-F` 优先于 `-L`）。

```json5
{
  // 全局默认参数（顶层无节点时向下继承；参数名统一使用短横线）
  debug: false,
  "replay-cap": 10000,
  timeout: "5s",
  "connect-timeout": "2s",
  idle: "5m",
  "close-up-timeout": "2s",
  "close-down-timeout": "1m",
  "error-close": false,
  "user-timeout": 0, // 0 = 自动跟随 KeepAlive 计算（默认 210s）
  splice: true,
  "nowait-ports": [22, 25, "2200-2210"],
  lb: "failover",
  "check-mode": "tcp",
  "check-interval": "5s",
  "check-timeout": "2s",
  "check-fall": 3,
  "check-rise": 2,
  "check-rst": true,
  dns: "1.1.1.1,8.8.8.8",
  "dns-mode": "merge",
  "dns-timeout": "3s",
  "dns-ttl": "5m",
  "ip-prefer": "auto",

  Routes: [
    {
      // 出口服务端：直连目标启用黑名单拦截本机与内网
      ServeNodes: [
        "ss://2022-blake3-aes-256-gcm:BASE64_KEY@:8388?ext-pad=true",
      ],
      interface: "eth0",
      laddr: "1.2.3.4,2001:db8::1",
      mark: "0xff",
      blacklist: "/etc/gost2/blacklist.txt",
    },
    {
      // 本地代理入口：多后端主备切换 + 自动探活与双栈优先 DNS 缓存
      ServeNodes: [
        "socks5://127.0.0.1:1080",
        "http://127.0.0.1:8080",
      ],
      ChainNodes: [
        "ss://2022-blake3-aes-256-gcm:BASE64_KEY@node1.example.com:8388,node2.example.com:8388?ext-pad=true&ip-prefer=v4",
      ],
      retries: 1,
    },
    {
      // 静态端口转发：多目标轮询（自动豁免 blacklist）
      ServeNodes: [
        "tcp://:9000/10.0.0.2:443,10.0.0.3:443?lb=rr&splice=true",
      ],
    },
  ],
}
```

## 黑名单配置示例（禁止本机及内网）

`-blacklist` 仅对**直连出口的动态代理**（`-L socks5/http/ss` 且无 `-F`）生效，自动豁免 `-F` 代理链与 `-L tcp://` 静态端口转发。
规则文件支持 `#` 和 `//` 注释，每行可写多个 IP/CIDR（空格或逗号分隔），支持 `deny`（默认）与 `allow` 前缀（**`allow` 始终优先于 `deny`**）。

> **格式要求**：仅接受标准纯 IPv4/IPv6 与 CIDR，不接受方括号（`[::1]`）、IPv6 zone 或 `::ffff:` 映射前缀（标准 IPv4 网段在运行期会自动匹配 IPv4-mapped IPv6 地址）。

```text
# /etc/gost2/blacklist.txt — 禁止访问服务端本机、内网、链路本地与保留地址

# --- IPv4 本机与特殊/内网网段 ---
0.0.0.0/8           # 当前网络 / 本机 (RFC 1122)
10.0.0.0/8          # 私有内网 A 类 (RFC 1918)
100.64.0.0/10       # 运营商级 NAT / CGNAT (RFC 6598)
127.0.0.0/8         # 本机回环 Loopback (RFC 1122)
169.254.0.0/16      # 链路本地 / 云厂商元数据服务 169.254.169.254 (RFC 3927)
172.16.0.0/12       # 私有内网 B 类 (RFC 1918)
192.0.0.0/24        # IETF 协议保留 (RFC 6890)
192.168.0.0/16      # 私有内网 C 类 (RFC 1918)
198.18.0.0/15       # 基准测试网段 (RFC 2544)
224.0.0.0/4         # 组播地址 Multicast (RFC 5771)
240.0.0.0/4         # 保留及广播地址 (含 255.255.255.255)

# --- IPv6 本机与内网/链路本地网段 ---
::/128              # 未指定地址
::1/128             # 本机回环 Loopback
100::/64            # 丢弃前缀 (RFC 6666)
fc00::/7            # 唯一本地地址 ULA (RFC 4193)
fe80::/10           # 链路本地地址 Link-Local (RFC 4291)
ff00::/8            # 组播地址 Multicast

# --- 可选：放行指定内网服务（allow 优先于 deny）---
# allow 10.0.0.53
# allow 192.168.1.0/24
```

## 参数详表

命令行、JSON5 键名与节点 URL 查询参数统一使用短横线（`kebab-case`）写法。
时间类型均支持 Go 时长字符串（如 `"500ms"`、`"5s"`、`"2m"`）或纯数字秒（如 `5`）。

### 基础与转发控制

| 参数 | 默认值 | 可用值 / 范围 | 说明 |
|---|---|---|---|
| `-L` | — | 节点 URL（可重复） | 监听节点（仅 CLI） |
| `-F` | — | 节点 URL（可重复） | 代理链转发节点（仅 CLI） |
| `-C` | — | 文件路径 | JSON5 配置文件路径（仅 CLI） |
| `-timeout` | `5s` | `> 0` 时长（`<=0` 回退 `5s`） | 建连总超时（握手、拨号与重试） |
| `-connect-timeout` | `2s` | `>= 0` 时长（`0` 禁用） | 多候选/多 IP 拨号时非末尾候选的单次子超时；`0` 沿用剩余 `-timeout` |
| `-retries` | `0` | `>= 0` 整数 | 拨号失败额外重试次数 |
| `-idle` | `5m` | `>= 0` 时长（`0` 禁用） | 双向空闲超时（`splice` 不生效） |
| `-close-up-timeout` | `2s` | 时长（`<=0` 立即强关） | 下行先结束后等待上行的空闲超时 |
| `-close-down-timeout` | `1m` | 时长（`<=0` 立即强关） | 上行先结束后等待下行的空闲超时 |
| `-error-close` | `false` | `true` / `false` | 任意流错误立即强关两侧（默认保活提前响应） |
| `-first-write-wait` | `500ms` | `>= 0` 时长（`0` 禁用） | SS 首包合并（0-RTT）最大等待时间 |
| `-nowait-ports` | `22,25,110,143,3306,55555` | 端口/范围 `1-65535`；`""` 清空 | 跳过 SS 首包等待的端口（JSON5 支持数组） |
| `-splice` | `true` | `true` / `false` | Linux 非 SS 纯 TCP 启用 `splice(2)` 零拷贝 |

### 多后端、探活与 DNS

| 参数 | 默认值 | 可用值 / 范围 | 说明 |
|---|---|---|---|
| `-lb` | `failover` | `failover` / `rr` / `random` | 主备优先 / 在线轮询 / 在线随机 |
| `-check-mode` | `tcp` | `tcp` / `icmp` | 后台探活协议：TCP 握手或 ICMP/ICMPv6 Echo（Linux 优先非特权 `SOCK_DGRAM`，失败回退 `SOCK_RAW`） |
| `-check-interval` | `5s` | `>= 0` 时长（`0` 禁用） | 后台探活间隔（多后端或含域名生效）；`0` 时全目标恒 UP 且域名回落原生拨号 |
| `-check-timeout` | `2s` | `> 0` 时长 | 后台单次探活超时（TCP 建连或 ICMP 等待回包） |
| `-check-fall` | `3` | `>= 1` 整数 | 连续失败次数标记为 DOWN（域名节点标 DOWN 时清空缓存 IP） |
| `-check-rise` | `2` | `>= 1` 整数 | 连续成功次数恢复为 UP |
| `-check-rst` | `true` | `true` / `false` | TCP 探活成功后以 `SO_LINGER=0` 发 RST 断连（仅 `check-mode=tcp`） |
| `-ipv6-rand` | `0` | `0` – `65536` 整数 | IPv6 CIDR 随机：`0` 每连接随机；`>0` 预生成 N 个去重 IP |
| `-dns` | `""` | 标准 IP 或 `ip:port`（逗号或竖线分隔）；`""` 系统解析 | 后端域名自定义 DNS，缺省端口 `:53`（不支持链路本地 IPv6 与组播） |
| `-dns-mode` | `merge` | `merge` / `fastest` | 多自定义 DNS 并行解析：`merge` 等待合并去重；`fastest` 取首个有效响应 |
| `-dns-timeout` | `3s` | `> 0` 时长 | 单次 DNS 解析超时 |
| `-dns-ttl` | `5m` | `>= 0` 时长（`0` 每轮重查） | 后台探活域名 IP 缓存时长 |
| `-ip-prefer` | `auto` | `auto` / `v4` / `v6` / `v4only` / `v6only` | 域名协议族偏好：`v4`/`v6` 软优先；`v4only`/`v6only` 强制锁族（含回落拨号） |

### TCP 调优、出口控制与安全

| 参数 | 默认值 | 可用值 / 范围 | 说明 |
|---|---|---|---|
| `-keepalive-idle` | `30s` | `<=0` Go 默认并禁 `user-timeout`；正值最低 `15s` | 首次 KeepAlive 探测前空闲时长 |
| `-keepalive-time` | `30s` | `>= 1s` 时长 | KeepAlive 探测间隔 |
| `-keepalive-cnt` | `6` | `>= 1` 整数 | KeepAlive 最大重试次数 |
| `-tcp-nodelay` | `true` | `true` / `false` | 启用/禁用 `TCP_NODELAY` |
| `-user-timeout` | `0` | `0` 自动；`<0` 内核默认；`>0` 显式时长 | Linux `TCP_USER_TIMEOUT`（`0` 自动算 `210s`） |
| `-interface` | `""` | 网卡名（如 `eth0`）；`""` 不绑定 | 出站网卡绑定（Linux `SO_BINDTODEVICE`） |
| `-laddr` | `""` | 标准纯 IPv4/IPv6（双栈逗号分隔） | 出站源 IP 绑定（不支持方括号/zone/`::ffff:`/链路本地 IPv6/组播） |
| `-mark` | `0` | `0` – `4294967295`（十/十六进制）；`0` 禁用 | Linux `SO_MARK`（iptables/nftables fwmark） |
| `-blacklist` | `""` | 文件路径（可重复）；`?blacklist=` 清空 | 仅直连出口动态代理生效，豁免 `-F` 与 `tcp://` |
| `-replay-cap` | `10000` | `> 0` 整数（`<=0` 禁用） | 防重放表每代容量（回退 `SHADOWSOCKS_SF_CAPACITY`） |
| `-D` | `false` | `true` / `false`（JSON5 为 `debug`） | 开启调试日志 |
| `-V` | `false` | 布尔开关（仅 CLI） | 输出版本号并退出 |

## 非目标范围

本项目定位为极简高性能 TCP 转发核心，不包含 UDP 转发、HTTPS/TLS 代理以及各类传输层混淆插件（`+tls` / `+ws` 等）。