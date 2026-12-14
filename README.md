# gost2-lite (SS-2022 Pad)

轻量级、低内存占用的纯 Go TCP 代理与端口转发工具，命令行参数与路由配置兼容 [gost v2](https://github.com/ginuerzh/gost)。
SS 协议支持基于 [go-gost/go-shadowsocks2](https://github.com/go-gost/go-shadowsocks2)，并新增可选的 SS-2022 早期数据帧随机填充扩展。

## 特性

* **协议支持（仅 TCP）**：`socks5`、`http`（`CONNECT` / 明文转发 / WebSocket `Upgrade`）、`ss`（AEAD v1 & SS-2022）、`tcp`（静态端口转发），支持任意多级 `-F` 代理链

* **多后端高可用与动态目标**：`-F` 与 `-L tcp://` 均支持多后端负载均衡（`failover` / `rr` / `random`）、后台 TCP 探活（默认 `SO_LINGER=0` RST 断连）、自定义 DNS 与 TTL 缓存（含单缓存 IP 黑洞快切重解析）、端口范围随机（`lo-hi`）及 IPv6 CIDR 随机后缀（`[prefix/len]:port`）

* **SS-2022 扩展填充（可选）**：支持通过 `0x8000` 帧长标记对连接初期前 N 帧（默认 8 帧，`64–900 B`）附加随机填充，默认关闭保持 100% 标准 SIP022 兼容，支持单边仅接收模式（`ext-pad=true&pad-chunks=0`）

* **低内存与高吞吐**：

  * 转发层采用 `4 KiB ↔ 32766 B`（对齐两条 SS 记录，对接 SS-2022 大帧按需升 `72 KiB`）动态升降档共享缓冲池

  * Shadowsocks 路径全量池化读侧自适应预读与回退缓冲，支持原地 AEAD 加解密与非阻塞多帧合并读；防重放表采用零分配无指针双代哈希表

  * 非 SS 纯 TCP 转发在 Linux 上默认启用 `splice(2)` 内核零拷贝

  * 支持 SS 首包合并（0-RTT），并针对服务端先发协议（SSH/SMTP/MySQL 等）自动跳过等待

* **连接可靠性与出口控制**：分方向半关闭超时、目标提前响应/RST 短超时保活与 `-error-close` 开关、空闲超时、TCP KeepAlive 与自动联动的 Linux `TCP_USER_TIMEOUT`；支持出口网卡（`SO_BINDTODEVICE`）、单/双栈源 IP（Linux 启用 `IP_BIND_ADDRESS_NO_PORT`）、Linux `SO_MARK` 及直连出口 IP/CIDR 黑白名单

* **JSON5 配置**：支持 `//`、`/* */` 注释、尾随逗号与大小写不敏感键名

## 构建

需要 Go 1.26+：

```
CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o gost2-lite .

```

## 快速开始

### 命令行用法

```
# 本地 SOCKS5 / HTTP 代理（支持认证）
./gost2-lite -L socks5://:1080 -L http://user:pass@:8080

# SS-2022 服务端（开启早期帧随机填充，搭配黑名单拦截本机及内网）
./gost2-lite -L "ss://2022-blake3-aes-256-gcm:BASE64_KEY@:8388?ext-pad=true" -blacklist /etc/gost2/blacklist.txt

# 本地 SOCKS5 经 SS-2022 多后端转发（主备故障转移 + 自定义 DNS + 后台探活）
./gost2-lite -L socks5://127.0.0.1:1080 \
  -F "ss://2022-blake3-aes-256-gcm:BASE64_KEY@hk1.example.com:8388,hk2.example.com:8388?ext-pad=true&lb=failover&dns=1.1.1.1,8.8.8.8"

# 多级代理链：本地 HTTP/SOCKS5 -> SS -> 上游 SOCKS5 -> 目标
./gost2-lite -L socks5://127.0.0.1:1080 -L http://127.0.0.1:8080 \
  -F "ss://2022-blake3-aes-256-gcm:BASE64_KEY@1.2.3.4:8388?ext-pad=true" \
  -F socks5://user:pass@5.6.7.8:1080

# TCP 端口转发（多目标轮询、端口范围、IPv6 CIDR 随机后缀）
./gost2-lite -L "tcp://:9000/10.0.0.2:443,10.0.0.3:443?lb=rr&check-interval=5s"
./gost2-lite -L "tcp://:9001/[2001:db8::/64]:10000-20000?ipv6-rand=64"

# 使用配置文件
./gost2-lite -C config.json

```

### 节点语法

通用格式：`scheme://[user:pass@]host:port[/path][?k=v&...]`（**必须显式指定 `scheme://`**；密码中含 `@ : / ? #` 会自动转义）。

* `-L` 监听地址仅支持单个固定地址；

* `-F` 节点地址与 `-L tcp://` 远端路径支持 `,` 或 `|` 分隔多后端、端口范围（`host:10000-20000`）及 IPv6 CIDR（`[2001:db8::/64]:443`）。

| Scheme | 别名 | 用途 | 专属 URL 查询参数与可用值 | 
| ----- | ----- | ----- | ----- | 
| `socks5` | `socks`, `socks5h` | `-L` / `-F` | 支持无认证与 `user:pass@` 认证（仅 `CONNECT`） | 
| `http` | `http-proxy` | `-L` / `-F` | `mode=connect`（作 `-F` 末端时强制普通 HTTP 也走 `CONNECT` 隧道） | 
| `ss` | `shadowsocks` | `-L` / `-F` | `ext-pad=true|false`（默认 `false`）、`pad-chunks=N`（`>=0`，默认 `8`；`0` 表示仅接收不主动填充）、`min-pad=N`（`0–16380`，默认 `64`）、`max-pad=N`（`0–16380`，默认 `900`；`pad-chunks>0` 时需 `max-pad>0` 且 `min-pad<=max-pad`） | 
| `tcp` | — | `-L` / `-F` | `-L` 路径为远端目标列表（支持多后端/探活/端口范围/IPv6 CIDR）；`-F` 为纯 TCP 转发跳 | 

**支持的 Shadowsocks 加密方法**（支持 `method:pass@` 与 `base64(method:pass)@`）：

* AEAD v1：`aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`

* SS-2022：`2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`（扩展填充参数仅对 SS-2022 生效，通信两端需同时开启 `ext-pad=true`）

## 配置文件（JSON5）

* 顶层无 `ServeNodes`/`ChainNodes` 时，顶层路由参数作为所有 `Routes` 的默认值向下继承；顶层存在节点时视为一条独立路由（`debug`、`replay-cap` 始终全局生效）。

* 覆盖优先级：**节点 URL 查询参数 > 单条 Route > 命令行显式参数 > 顶层默认 > 内置默认**（出口 `interface` / `laddr` / `mark` 以第一跳 `-F` 优先于 `-L`）。

```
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
  "check-interval": "5s",
  "check-timeout": "2s",
  "check-fall": 3,
  "check-rise": 2,
  "check-rst": true,
  dns: "1.1.1.1,8.8.8.8",
  "dns-ttl": "5m",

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
      // 本地代理入口：多后端主备切换 + 自动探活与 DNS 缓存
      ServeNodes: [
        "socks5://127.0.0.1:1080",
        "http://127.0.0.1:8080",
      ],
      ChainNodes: [
        "ss://2022-blake3-aes-256-gcm:BASE64_KEY@node1.example.com:8388,node2.example.com:8388?ext-pad=true",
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

```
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
| ----- | ----- | ----- | ----- | 
| `-L` | — | 节点 URL（可重复） | 监听节点（仅 CLI） | 
| `-F` | — | 节点 URL（可重复） | 代理链转发节点（仅 CLI） | 
| `-C` | — | 文件路径 | JSON5 配置文件路径（仅 CLI） | 
| `-timeout` | `5s` | `> 0` 时长（`<=0` 回退 `5s`） | 建连总超时（入站握手、拨号与链路重试） | 
| `-connect-timeout` | `2s` | `>= 0` 时长；`0` = 禁用子超时 | 多候选或缓存单 IP 回退时的单次建连子超时；`0` 沿用剩余 `-timeout` | 
| `-retries` | `0` | `>= 0` 整数 | 拨号失败额外重试次数 | 
| `-idle` | `5m` | `>= 0` 时长；`0` = 禁用 | 双向无读写空闲超时（`splice` 连接不生效） | 
| `-close-up-timeout` | `2s` | 时长；`<=0` = 立即强关 | 下行（远程→客户端）先结束后，等待上行结束的空闲超时 | 
| `-close-down-timeout` | `1m` | 时长；`<=0` = 立即强关 | 上行（客户端→远程）先结束后，等待下行结束的空闲超时 | 
| `-error-close` | `false` | `true` / `false` | `true` 任意流错误立即强关两侧；`false` 对目标提前响应/已写数据后 RST 保留 `close-up-timeout` | 
| `-first-write-wait` | `500ms` | `>= 0` 时长；`0` = 禁用 | SS 首包合并（0-RTT）最大等待时间 | 
| `-nowait-ports` | `22,25,110,143,3306,55555` | 端口或范围 `1-65535`（逗号分隔/可重复）；`""` = 清空 | 跳过 SS 首包等待的目标端口；JSON5 支持数组如 `[22, "2200-2210"]` | 
| `-splice` | `true` | `true` / `false` | Linux 非 SS 纯 TCP 转发启用 `splice(2)` 内核零拷贝 | 

### 多后端、探活与 DNS

| 参数 | 默认值 | 可用值 / 范围 | 说明 | 
| ----- | ----- | ----- | ----- | 
| `-lb` | `failover` | `failover` / `rr` / `random` | `failover` 按序主备（恢复切回）；`rr` 在线轮询；`random` 在线随机 | 
| `-check-interval` | `5s` | `>= 0` 时长；`0` = 禁用探活 | 直连多后端或域名后端的后台 TCP 探活间隔；`0` 时全部目标恒为 UP | 
| `-check-timeout` | `2s` | `> 0` 时长（`check-interval>0` 时必填） | 后台 TCP 探活单次连接超时 | 
| `-check-fall` | `3` | `>= 1` 整数 | 连续探活失败达到该次数标记后端为 DOWN | 
| `-check-rise` | `2` | `>= 1` 整数 | 连续探活成功达到该次数恢复后端为 UP | 
| `-check-rst` | `true` | `true` / `false` | 后台探活建连成功后通过 `SO_LINGER=0` 发 RST 断连，减少 TIME_WAIT | 
| `-ipv6-rand` | `0` | `0` – `65536` 整数 | IPv6 CIDR 后缀随机：`0` 每连接随机；`>0` 启动预生成 N 个去重 IP | 
| `-dns` | `""` | 标准 IP 或 `ip:port` 列表（`,` 或 `|` 分隔）；`""` = 系统解析 | 后端域名自定义 DNS，缺省端口 `:53`；不支持域名、链路本地 IPv6、组播与 `::ffff:` | 
| `-dns-timeout` | `3s` | `> 0` 时长 | 单次自定义/系统 DNS 解析超时 | 
| `-dns-ttl` | `5m` | `>= 0` 时长；`0` = 不缓存 | 后端域名 IP 缓存时长；`0` 表示每次探活或每次建连重解析 | 

### TCP 调优、出口控制与安全

| 参数 | 默认值 | 可用值 / 范围 | 说明 | 
| ----- | ----- | ----- | ----- | 
| `-keepalive-idle` | `30s` | `<=0` = Go 默认并禁 `user-timeout`；正值最低 `15s` | 发送首次 KeepAlive 探测前的空闲时长 | 
| `-keepalive-time` | `30s` | `>= 1s`（不足按 `1s` / 默认处理） | KeepAlive 探测间隔 | 
| `-keepalive-cnt` | `6` | `>= 1` 整数 | KeepAlive 探测失败最大重试次数 | 
| `-tcp-nodelay` | `true` | `true` / `false` | 启用/禁用 `TCP_NODELAY` | 
| `-user-timeout` | `0` | `0` = 自动计算；`<0` = 内核默认；`>0` = 显式时长 | Linux `TCP_USER_TIMEOUT`；`0` 时按 `idle + time × cnt` 自动计算（默认 `210s`） | 
| `-interface` | `""` | 网卡名（如 `eth0`）；`""` = 不绑定 | 出站网卡绑定（Linux `SO_BINDTODEVICE`） | 
| `-laddr` | `""` | 标准纯 IPv4/IPv6，支持双栈逗号分隔（如 `1.2.3.4,2001:db8::1`） | 出站源 IP 绑定；不接受方括号、zone、链路本地 IPv6、组播与 `::ffff:` | 
| `-mark` | `0` | `0` – `4294967295`（支持十进制或 `0x` 十六进制）；`0` = 禁用 | Linux `SO_MARK`（iptables/nftables fwmark） | 
| `-blacklist` | `""` | 黑名单文件路径（可重复）；URL 中 `?blacklist=` 可清空 | 仅直连出口动态代理生效，豁免 `-F` 链与 `-L tcp://` | 
| `-replay-cap` | `10000` | `> 0` 整数；`<=0` = 禁用 | 防重放表每代容量（全局生效；未显式指定时回退环境变量 `SHADOWSOCKS_SF_CAPACITY`） | 
| `-D` | `false` | `true` / `false`（JSON5 中为 `debug`） | 开启调试日志 | 
| `-V` | `false` | 布尔开关（仅 CLI） | 输出版本号并退出 | 

## 非目标范围

本项目定位为极简高性能 TCP 转发核心，不包含 UDP 转发、HTTPS/TLS 代理以及各类传输层混淆插件（`+tls` / `+ws` 等）。