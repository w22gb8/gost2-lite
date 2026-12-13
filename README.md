# gost2-lite (SS-2022 Pad)

轻量级、低内存占用的纯 Go TCP 代理与端口转发工具，命令行参数与路由配置兼容 [gost v2](https://github.com/ginuerzh/gost)。
SS 协议支持基于 [go-gost/go-shadowsocks2](https://github.com/go-gost/go-shadowsocks2)，并新增可选的 SS-2022 早期数据帧随机填充扩展。

## 特性

- **协议支持（仅 TCP）**：`socks5`、`http`（`CONNECT` / 明文转发 / WebSocket `Upgrade`）、`ss`（AEAD v1 & SS-2022）、`tcp`（静态端口转发），支持任意多级 `-F` 代理链
- **多后端高可用与动态目标**：`-F` 与 `-L tcp://` 均支持多后端负载均衡（`failover` 主备故障转移 / `rr` 轮询 / `random` 随机）、后台 TCP 探活（支持 `SO_LINGER=0` RST 断连）、自定义 DNS 与 TTL 缓存（含单缓存 IP 黑洞快切重解析）、端口范围随机（`lo-hi`）及 IPv6 CIDR 随机后缀（`[prefix/len]:port`）
- **SS-2022 扩展填充（可选）**：支持通过 `0x8000` 帧长标记对连接初期前 N 帧（默认 8 帧，`64–900 B`）附加随机填充，默认关闭保持 100% 标准 SIP022 兼容，支持单边仅接收模式（`ext_pad=true&pad_chunks=0`）
- **低内存与高吞吐**：
  - 转发层采用 `4 KiB ↔ 32766 B`（对齐两条 SS 记录，对接 SS-2022 大帧按需升 `72 KiB`）动态升降档共享缓冲池
  - Shadowsocks 路径全量池化读侧自适应预读与回退缓冲，支持原地 AEAD 加解密与非阻塞多帧合并读；防重放表采用零分配无指针双代哈希表
  - 非 SS 纯 TCP 转发在 Linux 上默认启用 `splice(2)` 内核零拷贝
  - 支持 SS 首包合并（0-RTT），并针对服务端先发协议（SSH/SMTP/MySQL 等）自动跳过等待
- **连接可靠性与出口控制**：分方向半关闭超时（`close_up_timeout` / `close_down_timeout`）、目标提前响应/RST 短超时保活与 `-error-close` 立即强关开关、空闲超时、TCP KeepAlive 与自动联动的 Linux `TCP_USER_TIMEOUT`；支持出口网卡（`SO_BINDTODEVICE`）、单/双栈源 IP（Linux 启用 `IP_BIND_ADDRESS_NO_PORT`）、Linux `SO_MARK` 及直连出口 IP/CIDR 黑白名单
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

# SS-2022 服务端（开启早期帧随机填充，默认前 8 帧、64~900 B，搭配黑名单拦截内网）
./gost2-lite -L "ss://2022-blake3-aes-256-gcm:BASE64_KEY@:8388?ext_pad=true" -blacklist /etc/gost2/blacklist.txt

# 本地 SOCKS5 经 SS-2022 多后端转发（主备故障转移 + 自定义 DNS + RST 探活）
./gost2-lite -L socks5://127.0.0.1:1080 \
  -F "ss://2022-blake3-aes-256-gcm:BASE64_KEY@hk1.example.com:8388,hk2.example.com:8388?ext_pad=true&lb=failover&dns=1.1.1.1,8.8.8.8&check_rst=true"

# 多级代理链：本地 HTTP/SOCKS5 -> SS -> 上游 SOCKS5 -> 目标
./gost2-lite -L socks5://127.0.0.1:1080 -L http://127.0.0.1:8080 \
  -F "ss://2022-blake3-aes-256-gcm:BASE64_KEY@1.2.3.4:8388?ext_pad=true" \
  -F socks5://user:pass@5.6.7.8:1080

# TCP 端口转发（多目标主备/轮询、端口范围、IPv6 CIDR 随机后缀）
./gost2-lite -L "tcp://:9000/10.0.0.2:443,10.0.0.3:443?lb=rr&check_interval=5s"
./gost2-lite -L "tcp://:9001/[2001:db8::/64]:10000-20000?ipv6_rand=64"

# 使用配置文件
./gost2-lite -C config.json
```

### 节点语法

通用格式：`scheme://[user:pass@]host:port[/path][?k=v&...]`（**必须显式指定 `scheme://`**；密码中含 `@ : / ? #` 会自动转义）。

`-F` 节点地址与 `-L tcp://` 远端路径均支持 `,` 或 `|` 分隔多后端、端口范围（`host:10000-20000`）与 IPv6 CIDR（`[2001:db8::/64]:443`）；`-L` 监听地址仅支持单个固定地址。

| Scheme | 别名 | 用途 | 说明 |
|---|---|---|---|
| `socks5` | `socks`, `socks5h` | `-L` / `-F` | 支持无认证与用户名密码认证（仅 `CONNECT`） |
| `http` | `http-proxy` | `-L` / `-F` | 作 `-F` 末端时普通 HTTP 走转发模式，加 `?mode=connect` 强制隧道 |
| `ss` | `shadowsocks` | `-L` / `-F` | 支持 `method:pass@` 与 `base64(method:pass)@`；SS-2022 支持填充参数 |
| `tcp` | — | `-L` / `-F` | `-L` 路径为远端目标列表（支持 LB/探活/端口范围/IPv6 CIDR）；`-F` 为纯 TCP 转发跳 |

**支持的 Shadowsocks 加密方法**：
- AEAD v1：`aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`
- SS-2022：`2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`

**SS-2022 扩展填充查询参数**（仅 SS-2022 节点生效，通信两端需同时开启 `ext_pad` 才能解码对端填充帧）：
- `ext_pad=true|false`：启用扩展填充协议（默认 `false`；仅开启且不指定 `pad_chunks` 时默认填充前 8 帧）
- `pad_chunks=N`：主动填充的初始帧数（默认 `8`；设为 `0` 且 `ext_pad=true` 表示仅接收对端填充帧、本端不主动填充）
- `min_pad=N` / `max_pad=N`：单帧随机填充字节范围（默认 `64` / `900`，上限 `16380`；`pad_chunks > 0` 时要求 `max_pad > 0` 且 `min_pad <= max_pad`）

## 配置文件（JSON5）

- 顶层无 `ServeNodes`/`ChainNodes` 时，顶层路由参数作为所有 `Routes` 的默认值向下继承。
- 顶层存在节点时视为一条独立路由（`debug`、`replay_cap` 始终全局生效）。
- 覆盖优先级：**节点 URL 查询参数 > 单条 Route > 命令行显式参数 > 顶层默认 > 内置默认**（出口 `interface` / `laddr` / `mark` 以第一跳 `-F` 优先于 `-L`）。

```json5
{
  // 全局默认参数（顶层无节点时向下继承）
  debug: false,
  replay_cap: 10000,
  timeout: "5s",
  connect_timeout: "2s",
  idle: "5m",
  close_up_timeout: "2s",
  close_down_timeout: "1m",
  error_close: false,
  user_timeout: 0, // 0 = 自动跟随 KeepAlive 计算（默认 210s）
  splice: true,
  nowait_ports: [22, 25, "2200-2210"],
  lb: "failover",
  check_interval: "5s",
  check_timeout: "2s",
  check_fall: 3,
  check_rise: 2,
  check_rst: true,
  dns: "1.1.1.1,8.8.8.8",
  dns_ttl: "5m",

  Routes: [
    {
      // 出口服务端：直连目标启用黑名单
      ServeNodes: [
        "ss://2022-blake3-aes-256-gcm:BASE64_KEY@:8388?ext_pad=true",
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
        "ss://2022-blake3-aes-256-gcm:BASE64_KEY@node1.example.com:8388,node2.example.com:8388?ext_pad=true",
      ],
      retries: 1,
    },
    {
      // 静态端口转发：多目标轮询（豁免 blacklist）
      ServeNodes: [
        "tcp://:9000/10.0.0.2:443,10.0.0.3:443?lb=rr&splice=true",
      ],
    },
  ],
}
```

## 常用参数

命令行、配置文件键名与节点 URL 查询参数基本一致（连字符与下划线写法均兼容；时间参数支持 `"30s"`、`"2m"` 或数字秒）：

| 参数 | 默认值 | 说明 |
|---|---|---|
| `-L` / `-F` / `-C` | — | 监听节点、转发链节点、配置文件路径 |
| `-timeout` | `5s` | 建连总超时（入站握手与拨号/链路重试） |
| `-connect-timeout` | `2s` | 多候选或缓存单 IP 回退时的单次建连子超时（`0` 沿用剩余 `-timeout`） |
| `-retries` | `0` | 拨号失败重试次数 |
| `-idle` | `5m` | 双向无读写空闲超时（`0` 禁用；`splice` 连接不生效） |
| `-close_up_timeout` | `2s` | 下行（远程→客户端）先结束后，等待上行结束的空闲超时（`<=0` 立即关闭） |
| `-close_down_timeout` | `1m` | 上行（客户端→远程）先结束后，等待下行结束的空闲超时（`<=0` 立即关闭） |
| `-error-close` | `false` | 任意流错误立即强制关闭两侧（默认 `false` 对目标提前响应/已写数据后 RST 保留 `close_up_timeout`） |
| `-first_write_wait` | `500ms` | SS 首包合并最大等待时间（`0` 禁用） |
| `-nowait_ports` | `22,25,110,143,3306,55555` | 跳过 SS 首包等待的目标端口（支持范围，传 `""` 清空） |
| `-splice` | `true` | Linux 非 SS 纯 TCP 转发启用 `splice(2)` 零拷贝 |
| `-lb` | `failover` | 多后端选路策略：`failover`（按序主备）/ `rr`（在线轮询）/ `random`（在线随机） |
| `-check-interval` | `5s` | 直连多后端或域名后端的后台 TCP 探活间隔（`0` 禁用探活，全部目标恒为 UP） |
| `-check-timeout` | `2s` | 后台 TCP 探活单次连接超时 |
| `-check-fall` / `-check-rise` | `3` / `2` | 连续失败标记 DOWN / 连续成功恢复 UP 的阈值 |
| `-check-rst` | `false` | 后台探活建连成功后通过 `SO_LINGER=0` 发 RST 断连 |
| `-ipv6-rand` | `0` | IPv6 CIDR 后缀随机模式：`0` 每连接随机；`>0` 启动预生成 N 个去重 IP（上限 `65536`） |
| `-dns` | `""` | 后端域名自定义 DNS 服务器列表（如 `1.1.1.1,8.8.8.8:53`，留空用系统解析器） |
| `-dns-timeout` / `-dns-ttl` | `3s` / `5m` | 后端域名解析超时 / IP 缓存时长（`0` 表示每次探活或每次建连重解析） |
| `-keepalive_idle` / `_time` / `_cnt` | `30s` / `30s` / `6` | TCP KeepAlive 参数（`idle <= 0` 走 Go 默认并禁用 `user_timeout`，正值最低 `15s`；`time` 最低 `1s`） |
| `-tcp_nodelay` | `true` | 启用 `TCP_NODELAY` |
| `-user_timeout` | `0` | Linux `TCP_USER_TIMEOUT`（`0` 自动按 `idle + time × cnt` 计算，`<0` 走内核默认，`>0` 显式指定） |
| `-interface` / `-laddr` / `-mark` | `""` / `""` / `0` | 出站网卡（Linux）、纯 IP 单/双栈源地址（如 `1.2.3.4,2001:db8::1`）、Linux `SO_MARK`（支持十/十六进制） |
| `-blacklist` | `""` | IP/CIDR 黑名单文件路径（`deny`/`allow` 前缀且 `allow` 优先；**仅直连出口动态代理生效**，豁免 `-F` 链与 `-L tcp://`；`-L` 可用 `?blacklist=` 覆盖或清空） |
| `-replay-cap` | `10000` | 防重放表每代容量（`<=0` 禁用；JSON 中为顶层 `replay_cap`；未显式指定时回退环境变量 `SHADOWSOCKS_SF_CAPACITY`） |
| `-D` / `-V` | `false` | 开启调试日志 / 输出版本号 |

## 非目标范围

本项目定位为极简高性能 TCP 转发核心，不包含 UDP 转发、HTTPS/TLS 代理以及各类传输层混淆插件（`+tls` / `+ws` 等）。