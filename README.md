# gost2-lite

轻量级、低内存占用的纯 Go TCP 代理与端口转发工具，命令行参数与路由配置兼容 [gost v2](https://github.com/ginuerzh/gost)。
SS 协议支持基于 [go-gost/go-shadowsocks2](https://github.com/go-gost/go-shadowsocks2)。

## 特性

- **协议支持（仅 TCP）**：`socks5`、`http`（`CONNECT` / 明文转发 / WebSocket `Upgrade`）、`ss`（AEAD v1 & SS-2022）、`ssc`（本地 SOCKS5 转 SS）、`tcp`（端口转发与多目标轮询），支持任意多级 `-F` 代理链
- **低内存与高吞吐**：
  - 转发层采用 `4 KiB ↔ 32 KiB` 动态升降档共享缓冲池，空闲连接内存占用极低
  - Shadowsocks 路径支持原地 AEAD 加解密、读侧预读缓冲与回退缓冲池化回收（`-free_buf`）
  - 非 SS 纯 TCP 转发在 Linux 上默认启用 `splice(2)` 内核零拷贝
  - 支持 SS 首包合并（0-RTT），并针对服务端先发协议（SSH/SMTP/MySQL 等）自动跳过等待
- **连接可靠性**：完整的半关闭与空闲超时控制、TCP KeepAlive、Linux `TCP_USER_TIMEOUT`、指定出口网卡（`SO_BINDTODEVICE`）与源 IP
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

# Shadowsocks 服务端（推荐 SS-2022）
./gost2-lite -L ss://2022-blake3-aes-256-gcm:BASE64_KEY@:8388

# 本地 SOCKS5 经 SS 服务端转发（ssc 快捷方式）
./gost2-lite -L "ssc://2022-blake3-aes-256-gcm:BASE64_KEY@127.0.0.1:1080?server=1.2.3.4:8388"

# 多级代理链：本地 HTTP/SOCKS5 -> SS -> 上游 SOCKS5 -> 目标
./gost2-lite -L socks5://127.0.0.1:1080 -L [http://127.0.0.1:8080](http://127.0.0.1:8080) \
  -F ss://aes-256-gcm:pass@1.2.3.4:8388 \
  -F socks5://user:pass@5.6.7.8:1080

# TCP 端口转发（多目标轮询）
./gost2-lite -L tcp://:9000/10.0.0.2:443,10.0.0.3:443

# 使用配置文件
./gost2-lite -C config.json
```

### 节点语法

通用格式：`scheme://[user:pass@]host:port[/path][?k=v&...]`（省略 scheme 时默认 `socks5`；密码中含 `@ : / ? #` 会自动转义）。

| Scheme | 别名 | 用途 | 说明 |
|---|---|---|---|
| `socks5` | `socks`, `socks5h` | `-L` / `-F` | 支持无认证与用户名密码认证（仅 `CONNECT`） |
| `http` | `http-proxy` | `-L` / `-F` | 作 `-F` 末端时普通 HTTP 走转发模式，加 `?mode=connect` 强制隧道 |
| `ss` | `shadowsocks` | `-L` / `-F` | 支持 `method:pass@` 与 `base64(method:pass)@`，支持 `?free_buf=true\|false` |
| `ssc` | `sslocal` | `-L` | 监听 SOCKS5 并经 `-F` 链 + 末端 `?server=host:port` 转发 |
| `tcp` | — | `-L` / `-F` | `-L` 路径为逗号分隔远端列表；`-F` 为纯 TCP 转发跳 |

**支持的 Shadowsocks 加密方法**：
- AEAD v1：`aes-128-gcm`、`aes-256-gcm`、`chacha20-ietf-poly1305`
- SS-2022：`2022-blake3-aes-128-gcm`、`2022-blake3-aes-256-gcm`

## 配置文件（JSON5）

- 顶层无 `ServeNodes`/`ChainNodes` 时，顶层路由参数作为所有 `Routes` 的默认值向下继承。
- 顶层存在节点时视为一条独立路由（仅 `debug` 全局继承）。
- 覆盖优先级：**节点 URL 查询参数 > 单条 Route > 命令行显式参数 > 顶层默认 > 内置默认**。

```json5
{
  // 全局默认参数（顶层无节点时向下继承）
  debug: false,
  timeout: "10s",
  idle: "5m",
  halfclose: "1m",
  user_timeout: "210s",
  splice: true,
  free_buf: true,
  nowait_ports: [22, 25, "2200-2210"],

  Routes: [
    {
      ServeNodes: [
        "socks5://127.0.0.1:1080",
        "[http://127.0.0.1:8080](http://127.0.0.1:8080)",
      ],
      ChainNodes: [
        "ss://2022-blake3-aes-256-gcm:BASE64_KEY@1.2.3.4:8388",
      ],
      retries: 1,
    },
    {
      ServeNodes: [
        "tcp://:9000/10.0.0.2:443?splice=true",
      ],
      interface: "eth0",
    },
  ],
}
```

## 常用参数

命令行、配置文件键名与 `-L` 节点查询参数保持一致（时间参数支持 `"30s"`、`"2m"` 或数字秒）：

| 参数 | 默认值 | 说明 |
|---|---|---|
| `-L` / `-F` / `-C` | — | 监听节点、转发链节点、配置文件路径 |
| `-timeout` | `10s` | 建连总超时（握手、拨号重试与首包写出） |
| `-retries` | `0` | 拨号失败重试次数 |
| `-idle` | `5m` | 双向无读写空闲超时（`0` 禁用；`splice` 连接不生效） |
| `-halfclose` | `1m` | 单向 EOF 后剩余方向无活动超时（`0` 仅受 `-idle` 限制） |
| `-first_write_wait` | `500ms` | SS 首包合并最大等待时间（`0` 禁用） |
| `-nowait_ports` | `22,25,110,143,3306,55555` | 跳过 SS 首包等待的目标端口（支持范围，传 `""` 清空） |
| `-splice` | `true` | Linux 非 SS 纯 TCP 转发启用 `splice(2)` 零拷贝 |
| `-free_buf` | `true` | SS 读回退缓冲排空后归还共享池 |
| `-keepalive_idle` / `_time` / `_cnt` | `30s` / `30s` / `6` | TCP KeepAlive 参数（`idle` 最低 `15s`） |
| `-tcp_nodelay` | `true` | 启用 `TCP_NODELAY` |
| `-user_timeout` | `210s` | Linux `TCP_USER_TIMEOUT`（`0` 使用内核默认） |
| `-interface` / `-laddr` | `""` | 出站绑定网卡（Linux）或本机源 IP（仅作用于第一跳） |
| `-D` / `-V` | `false` | 开启调试日志 / 输出版本号 |

**环境变量**：
- `SHADOWSOCKS_SF_CAPACITY`：Shadowsocks 双代盐防重放表容量，默认 `10000`；设为 `0` 禁用防重放过滤。

## 非目标范围

本项目定位为极简高性能 TCP 转发核心，不包含 UDP 转发、HTTPS/TLS 代理以及各类传输层混淆插件（`+tls` / `+ws` 等）。
