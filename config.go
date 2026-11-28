package main

import (
	//"encoding/json"
	"fmt"
	json "github.com/titanous/json5"
	"os"
	"time"
)

// RouteDefaults 保存解析后的一组路由级默认参数(命令行与顶层无节点配置合并后的结果)。
type RouteDefaults struct {
	Retries        int
	Timeout        time.Duration
	Idle           time.Duration
	HalfClose      time.Duration
	FirstWriteWait time.Duration
	NoWaitPorts    PortSet
	Sock           SockOpts
	Bind           BindOpts
	Splice         bool
	FreeBuf        bool
}

// RouteConfig 与 gost v2 的 route 结构一致:
// 一个 route 内所有 ServeNodes(-L)共用同一条 ChainNodes(-F 链)。
// JSON 路由键名与命令行参数、节点 URL 查询参数保持统一(json5 键名大小写不敏感)。
type RouteConfig struct {
	ServeNodes []string
	ChainNodes []string
	// 拨号失败重试次数(0 表示不重试)
	Retries *int `json:"retries"`
	// 建连总超时(入站握手、代理链拨号重试与首包写出共用;<=0 回退到 10s)
	Timeout *Duration `json:"timeout"`
	// 转发超时与 SS 首包合包参数;0 表示禁用
	Idle           *Duration `json:"idle"`
	HalfClose      *Duration `json:"halfclose"`
	FirstWriteWait *Duration `json:"first_write_wait"`
	NoWaitPorts    *PortSet  `json:"nowait_ports"`
	// TCP 套接字参数
	KeepAliveIdle *Duration `json:"keepalive_idle"`
	KeepAliveTime *Duration `json:"keepalive_time"`
	KeepAliveCnt  *int      `json:"keepalive_cnt"`
	TCPNoDelay    *bool     `json:"tcp_nodelay"`
	UserTimeout   *Duration `json:"user_timeout"`
	// 非 SS 纯 TCP 转发在 Linux 上使用 splice(2) 零拷贝
	Splice *bool `json:"splice"`
	// SS 读回退缓冲池化释放开关(AEAD v1 用 4K/18K,SS-2022 用 18K/72K,共用 18K 池)
	FreeBuf *bool `json:"free_buf"`
	// 出口:网卡名 / 本机源 IP
	Interface *string `json:"interface"`
	LAddr     *string `json:"laddr"`
}

// apply 将 r 中显式设置的字段覆写到 d;skip 非 nil 时跳过对应键(用于避免顶层默认覆盖命令行显式参数)。
func (r *RouteConfig) apply(d RouteDefaults, skip map[string]bool) RouteDefaults {
	if r.Retries != nil && !skip["retries"] {
		d.Retries = *r.Retries
	}
	if r.Timeout != nil && !skip["timeout"] {
		d.Timeout = time.Duration(*r.Timeout)
	}
	if r.Idle != nil && !skip["idle"] {
		d.Idle = time.Duration(*r.Idle)
	}
	if r.HalfClose != nil && !skip["halfclose"] {
		d.HalfClose = time.Duration(*r.HalfClose)
	}
	if r.FirstWriteWait != nil && !skip["first_write_wait"] {
		d.FirstWriteWait = time.Duration(*r.FirstWriteWait)
	}
	if r.NoWaitPorts != nil && !skip["nowait_ports"] {
		d.NoWaitPorts = *r.NoWaitPorts
	}
	if r.KeepAliveIdle != nil && !skip["keepalive_idle"] {
		d.Sock.KeepAliveIdle = time.Duration(*r.KeepAliveIdle)
	}
	if r.KeepAliveTime != nil && !skip["keepalive_time"] {
		d.Sock.KeepAliveTime = time.Duration(*r.KeepAliveTime)
	}
	if r.KeepAliveCnt != nil && !skip["keepalive_cnt"] {
		d.Sock.KeepAliveCnt = *r.KeepAliveCnt
	}
	if r.TCPNoDelay != nil && !skip["tcp_nodelay"] {
		d.Sock.NoDelay = *r.TCPNoDelay
	}
	if r.UserTimeout != nil && !skip["user_timeout"] {
		d.Sock.UserTimeout = time.Duration(*r.UserTimeout)
	}
	if r.Splice != nil && !skip["splice"] {
		d.Splice = *r.Splice
	}
	if r.FreeBuf != nil && !skip["free_buf"] {
		d.FreeBuf = *r.FreeBuf
	}
	if r.Interface != nil && !skip["interface"] {
		d.Bind.Interface = *r.Interface
	}
	if r.LAddr != nil && !skip["laddr"] {
		d.Bind.LAddr = *r.LAddr
	}
	return d
}

// Duration 在 JSON 中可写 "30s"、"2m" 或数字(秒)。
type Duration time.Duration

func (d *Duration) UnmarshalJSON(b []byte) error {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	switch x := v.(type) {
	case float64:
		*d = Duration(time.Duration(x * float64(time.Second)))
	case string:
		dd, err := parseDur(x)
		if err != nil {
			return err
		}
		*d = Duration(dd)
	default:
		return fmt.Errorf("invalid duration %s", b)
	}
	return nil
}

// UnmarshalJSON 允许 PortSet 在 JSON 中写 "22,25,2200-2210"、单个端口数字或数组 [22, "25", "2200-2210"]。
func (ps *PortSet) UnmarshalJSON(b []byte) error {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	var res PortSet
	add := func(x any) error {
		switch t := x.(type) {
		case string:
			return res.Set(t)
		case float64:
			if t < 1 || t > 65535 || t != float64(uint16(t)) {
				return fmt.Errorf("invalid port %v", t)
			}
			res = append(res, portRange{lo: uint16(t), hi: uint16(t)})
			return nil
		default:
			return fmt.Errorf("invalid port %s", b)
		}
	}
	switch x := v.(type) {
	case []any:
		for _, item := range x {
			if err := add(item); err != nil {
				return err
			}
		}
	default:
		if err := add(x); err != nil {
			return err
		}
	}
	*ps = res
	return nil
}

// Config 与 gost v2 的 JSON 配置兼容:
//   - 顶层存在 ServeNodes/ChainNodes 时视为一条普通 route(其参数不向下继承给 Routes);
//   - 顶层无节点时,除 debug 外的所有顶层路由参数均作为默认配置向下继承给 Routes;
//   - debug 始终全局继承。
type Config struct {
	RouteConfig
	Debug  bool `json:"debug"`
	Routes []RouteConfig
}

func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

func (c *Config) hasTopRoute() bool {
	return len(c.ServeNodes) > 0 || len(c.ChainNodes) > 0
}

// AllRoutes 返回顶层 route(若有)和 Routes。
func (c *Config) AllRoutes() []RouteConfig {
	var rs []RouteConfig
	if c.hasTopRoute() {
		rs = append(rs, c.RouteConfig)
	}
	return append(rs, c.Routes...)
}
