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
	Timeout          time.Duration
	Idle             time.Duration
	CloseUpTimeout   time.Duration
	CloseDownTimeout time.Duration
	ErrorClose       bool
	FirstWriteWait   time.Duration
	NoWaitPorts    PortSet
	Sock           SockOpts
	Bind           BindOpts
	Splice         bool
	Blacklist      string
	Backend        BackendOpts
}

// RouteConfig 与 gost v2 的 route 结构一致:
// 一个 route 内所有 ServeNodes(-L)共用同一条 ChainNodes(-F 链)。
// JSON 路由键名与命令行参数、节点 URL 查询参数保持统一(json5 键名大小写不敏感)。
type RouteConfig struct {
	ServeNodes []string
	ChainNodes []string
	// 拨号失败重试次数(0 表示不重试)
	Retries *int `json:"retries"`
	// 建连总超时(入站握手与代理链拨号重试共用;<=0 回退到 5s)
	Timeout *Duration `json:"timeout"`
	// 转发超时与 SS 首包合包参数;0 表示禁用
	Idle             *Duration `json:"idle"`
	CloseUpTimeout   *Duration `json:"close_up_timeout"`
	CloseDownTimeout *Duration `json:"close_down_timeout"`
	ErrorClose       *bool     `json:"error_close"`
	ErrorCloseHyphen *bool     `json:"error-close"`
	FirstWriteWait   *Duration `json:"first_write_wait"`
	NoWaitPorts    *PortSet  `json:"nowait_ports"`
	// TCP 套接字参数
	KeepAliveIdle *Duration `json:"keepalive_idle"`
	KeepAliveTime *Duration `json:"keepalive_time"`
	KeepAliveCnt  *int      `json:"keepalive_cnt"`
	TCPNoDelay    *bool     `json:"tcp_nodelay"`
	UserTimeout   *Duration `json:"user_timeout"`
	// 非 SS 纯 TCP 转发在 Linux 上使用 splice(2) 零拷贝
	Splice *bool `json:"splice"`
	// 出口:网卡名 / 本机源 IP / Linux SO_MARK
	Interface *string   `json:"interface"`
	LAddr     *string   `json:"laddr"`
	Mark      *SockMark `json:"mark"`
	// 目标 IP/网段黑名单配置文件路径
	Blacklist *string `json:"blacklist"`
	// 后端多节点负载均衡、后台 TCP 在线检测与域名解析缓存
	LB                   *string   `json:"lb"`
	ConnectTimeout       *Duration `json:"connect_timeout"`
	ConnectTimeoutHyphen *Duration `json:"connect-timeout"`
	CheckInterval        *Duration `json:"check_interval"`
	CheckIntervalHyphen *Duration `json:"check-interval"`
	CheckTimeout        *Duration `json:"check_timeout"`
	CheckTimeoutHyphen  *Duration `json:"check-timeout"`
	CheckFall           *int      `json:"check_fall"`
	CheckFallHyphen     *int      `json:"check-fall"`
	CheckRise           *int      `json:"check_rise"`
	CheckRiseHyphen     *int      `json:"check-rise"`
	CheckRST            *bool     `json:"check_rst"`
	CheckRSTHyphen      *bool     `json:"check-rst"`
	IPv6Rand            *int      `json:"ipv6_rand"`
	IPv6RandHyphen      *int      `json:"ipv6-rand"`
	DNS                 *string   `json:"dns"`
	DNSTimeout          *Duration `json:"dns_timeout"`
	DNSTimeoutHyphen    *Duration `json:"dns-timeout"`
	DNSTTL              *Duration `json:"dns_ttl"`
	DNSTTLHyphen        *Duration `json:"dns-ttl"`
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
	if r.CloseUpTimeout != nil && !skip["close_up_timeout"] {
		d.CloseUpTimeout = time.Duration(*r.CloseUpTimeout)
	}
	if r.CloseDownTimeout != nil && !skip["close_down_timeout"] {
		d.CloseDownTimeout = time.Duration(*r.CloseDownTimeout)
	}
	if !skip["error-close"] {
		if r.ErrorClose != nil {
			d.ErrorClose = *r.ErrorClose
		} else if r.ErrorCloseHyphen != nil {
			d.ErrorClose = *r.ErrorCloseHyphen
		}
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
	if r.Interface != nil && !skip["interface"] {
		d.Bind.Interface = *r.Interface
	}
	if r.LAddr != nil && !skip["laddr"] {
		d.Bind.LAddr = *r.LAddr
	}
	if r.Mark != nil && !skip["mark"] {
		d.Bind.Mark = *r.Mark
	}
	if r.Blacklist != nil && !skip["blacklist"] {
		d.Blacklist = *r.Blacklist
	}
	if r.LB != nil && !skip["lb"] {
		d.Backend.LB = *r.LB
	}
	if !skip["connect-timeout"] {
		if r.ConnectTimeout != nil {
			d.Backend.ConnectTimeout = time.Duration(*r.ConnectTimeout)
		} else if r.ConnectTimeoutHyphen != nil {
			d.Backend.ConnectTimeout = time.Duration(*r.ConnectTimeoutHyphen)
		}
	}
	if !skip["check-interval"] {
		if r.CheckInterval != nil {
			d.Backend.CheckInterval = time.Duration(*r.CheckInterval)
		} else if r.CheckIntervalHyphen != nil {
			d.Backend.CheckInterval = time.Duration(*r.CheckIntervalHyphen)
		}
	}
	if !skip["check-timeout"] {
		if r.CheckTimeout != nil {
			d.Backend.CheckTimeout = time.Duration(*r.CheckTimeout)
		} else if r.CheckTimeoutHyphen != nil {
			d.Backend.CheckTimeout = time.Duration(*r.CheckTimeoutHyphen)
		}
	}
	if !skip["check-fall"] {
		if r.CheckFall != nil {
			d.Backend.CheckFall = *r.CheckFall
		} else if r.CheckFallHyphen != nil {
			d.Backend.CheckFall = *r.CheckFallHyphen
		}
	}
	if !skip["check-rise"] {
		if r.CheckRise != nil {
			d.Backend.CheckRise = *r.CheckRise
		} else if r.CheckRiseHyphen != nil {
			d.Backend.CheckRise = *r.CheckRiseHyphen
		}
	}
	if !skip["check-rst"] {
		if r.CheckRST != nil {
			d.Backend.CheckRST = *r.CheckRST
		} else if r.CheckRSTHyphen != nil {
			d.Backend.CheckRST = *r.CheckRSTHyphen
		}
	}
	if !skip["ipv6-rand"] {
		if r.IPv6Rand != nil {
			d.Backend.IPv6Rand = *r.IPv6Rand
		} else if r.IPv6RandHyphen != nil {
			d.Backend.IPv6Rand = *r.IPv6RandHyphen
		}
	}
	if r.DNS != nil && !skip["dns"] {
		d.Backend.DNS = *r.DNS
	}
	if !skip["dns-timeout"] {
		if r.DNSTimeout != nil {
			d.Backend.DNSTimeout = time.Duration(*r.DNSTimeout)
		} else if r.DNSTimeoutHyphen != nil {
			d.Backend.DNSTimeout = time.Duration(*r.DNSTimeoutHyphen)
		}
	}
	if !skip["dns-ttl"] {
		if r.DNSTTL != nil {
			d.Backend.DNSTTL = time.Duration(*r.DNSTTL)
		} else if r.DNSTTLHyphen != nil {
			d.Backend.DNSTTL = time.Duration(*r.DNSTTLHyphen)
		}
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

// UnmarshalJSON 允许 SockMark 在 JSON 中写整数(如 255)或字符串(如 "0xff"、"255"、"")。
func (m *SockMark) UnmarshalJSON(b []byte) error {
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	switch x := v.(type) {
	case float64:
		if x < 0 || x > 0xffffffff || x != float64(uint32(x)) {
			return fmt.Errorf("invalid mark %v", x)
		}
		*m = SockMark(uint32(x))
	case string:
		parsed, err := parseMark(x)
		if err != nil {
			return err
		}
		*m = parsed
	default:
		return fmt.Errorf("invalid mark %s", b)
	}
	return nil
}

// Config 与 gost v2 的 JSON 配置兼容:
//   - 顶层存在 ServeNodes/ChainNodes 时视为一条普通 route(其参数不向下继承给 Routes);
//   - 顶层无节点时,除 debug/replay_cap 外的所有顶层路由参数均作为默认配置向下继承给 Routes;
//   - debug 与 replay_cap 始终全局生效。
type Config struct {
	RouteConfig
	Debug     bool `json:"debug"`
	ReplayCap *int `json:"replay_cap"`
	Routes    []RouteConfig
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
