package main

import (
	"encoding/base64"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-gost/go-shadowsocks2/core"
	"github.com/go-gost/go-shadowsocks2/utils"
)

type tcpRemote struct {
	addr string
	port uint16
}

// Node 表示一个 -L / -F 节点,语法与 gost v2 相同:
//
//	scheme://[user:pass@]host:port[/path][?k=v&...]
type Node struct {
	Raw    string
	Scheme string // socks5 | ss | ssc | tcp | http
	Addr   string // host:port
	User   *url.Userinfo
	Params url.Values

	// tcp 端口转发的远端地址列表(轮询)
	Remotes []tcpRemote

	// ss 相关
	Method   string
	Password string
	FreeBuf  bool // 解析后最终生效的 SS 读回退缓冲释放开关(节点 ?free_buf= 优先于路由/全局 -free_buf)
	ssClient *core.TCPClient
}

func normalizeScheme(s string) (string, error) {
	switch strings.ToLower(s) {
	case "socks", "socks5", "socks5h":
		return "socks5", nil
	case "ss", "shadowsocks":
		return "ss", nil
	case "ssc", "sslocal":
		return "ssc", nil
	case "tcp":
		return "tcp", nil
	case "http", "http-proxy":
		return "http", nil
	case "https":
		return "", fmt.Errorf("https (TLS) proxy is not supported")
	}
	if strings.Contains(s, "+") {
		return "", fmt.Errorf("transport %q is not supported", s)
	}
	return "", fmt.Errorf("unsupported scheme %q", s)
}

// ParseNode 解析节点。没有 scheme 的 ":8080" / "host:1080" 使用 defScheme。
func ParseNode(raw, defScheme string, defaultFreeBuf bool) (*Node, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("empty node")
	}
	if !strings.Contains(s, "://") {
		s = defScheme + "://" + s
	}
	s = escapeUserinfo(s)
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("parse %q: %w", raw, err)
	}
	scheme, err := normalizeScheme(u.Scheme)
	if err != nil {
		return nil, fmt.Errorf("%q: %w", raw, err)
	}
	n := &Node{Raw: raw, Scheme: scheme, Addr: u.Host, User: u.User, Params: u.Query()}
	if u.Port() == "" {
		return nil, fmt.Errorf("%q: missing port", raw)
	}

	switch scheme {
	case "ss", "ssc":
		if n.Method, n.Password, err = ssCredentials(u.User); err != nil {
			return nil, fmt.Errorf("%q: %w", raw, err)
		}
		n.FreeBuf = defaultFreeBuf
		if b, ok, err := n.paramBool("free_buf"); err != nil {
			return nil, fmt.Errorf("%q: %w", raw, err)
		} else if ok {
			n.FreeBuf = b
		}
		// 提前校验加密方法/密码
		cfg, err := utils.NewClientConfig(n.Method, n.Password)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", raw, err)
		}
		applySSFreeBuf(cfg.Cipher, n.FreeBuf)
		c := core.NewTCPClient(cfg)
		n.ssClient = &c
		if scheme == "ssc" && n.Params.Get("server") == "" {
			return nil, fmt.Errorf("%q: ssc requires ?server=host:port", raw)
		}
	case "tcp":
		p := strings.Trim(u.Path, "/")
		if p != "" {
			for _, r := range strings.Split(p, ",") {
				h, portStr, err := net.SplitHostPort(r)
				if err != nil {
					return nil, fmt.Errorf("%q: bad remote %q: %w", raw, r, err)
				}
				port, err := parsePortNum(portStr)
				if err != nil || h == "" {
					return nil, fmt.Errorf("%q: bad remote %q: invalid host or port", raw, r)
				}
				n.Remotes = append(n.Remotes, tcpRemote{addr: r, port: port})
			}
		}
	}
	return n, nil
}

// ssCredentials 支持 method:password@ 与 base64(method:password)@ 两种写法。
func ssCredentials(u *url.Userinfo) (method, pass string, err error) {
	if u == nil {
		return "", "", fmt.Errorf("ss: missing method:password")
	}
	if p, ok := u.Password(); ok {
		return u.Username(), p, nil
	}
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if b, e := enc.DecodeString(u.Username()); e == nil {
			if i := strings.IndexByte(string(b), ':'); i > 0 {
				return string(b[:i]), string(b[i+1:]), nil
			}
		}
	}
	return "", "", fmt.Errorf("ss: invalid method:password")
}

// parseDur 解析 "30s" / "2m" / "30"(秒)。
func parseDur(v string) (time.Duration, error) {
	v = strings.TrimSpace(v)
	if d, err := time.ParseDuration(v); err == nil {
		return d, nil
	}
	return time.ParseDuration(v + "s")
}

// paramDuration 读取查询参数中的时间长度;参数不存在或无法解析时 ok=false。
func (n *Node) paramDuration(key string) (d time.Duration, ok bool) {
	if !n.Params.Has(key) {
		return 0, false
	}
	d, err := parseDur(n.Params.Get(key))
	return d, err == nil
}

// paramBool 读取布尔查询参数:未出现返回 (false, false, nil);
// 仅写 "?key"(空值)按 true 处理;否则用 strconv.ParseBool 解析。
func (n *Node) paramBool(keys ...string) (val, ok bool, err error) {
	for _, k := range keys {
		if !n.Params.Has(k) {
			continue
		}
		v := strings.TrimSpace(n.Params.Get(k))
		if v == "" {
			return true, true, nil
		}
		b, err := strconv.ParseBool(v)
		if err != nil {
			return false, false, fmt.Errorf("invalid %s %q: %w", k, v, err)
		}
		return b, true, nil
	}
	return false, false, nil
}

type ssFreeBufSetter interface {
	SetFreeBuf(bool)
}

func applySSFreeBuf(ciph core.ShadowCipher, freeBuf bool) bool {
	if p, ok := ciph.(ssFreeBufSetter); ok {
		p.SetFreeBuf(freeBuf)
		return true
	}
	return false
}

// hostPortRe 匹配 '@' 之后的 "host:port[/path][?query]" 部分(host 可为空或 [IPv6])。
var hostPortRe = regexp.MustCompile(`^(\[[0-9A-Fa-f:.%A-Za-z]*\]|[^:/?#@\[\]]*):[0-9]+([/?#].*)?$`)

// escapeUserinfo 在 url.Parse 之前对 "scheme://user:password@host:port" 的 user/password 做
// 幂等的 URL 编码,使密码里可以直接包含 @ : / ? # % 等字符而不破坏解析:
//
//   - userinfo 与 host 的分界取"最后一个其后部分形如 host:port 的 '@'";
//   - user 与 password 以第一个 ':' 分隔(密码里可以再含 ':');
//   - 除 unreserved(A-Za-z0-9-._~)和已有的 %XX 外,其余字节一律编码 —— 因此已经手工编码过的写法
//     (如 %2F)保持不变、不会被二次编码;密码里本身就带的字面量 "%41" 这类需写成 "%2541"。
func escapeUserinfo(raw string) string {
	i := strings.Index(raw, "://")
	if i < 0 {
		return raw
	}
	rest := raw[i+3:]
	at := -1
	for j := len(rest) - 1; j >= 0; j-- {
		if rest[j] == '@' && hostPortRe.MatchString(rest[j+1:]) {
			at = j
			break
		}
	}
	if at < 0 {
		return raw
	}
	user, pass, hasPass := strings.Cut(rest[:at], ":")
	enc := escapePart(user)
	if hasPass {
		enc += ":" + escapePart(pass)
	}
	return raw[:i+3] + enc + rest[at:]
}

func isHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F'
}

func escapePart(s string) string {
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.', c == '_', c == '~':
			b.WriteByte(c)
		case c == '%' && i+2 < len(s) && isHex(s[i+1]) && isHex(s[i+2]):
			b.WriteByte(c) // 已编码的序列保持不变
		default:
			b.WriteByte('%')
			b.WriteByte(hex[c>>4])
			b.WriteByte(hex[c&15])
		}
	}
	return b.String()
}
