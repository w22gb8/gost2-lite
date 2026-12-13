package main

import (
	"encoding/base64"
	"fmt"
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
	Scheme string // socks5 | ss | tcp | http
	Addr        string   // 主地址 host:port (等同于 Addrs[0])
	Addrs       []string // 全部地址列表(支持 ',' 或 '|' 分隔多后端、端口范围及 IPv6 CIDR 网段)
	dynamicAddr bool     // 包含多地址、端口范围或 IPv6 CIDR 网段(不允许用于 -L 监听端)
	User   *url.Userinfo
	Params url.Values

	// tcp 端口转发的远端地址列表(轮询)
	Remotes []tcpRemote

	// ss 相关
	Method   string
	Password string
	Pad      ssPadConfig // SS-2022 私有可选前 N 帧填充扩展配置(默认关闭,100% 兼容标准 SS-2022)
	ssClient *core.TCPClient
}

func normalizeScheme(s string) (string, error) {
	switch strings.ToLower(s) {
	case "socks", "socks5", "socks5h":
		return "socks5", nil
	case "ss", "shadowsocks":
		return "ss", nil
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

// ParseNode 解析节点,必须显式指定合法协议前缀 (scheme://[user:pass@]host:port...)。
func ParseNode(raw string) (*Node, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("empty node")
	}
	rawScheme, _, ok := strings.Cut(s, "://")
	if !ok {
		return nil, fmt.Errorf("%q: missing scheme (expected scheme://...)", raw)
	}
	scheme, err := normalizeScheme(rawScheme)
	if err != nil {
		return nil, fmt.Errorf("%q: %w", raw, err)
	}
	s = escapeUserinfo(s)
	s, specialAddrs, isDynamic, err := splitAuthority(s)
	if err != nil {
		return nil, fmt.Errorf("parse %q: %w", raw, err)
	}
	u, err := url.Parse(s)
	if err != nil {
		return nil, fmt.Errorf("parse %q: %w", raw, err)
	}
	addrs := specialAddrs
	if len(addrs) == 0 {
		if u.Port() == "" {
			return nil, fmt.Errorf("%q: missing port", raw)
		}
		if _, err := strconv.ParseUint(u.Port(), 10, 16); err != nil {
			return nil, fmt.Errorf("%q: invalid port %q", raw, u.Port())
		}
		addrs = []string{u.Host}
	}
	n := &Node{Raw: raw, Scheme: scheme, Addr: addrs[0], Addrs: addrs, dynamicAddr: isDynamic, User: u.User, Params: u.Query()}

	switch scheme {
	case "ss":
		if n.Method, n.Password, err = ssCredentials(u.User); err != nil {
			return nil, fmt.Errorf("%q: %w", raw, err)
		}
		if n.Pad, err = parseSSPadConfig(n); err != nil {
			return nil, fmt.Errorf("%q: %w", raw, err)
		}
		// 提前校验加密方法/密码
		cfg, err := utils.NewClientConfig(n.Method, n.Password)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", raw, err)
		}
		if err := applySSPad(cfg.Cipher, n.Pad); err != nil {
			return nil, fmt.Errorf("%q: %w", raw, err)
		}
		c := core.NewTCPClient(cfg)
		n.ssClient = &c
	case "tcp":
		p := strings.Trim(u.Path, "/")
		if p != "" {
			remotes, err := parseAddrList(p)
			if err != nil {
				return nil, fmt.Errorf("%q: %w", raw, err)
			}
			for _, r := range remotes {
				ts, _ := parseTargetSpec(r)
				n.Remotes = append(n.Remotes, tcpRemote{addr: ts.raw, port: ts.portLo})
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

// paramDuration 读取查询参数中的时间长度:未出现返回 (0, false, nil),非法值返回错误。
func (n *Node) paramDuration(keys ...string) (time.Duration, bool, error) {
	for _, key := range keys {
		if !n.Params.Has(key) {
			continue
		}
		v := strings.TrimSpace(n.Params.Get(key))
		d, err := parseDur(v)
		if err != nil {
			return 0, false, fmt.Errorf("invalid %s %q: %w", key, v, err)
		}
		return d, true, nil
	}
	return 0, false, nil
}

// paramString 读取字符串查询参数:未出现返回 ("", false)。
func (n *Node) paramString(keys ...string) (string, bool) {
	for _, key := range keys {
		if !n.Params.Has(key) {
			continue
		}
		return strings.TrimSpace(n.Params.Get(key)), true
	}
	return "", false
}

// paramJoined 合并同名可重复查询参数(逗号连接):未出现返回 ("", false)。
func (n *Node) paramJoined(keys ...string) (string, bool) {
	var vals []string
	found := false
	for _, key := range keys {
		if !n.Params.Has(key) {
			continue
		}
		found = true
		vals = append(vals, n.Params[key]...)
	}
	if !found {
		return "", false
	}
	return joinParamValues(vals), true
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

const (
	defaultSSPadChunks = 8
	defaultSSMinPad    = 64
	defaultSSMaxPad    = 900
)

type ssPadConfig struct {
	Enabled   bool
	PadChunks int
	MinPad    int
	MaxPad    int
}

// paramInt 读取整数查询参数:未出现返回 (0, false, nil)。
func (n *Node) paramInt(keys ...string) (int, bool, error) {
	for _, key := range keys {
		if !n.Params.Has(key) {
			continue
		}
		v := strings.TrimSpace(n.Params.Get(key))
		i, err := strconv.Atoi(v)
		if err != nil {
			return 0, false, fmt.Errorf("invalid %s %q: %w", key, v, err)
		}
		return i, true, nil
	}
	return 0, false, nil
}

func parseSSPadConfig(n *Node) (ssPadConfig, error) {
	extPad, hasExtPad, err := n.paramBool("ext_pad")
	if err != nil {
		return ssPadConfig{}, err
	}
	padChunks, hasPadChunks, err := n.paramInt("pad_chunks")
	if err != nil {
		return ssPadConfig{}, err
	}
	minPad, hasMinPad, err := n.paramInt("min_pad")
	if err != nil {
		return ssPadConfig{}, err
	}
	maxPad, hasMaxPad, err := n.paramInt("max_pad")
	if err != nil {
		return ssPadConfig{}, err
	}

	if !hasExtPad && !hasPadChunks && !hasMinPad && !hasMaxPad {
		return ssPadConfig{}, nil
	}
	if padChunks < 0 || minPad < 0 || maxPad < 0 {
		return ssPadConfig{}, fmt.Errorf("ss: padding parameters cannot be negative")
	}
	if hasExtPad && !extPad {
		if padChunks > 0 || hasMinPad || hasMaxPad {
			return ssPadConfig{}, fmt.Errorf("ss: ext_pad=false conflicts with padding parameters")
		}
		return ssPadConfig{}, nil
	}
	// 开启 ext_pad 且未显式指定 pad_chunks 时,默认填充前 8 个数据帧;
	// 若显式写 ext_pad=true&pad_chunks=0 则保持 0(仅兼容接收对端填充帧,本端不主动填充)。
	if extPad && !hasPadChunks {
		padChunks = defaultSSPadChunks
	}
	if padChunks == 0 && (hasMinPad || hasMaxPad) {
		return ssPadConfig{}, fmt.Errorf("ss: min_pad/max_pad requires pad_chunks > 0")
	}

	enabled := extPad || padChunks > 0
	if !enabled {
		return ssPadConfig{}, nil
	}

	cfg := ssPadConfig{
		Enabled:   true,
		PadChunks: padChunks,
	}
	if padChunks > 0 {
		if !hasMaxPad {
			maxPad = defaultSSMaxPad
		}
		if maxPad == 0 {
			return ssPadConfig{}, fmt.Errorf("ss: max_pad must be > 0 when pad_chunks > 0")
		}
		if !hasMinPad {
			minPad = min(defaultSSMinPad, maxPad)
		}
		cfg.MinPad = minPad
		cfg.MaxPad = maxPad
	}
	return cfg, nil
}

type ssPadSetter interface {
	SetPadConfig(enabled bool, padChunks, minPad, maxPad int) error
}

func applySSPad(ciph core.ShadowCipher, pad ssPadConfig) error {
	if !pad.Enabled {
		return nil
	}
	p, ok := ciph.(ssPadSetter)
	if !ok {
		return fmt.Errorf("ext_pad/pad_chunks is only supported for SS-2022 ciphers")
	}
	return p.SetPadConfig(pad.Enabled, pad.PadChunks, pad.MinPad, pad.MaxPad)
}

// hostPortRe 匹配 '@' 之后的 "host:port[-port2][,|...][/path][?query]" 部分(支持 [IPv6] 与 [IPv6/prefix],首 host 可为空)。
var hostPortRe = regexp.MustCompile(`^(\[[0-9A-Fa-f:.%A-Za-z]+(/[0-9]{1,3})?\]|[^:/?#@\[\],|]*):[0-9]+(-[0-9]+)?([,|](\[[0-9A-Fa-f:.%A-Za-z]+(/[0-9]{1,3})?\]|[^:/?#@\[\],|]+):[0-9]+(-[0-9]+)?)*([/?#].*)?$`)

func hasPortRangeSuffix(hostPart string) bool {
	colon := strings.LastIndexByte(hostPart, ':')
	if colon < 0 {
		return false
	}
	if bracket := strings.LastIndexByte(hostPart, ']'); bracket >= 0 && colon < bracket {
		return false
	}
	return strings.ContainsRune(hostPart[colon+1:], '-')
}

// splitAuthority 在 url.Parse 之前识别多后端地址、端口范围(lo-hi)或 IPv6 CIDR 网段([prefix/len]:port):
//   - 扫描 authority 边界时忽略方括号 [...] 内部的 '/';
//   - 若包含上述扩展语法,用 parseAddrList 校验提取全部地址并将 authority 临时替换为占位地址供 url.Parse 提取 user/path/query。
func splitAuthority(escaped string) (string, []string, bool, error) {
	idx := strings.Index(escaped, "://")
	if idx < 0 {
		return escaped, nil, false, nil
	}
	rest := escaped[idx+3:]
	authEnd := len(rest)
	inBracket := false
	for k := 0; k < len(rest); k++ {
		switch rest[k] {
		case '[':
			inBracket = true
		case ']':
			inBracket = false
		case '/', '?', '#':
			if !inBracket {
				authEnd = k
				k = len(rest)
			}
		}
	}
	authority := rest[:authEnd]
	tail := rest[authEnd:]

	userPart := ""
	hostPart := authority
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		userPart = authority[:at+1]
		hostPart = authority[at+1:]
	}
	needsSpecial := strings.ContainsAny(hostPart, ",|") ||
		hasPortRangeSuffix(hostPart) ||
		(strings.HasPrefix(hostPart, "[") && strings.ContainsRune(hostPart, '/'))
	if !needsSpecial {
		return escaped, nil, false, nil
	}
	addrs, err := parseAddrList(hostPart)
	if err != nil {
		return "", nil, false, err
	}
	return escaped[:idx+3] + userPart + "127.0.0.1:1" + tail, addrs, true, nil
}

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
