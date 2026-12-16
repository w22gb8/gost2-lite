package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"log"
	"math/rand/v2"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	defaultConnectTimeout = 2 * time.Second
	defaultCheckInterval = 5 * time.Second
	defaultCheckTimeout  = 2 * time.Second
	defaultCheckFall     = 3
	defaultCheckRise     = 2
	defaultDNSTimeout    = 3 * time.Second
	defaultDNSTTL        = 5 * time.Minute
	maxProbeIPsPerDomain = 8
	maxIPv6RandCount     = 65536
)

// LBStrategy 定义多后端选路策略。
type LBStrategy uint8

const (
	LBFailover   LBStrategy = iota // 默认: 按配置顺序优先选第一个在线节点,故障顺延,恢复切回
	LBRoundRobin                   // rr: 在当前在线节点列表中轮询
	LBRandom                       // random: 在当前在线节点列表中随机选择
)

func (s LBStrategy) String() string {
	switch s {
	case LBRoundRobin:
		return "rr"
	case LBRandom:
		return "random"
	default:
		return "failover"
	}
}

func parseLBStrategy(s string) (LBStrategy, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "failover":
		return LBFailover, nil
	case "rr":
		return LBRoundRobin, nil
	case "random":
		return LBRandom, nil
	default:
		return LBFailover, fmt.Errorf("invalid lb strategy %q (expected failover, rr, or random)", s)
	}
}

type checkMode uint8

const (
	checkModeTCP  checkMode = iota // 默认: TCP 三次握手探活
	checkModeICMP                  // icmp: ICMP/ICMPv6 Echo Request 探活
)

func (m checkMode) String() string {
	if m == checkModeICMP {
		return "icmp"
	}
	return "tcp"
}

func parseCheckMode(s string) (checkMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "tcp":
		return checkModeTCP, nil
	case "icmp":
		return checkModeICMP, nil
	default:
		return checkModeTCP, fmt.Errorf("invalid check-mode %q (expected tcp or icmp)", s)
	}
}

type dnsMode uint8

const (
	dnsModeMerge   dnsMode = iota // 默认: 并行查询所有自定义 DNS, 等待全部返回(或超时)后合并去重
	dnsModeFastest                // fastest: 并行竞速, 采用首个返回有效 IP 的 DNS 结果
)

func (m dnsMode) String() string {
	if m == dnsModeFastest {
		return "fastest"
	}
	return "merge"
}

func parseDNSMode(s string) (dnsMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "merge":
		return dnsModeMerge, nil
	case "fastest":
		return dnsModeFastest, nil
	default:
		return dnsModeMerge, fmt.Errorf("invalid dns-mode %q (expected merge or fastest)", s)
	}
}

type ipPreferMode uint8

const (
	ipPreferAuto   ipPreferMode = iota // 默认: 保持 DNS 返回顺序
	ipPreferV4                         // 软优先 IPv4 (通的 IPv4 在前, 通的 IPv6 在后)
	ipPreferV6                         // 软优先 IPv6 (通的 IPv6 在前, 通的 IPv4 在后)
	ipPreferV4Only                     // 仅 IPv4 (解析与回落拨号均锁死 IPv4)
	ipPreferV6Only                     // 仅 IPv6 (解析与回落拨号均锁死 IPv6)
)

func (m ipPreferMode) String() string {
	switch m {
	case ipPreferV4:
		return "v4"
	case ipPreferV6:
		return "v6"
	case ipPreferV4Only:
		return "v4only"
	case ipPreferV6Only:
		return "v6only"
	default:
		return "auto"
	}
}

func (m ipPreferMode) dialNetwork() string {
	switch m {
	case ipPreferV4Only:
		return "tcp4"
	case ipPreferV6Only:
		return "tcp6"
	default:
		return ""
	}
}

func (m ipPreferMode) lookupNetwork() string {
	switch m {
	case ipPreferV4Only:
		return "ip4"
	case ipPreferV6Only:
		return "ip6"
	default:
		return "ip"
	}
}

func parseIPPrefer(s string) (ipPreferMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "auto":
		return ipPreferAuto, nil
	case "v4", "ipv4":
		return ipPreferV4, nil
	case "v6", "ipv6":
		return ipPreferV6, nil
	case "v4only", "ipv4only":
		return ipPreferV4Only, nil
	case "v6only", "ipv6only":
		return ipPreferV6Only, nil
	default:
		return ipPreferAuto, fmt.Errorf("invalid ip-prefer %q (expected auto, v4, v6, v4only, or v6only)", s)
	}
}

// selectProbeIPs 从 DNS 解析结果中挑选不超过 limit 个候选 IP 参与探活:
//   - v4only / v6only: 仅保留对应协议族;
//   - auto / v4 / v6: 不超过 limit 时全部保留; 超出时为备选协议族保留至多 limit/2 名额,
//     避免单族记录过多把另一协议族完全挤出探活名额。
func selectProbeIPs(ips []netip.Addr, prefer ipPreferMode, limit int) []netip.Addr {
	if limit <= 0 || len(ips) == 0 {
		return nil
	}
	if prefer == ipPreferV4Only || prefer == ipPreferV6Only {
		out := make([]netip.Addr, 0, min(len(ips), limit))
		for _, ip := range ips {
			if (prefer == ipPreferV4Only && ip.Is4()) || (prefer == ipPreferV6Only && ip.Is6()) {
				out = append(out, ip)
				if len(out) >= limit {
					break
				}
			}
		}
		return out
	}
	if len(ips) <= limit {
		return ips
	}
	var v4s, v6s []netip.Addr
	for _, ip := range ips {
		if ip.Is4() {
			v4s = append(v4s, ip)
		} else {
			v6s = append(v6s, ip)
		}
	}
	var pri, sec []netip.Addr
	switch prefer {
	case ipPreferV4:
		pri, sec = v4s, v6s
	case ipPreferV6:
		pri, sec = v6s, v4s
	default:
		if ips[0].Is4() {
			pri, sec = v4s, v6s
		} else {
			pri, sec = v6s, v4s
		}
	}
	secTake := min(len(sec), limit/2)
	priTake := min(len(pri), limit-secTake)
	if priTake+secTake < limit {
		secTake = min(len(sec), limit-priTake)
	}
	out := make([]netip.Addr, 0, priTake+secTake)
	out = append(out, pri[:priTake]...)
	out = append(out, sec[:secTake]...)
	return out
}

// orderResolvedIPs 将探活通过的 IP 按 ip-prefer 排序(优先协议族置前),
// 并在最高优先级梯队内保持 prevPrimary 粘性,避免 DNS 轮询引起出口 IP 无故切换;
// 当更优先协议族从故障恢复时,因 prevPrimary 不在顶层梯队内,新恢复的优先协议族会立即抢回首位。
func orderResolvedIPs(upIPs []netip.Addr, prefer ipPreferMode, prevPrimary netip.Addr) []netip.Addr {
	if len(upIPs) <= 1 {
		return append([]netip.Addr(nil), upIPs...)
	}
	ordered := make([]netip.Addr, 0, len(upIPs))
	topLen := len(upIPs)
	switch prefer {
	case ipPreferV4:
		for _, ip := range upIPs {
			if ip.Is4() {
				ordered = append(ordered, ip)
			}
		}
		if v4Count := len(ordered); v4Count > 0 {
			topLen = v4Count
		}
		for _, ip := range upIPs {
			if !ip.Is4() {
				ordered = append(ordered, ip)
			}
		}
	case ipPreferV6:
		for _, ip := range upIPs {
			if ip.Is6() {
				ordered = append(ordered, ip)
			}
		}
		if v6Count := len(ordered); v6Count > 0 {
			topLen = v6Count
		}
		for _, ip := range upIPs {
			if !ip.Is6() {
				ordered = append(ordered, ip)
			}
		}
	default:
		ordered = append(ordered, upIPs...)
	}
	if prevPrimary.IsValid() {
		for i := 1; i < topLen; i++ {
			if ordered[i] == prevPrimary {
				copy(ordered[1:i+1], ordered[0:i])
				ordered[0] = prevPrimary
				break
			}
		}
	}
	return ordered
}

// generateIPv6Pool 在 IPv6 CIDR 网段内预生成 count 个去重随机 IP;
// 若前缀可用地址数小于 count, 自动截断为网段容量避免死循环。
func generateIPv6Pool(p netip.Prefix, count int) []netip.Addr {
	if count <= 0 {
		return nil
	}
	p = p.Masked()
	hostBits := 128 - p.Bits()
	if hostBits == 0 {
		return []netip.Addr{p.Addr()}
	}
	if hostBits < 63 {
		if capacity := uint64(1) << hostBits; uint64(count) > capacity {
			count = int(capacity)
		}
	}
	seen := make(map[netip.Addr]struct{}, count)
	out := make([]netip.Addr, 0, count)
	for len(out) < count {
		ip := randomIPv6InPrefix(p)
		if _, dup := seen[ip]; dup {
			continue
		}
		seen[ip] = struct{}{}
		out = append(out, ip)
	}
	return out
}

func formatIPv6PoolSample(ips []netip.Addr, maxShow int) string {
	if len(ips) == 0 {
		return "[]"
	}
	if len(ips) == 1 {
		return ips[0].String()
	}
	show := len(ips)
	if maxShow > 0 && show > maxShow {
		show = maxShow
	}
	var b strings.Builder
	b.WriteByte('[')
	for i := 0; i < show; i++ {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(ips[i].String())
	}
	if len(ips) > show {
		fmt.Fprintf(&b, ", ... (+%d more)", len(ips)-show)
	}
	b.WriteByte(']')
	return b.String()
}

// randomIPv6InPrefix 在 IPv6 CIDR 网段内保留前 bits 位网络前缀,将其余主机后缀位全部随机化。
func randomIPv6InPrefix(p netip.Prefix) netip.Addr {
	p = p.Masked()
	bits := p.Bits()
	a := p.Addr().As16()
	if bits >= 128 {
		return p.Addr()
	}
	var rnd [16]byte
	binary.LittleEndian.PutUint64(rnd[0:8], rand.Uint64())
	binary.LittleEndian.PutUint64(rnd[8:16], rand.Uint64())

	fullBytes := bits / 8
	remBits := bits % 8
	if remBits > 0 {
		mask := byte(0xff) >> remBits
		a[fullBytes] = (a[fullBytes] & ^mask) | (rnd[fullBytes] & mask)
		fullBytes++
	}
	for i := fullBytes; i < 16; i++ {
		a[i] = rnd[i]
	}
	return netip.AddrFrom16(a)
}

// BackendOpts 保存后端多节点负载均衡、后台 TCP 在线检测、IPv6 网段随机后缀与域名解析缓存配置。
type BackendOpts struct {
	LB             string
	CheckMode      string        // tcp(默认) 或 icmp
	ConnectTimeout time.Duration // 多候选场景下非末尾候选的单次拨号超时(0 表示不单独截断,沿用剩余总超时)
	CheckInterval  time.Duration // 0 表示禁用后台检测,按所有目标一直在线处理
	CheckTimeout  time.Duration
	CheckFall     int
	CheckRise     int
	CheckRST      bool   // true 表示后台 TCP 探活结束时通过 SO_LINGER=0 直接发送 RST 终止
	IPv6Rand      int    // 0 表示每次连接随机生成后缀; >0 表示启动时预生成并去重该数量的 IP
	DNS           string
	DNSMode       string        // merge(默认) 或 fastest
	DNSTimeout    time.Duration
	DNSTTL        time.Duration
	IPPrefer      string
}

var defaultBackendOpts = BackendOpts{
	LB:             "failover",
	CheckMode:      "tcp",
	ConnectTimeout: defaultConnectTimeout,
	CheckInterval:  defaultCheckInterval,
	CheckTimeout:  defaultCheckTimeout,
	CheckFall:     defaultCheckFall,
	CheckRise:     defaultCheckRise,
	CheckRST:      true,
	IPv6Rand:      0,
	DNSMode:       "merge",
	DNSTimeout:    defaultDNSTimeout,
	DNSTTL:        defaultDNSTTL,
	IPPrefer:      "auto",
}

func (o BackendOpts) orDefault() BackendOpts {
	if o == (BackendOpts{}) {
		return defaultBackendOpts
	}
	return o
}

func (o BackendOpts) validate() error {
	if _, err := parseLBStrategy(o.LB); err != nil {
		return err
	}
	if _, err := parseCheckMode(o.CheckMode); err != nil {
		return err
	}
	if o.IPv6Rand < 0 || o.IPv6Rand > maxIPv6RandCount {
		return fmt.Errorf("ipv6-rand must be between 0 and %d (got %d)", maxIPv6RandCount, o.IPv6Rand)
	}
	if o.ConnectTimeout < 0 {
		return fmt.Errorf("connect-timeout must be >= 0 (got %s)", o.ConnectTimeout)
	}
	if o.CheckInterval < 0 {
		return fmt.Errorf("check-interval must be >= 0 (got %s)", o.CheckInterval)
	}
	if o.CheckInterval > 0 {
		if o.CheckTimeout <= 0 {
			return fmt.Errorf("check-timeout must be > 0 (got %s)", o.CheckTimeout)
		}
		if o.CheckFall < 1 {
			return fmt.Errorf("check-fall must be >= 1 (got %d)", o.CheckFall)
		}
		if o.CheckRise < 1 {
			return fmt.Errorf("check-rise must be >= 1 (got %d)", o.CheckRise)
		}
	}
	if _, err := parseDNSServers(o.DNS); err != nil {
		return err
	}
	if _, err := parseDNSMode(o.DNSMode); err != nil {
		return err
	}
	if o.DNSTimeout <= 0 {
		return fmt.Errorf("dns-timeout must be > 0 (got %s)", o.DNSTimeout)
	}
	if o.DNSTTL < 0 {
		return fmt.Errorf("dns-ttl must be >= 0 (got %s)", o.DNSTTL)
	}
	if _, err := parseIPPrefer(o.IPPrefer); err != nil {
		return err
	}
	return nil
}

// applyNodeParams 用节点 URL 查询参数覆写后端检测/负载均衡/IPv6 随机后缀/DNS 选项(未指定项保留原值)。
func (o BackendOpts) applyNodeParams(n *Node) (BackendOpts, error) {
	if n == nil {
		return o, nil
	}
	if v, ok := n.paramString("lb"); ok {
		if _, err := parseLBStrategy(v); err != nil {
			return o, err
		}
		o.LB = v
	}
	if v, ok := n.paramString("check-mode"); ok {
		if _, err := parseCheckMode(v); err != nil {
			return o, err
		}
		o.CheckMode = v
	}
	if d, ok, err := n.paramDuration("connect-timeout"); err != nil {
		return o, err
	} else if ok {
		o.ConnectTimeout = d
	}
	if d, ok, err := n.paramDuration("check-interval"); err != nil {
		return o, err
	} else if ok {
		o.CheckInterval = d
	}
	if d, ok, err := n.paramDuration("check-timeout"); err != nil {
		return o, err
	} else if ok {
		o.CheckTimeout = d
	}
	if v, ok, err := n.paramInt("check-fall"); err != nil {
		return o, err
	} else if ok {
		o.CheckFall = v
	}
	if v, ok, err := n.paramInt("check-rise"); err != nil {
		return o, err
	} else if ok {
		o.CheckRise = v
	}
	if b, ok, err := n.paramBool("check-rst"); err != nil {
		return o, err
	} else if ok {
		o.CheckRST = b
	}
	if v, ok, err := n.paramInt("ipv6-rand"); err != nil {
		return o, err
	} else if ok {
		o.IPv6Rand = v
	}
	if v, ok := n.paramJoined("dns"); ok {
		if _, err := parseDNSServers(v); err != nil {
			return o, err
		}
		o.DNS = v
	}
	if v, ok := n.paramString("dns-mode"); ok {
		if _, err := parseDNSMode(v); err != nil {
			return o, err
		}
		o.DNSMode = v
	}
	if d, ok, err := n.paramDuration("dns-timeout"); err != nil {
		return o, err
	} else if ok {
		o.DNSTimeout = d
	}
	if d, ok, err := n.paramDuration("dns-ttl"); err != nil {
		return o, err
	} else if ok {
		o.DNSTTL = d
	}
	if v, ok := n.paramString("ip-prefer"); ok {
		if _, err := parseIPPrefer(v); err != nil {
			return o, err
		}
		o.IPPrefer = v
	}
	return o, nil
}

// parseDNSServers 解析逗号或 '|' 分隔的标准 IPv4/IPv6 DNS 服务器列表(未写端口时默认 :53)。
func parseDNSServers(raw string) ([]string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var out []string
	seen := make(map[string]bool)
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '|' }) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		if !isValidHost(tok) {
			return nil, fmt.Errorf("invalid dns server %q", tok)
		}
		var (
			ip   netip.Addr
			port uint16 = 53
			err  error
		)
		if ip, err = parseStdIP(tok); err != nil {
			h, p, serr := net.SplitHostPort(tok)
			if serr != nil {
				return nil, fmt.Errorf("invalid dns server %q (expected ip or ip:port)", tok)
			}
			if ip, err = parseStdIP(h); err != nil {
				return nil, fmt.Errorf("invalid dns server %q: %w", tok, err)
			}
			if strings.HasPrefix(tok, "[") && !ip.Is6() {
				return nil, fmt.Errorf("invalid dns server %q: invalid IPv6 host %q", tok, h)
			}
			if port, err = parsePortNum(p); err != nil {
				return nil, fmt.Errorf("invalid dns server %q: %w", tok, err)
			}
		}
		if ip.Is6() && ip.IsLinkLocalUnicast() {
			return nil, fmt.Errorf("invalid dns server %q: link-local IPv6 address is not supported", tok)
		}
		if ip.IsMulticast() {
			return nil, fmt.Errorf("invalid dns server %q: multicast address is not supported", tok)
		}
		normalized := net.JoinHostPort(ip.String(), strconv.Itoa(int(port)))
		if !seen[normalized] {
			seen[normalized] = true
			out = append(out, normalized)
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("invalid dns server list %q", raw)
	}
	return out, nil
}

// targetSpec 表示解析后的单个后端目标规格,支持:
//   - 单端口或端口范围: host:8388 或 host:10000-20000
//   - IPv4、域名、IPv6 字面量或 IPv6 CIDR 网段: [2001:db8::/64]:10000-20000
type targetSpec struct {
	raw        string
	host       string
	isDomain   bool
	isIPv6CIDR bool
	ipv6Prefix netip.Prefix
	portLo     uint16
	portHi     uint16
	portStr    string // 单端口时的字符串缓存
}

func (ts targetSpec) isDynamic() bool {
	return ts.isIPv6CIDR || ts.portHi > ts.portLo
}

func parsePortSpec(portPart string) (lo, hi uint16, err error) {
	loStr, hiStr, hasRange := strings.Cut(portPart, "-")
	lo, err = parsePortNum(loStr)
	if err != nil {
		return 0, 0, err
	}
	hi = lo
	if hasRange {
		hi, err = parsePortNum(hiStr)
		if err != nil {
			return 0, 0, err
		}
		if hi < lo {
			return 0, 0, fmt.Errorf("invalid port range %q", portPart)
		}
	}
	return lo, hi, nil
}

func parseTargetSpec(raw string) (targetSpec, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || !isValidHost(raw) {
		return targetSpec{}, fmt.Errorf("invalid address %q", raw)
	}
	h, portPart, err := net.SplitHostPort(raw)
	if err != nil {
		return targetSpec{}, fmt.Errorf("bad address %q: %w", raw, err)
	}
	if h == "" {
		return targetSpec{}, fmt.Errorf("bad address %q: empty host", raw)
	}
	lo, hi, err := parsePortSpec(portPart)
	if err != nil {
		return targetSpec{}, fmt.Errorf("bad address %q: %w", raw, err)
	}

	ts := targetSpec{
		raw:    raw,
		host:   h,
		portLo: lo,
		portHi: hi,
	}
	if lo == hi {
		ts.portStr = strconv.Itoa(int(lo))
		ts.raw = net.JoinHostPort(h, ts.portStr)
	}

	bracketed := strings.HasPrefix(raw, "[")
	if strings.ContainsRune(h, '/') {
		if !bracketed {
			return targetSpec{}, fmt.Errorf("bad address %q: IPv6 CIDR must be in brackets, e.g. [2001:db8::/64]:%s", raw, portPart)
		}
		p, err := parseStdCIDR(h)
		if err != nil || !p.Addr().Is6() {
			return targetSpec{}, fmt.Errorf("bad address %q: invalid IPv6 CIDR %q", raw, h)
		}
		ts.isIPv6CIDR = true
		ts.ipv6Prefix = p
		return ts, nil
	}

	if bracketed {
		ip, err := parseStdIP(h)
		if err != nil || !ip.Is6() {
			return targetSpec{}, fmt.Errorf("bad address %q: invalid IPv6 host %q", raw, h)
		}
		return ts, nil
	}

	if strings.ContainsRune(h, ':') {
		return targetSpec{}, fmt.Errorf("bad address %q: IPv6 host must be in brackets", raw)
	}
	ts.isDomain = isDomainHost(h)
	return ts, nil
}

// parseAddrList 解析逗号或 '|' 分隔的后端地址列表(支持端口范围与 IPv6 CIDR 网段),校验合法性并去重检查。
func parseAddrList(raw string) ([]string, error) {
	var out []string
	seen := make(map[string]bool)
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '|' }) {
		tok = strings.TrimSpace(tok)
		if tok == "" {
			continue
		}
		ts, err := parseTargetSpec(tok)
		if err != nil {
			return nil, err
		}
		if seen[ts.raw] {
			return nil, fmt.Errorf("duplicate address %q", tok)
		}
		seen[ts.raw] = true
		out = append(out, ts.raw)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("empty address list %q", raw)
	}
	return out, nil
}

func isDomainHost(host string) bool {
	if host == "" {
		return false
	}
	_, err := parseIPLiteral(host)
	return err != nil
}

// resolvedTarget 保存后台探活验证通过的有序可用 IP 列表(单端口时顺带预格式化 ip:port 消除热路径分配)。
// 严格单写多读: 仅由后台 probeDomainNode 原子发布,前台纯只读无锁。
type resolvedTarget struct {
	ips   []netip.Addr // 按 ip-prefer 排序的当前可用 IP 列表(ips[0] 为首选)
	addrs []string     // 仅 portLo == portHi 时预填充,与 ips 一一对应
}

type backendNode struct {
	rawAddr    string
	host       string
	isDomain   bool
	isIPv6CIDR bool
	ipv6Prefix netip.Prefix
	fixedIPv6  []netip.Addr // ipv6-rand > 0 时在启动阶段预生成并去重的 IPv6 地址池
	portLo     uint16
	portHi     uint16
	portStr    string // portLo == portHi 时的端口字符串缓存

	up       atomic.Bool
	resolved atomic.Pointer[resolvedTarget]

	triggerCh chan struct{} // 建连失败时唤醒域名节点立即重解析(非阻塞,缓冲 1)
}

func (n *backendNode) pickPort() (uint16, string) {
	if n.portLo == n.portHi {
		return n.portLo, n.portStr
	}
	p := n.portLo + uint16(rand.IntN(int(n.portHi-n.portLo)+1))
	return p, strconv.Itoa(int(p))
}

func (n *backendNode) pickIPv6() netip.Addr {
	switch len(n.fixedIPv6) {
	case 0:
		return randomIPv6InPrefix(n.ipv6Prefix)
	case 1:
		return n.fixedIPv6[0]
	default:
		return n.fixedIPv6[rand.IntN(len(n.fixedIPv6))]
	}
}

func (n *backendNode) formatWithIP(ip netip.Addr) (string, uint16) {
	port, portStr := n.pickPort()
	return net.JoinHostPort(ip.String(), portStr), port
}

type backendPool struct {
	nodes     []*backendNode
	lb        LBStrategy
	checkMode checkMode
	dnsMode   dnsMode
	ipPrefer  ipPreferMode
	opts     BackendOpts
	bind     *parsedBind

	dnsServers []string
	resolvers  []*net.Resolver
	customRes  *net.Resolver // 单测注入优先

	// directProbe 表示该池由本机直连拨号(Hops[0] 或直连 tcp://);
	// bgCheck 表示需要启动后台 TCP 探活与定时 DNS 解析协程(check-interval > 0 且多节点或含域名)。
	directProbe bool
	bgCheck     bool

	rrIdx  atomic.Uint64
	dnsIdx atomic.Uint32 // 记录最近一次成功的自定义 DNS 服务器下标,主 DNS 故障时避免重复白等超时

	mu     sync.Mutex
	refs   int
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

func newBackendPool(addrs []string, opts BackendOpts, bind *parsedBind, directProbe bool, customRes *net.Resolver) (*backendPool, error) {
	opts = opts.orDefault()
	if err := opts.validate(); err != nil {
		return nil, err
	}
	lb, err := parseLBStrategy(opts.LB)
	if err != nil {
		return nil, err
	}
	cMode, err := parseCheckMode(opts.CheckMode)
	if err != nil {
		return nil, err
	}
	dMode, err := parseDNSMode(opts.DNSMode)
	if err != nil {
		return nil, err
	}
	ipPrefer, err := parseIPPrefer(opts.IPPrefer)
	if err != nil {
		return nil, err
	}
	dnsServers, err := parseDNSServers(opts.DNS)
	if err != nil {
		return nil, err
	}
	nodes := make([]*backendNode, 0, len(addrs))
	anyDomain := false
	for _, a := range addrs {
		ts, err := parseTargetSpec(a)
		if err != nil {
			return nil, err
		}
		if ts.isDomain {
			anyDomain = true
		}
		n := &backendNode{
			rawAddr:    ts.raw,
			host:       ts.host,
			isDomain:   ts.isDomain,
			isIPv6CIDR: ts.isIPv6CIDR,
			ipv6Prefix: ts.ipv6Prefix,
			portLo:     ts.portLo,
			portHi:     ts.portHi,
			portStr:    ts.portStr,
			triggerCh:  make(chan struct{}, 1),
		}
		if n.isIPv6CIDR && opts.IPv6Rand > 0 {
			n.fixedIPv6 = generateIPv6Pool(n.ipv6Prefix, opts.IPv6Rand)
		}
		n.up.Store(true)
		nodes = append(nodes, n)
	}
	if len(nodes) == 0 {
		return nil, fmt.Errorf("empty backend pool")
	}

	var resolvers []*net.Resolver
	for _, srv := range dnsServers {
		srv := srv
		timeout := opts.DNSTimeout
		resolvers = append(resolvers, &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				d := &net.Dialer{Timeout: timeout}
				return d.DialContext(ctx, network, srv)
			},
		})
	}

	// check-interval == 0 时禁用后台探活,所有目标按一直在线处理;
	// check-interval > 0 时,只要包含域名(哪怕单节点)或多节点(>=2),均启动后台解析与 TCP 探活。
	bgCheck := directProbe && opts.CheckInterval > 0 && (len(nodes) > 1 || anyDomain)

	return &backendPool{
		nodes:       nodes,
		lb:          lb,
		checkMode:   cMode,
		dnsMode:     dMode,
		ipPrefer:    ipPrefer,
		opts:        opts,
		bind:        bind,
		dnsServers:  dnsServers,
		resolvers:   resolvers,
		customRes:   customRes,
		directProbe: directProbe,
		bgCheck:     bgCheck,
	}, nil
}

func (p *backendPool) key() string {
	var b strings.Builder
	for i, n := range p.nodes {
		if i > 0 {
			b.WriteByte('|')
		}
		b.WriteString(n.rawAddr)
	}
	var iface, laddr string
	var mark SockMark
	if p.bind != nil {
		iface = p.bind.iface
		laddr = p.bind.laddr
		mark = p.bind.mark
	}
	fmt.Fprintf(&b, "\x00%d\x00%d\x00%d\x00%d\x00%d\x00%v\x00%v\x00%d\x00%d\x00%d\x00%d\x00%d\x00%v\x00%s\x00%d\x00%d\x00%s\x00%s\x00%d",
		p.lb, p.checkMode, p.dnsMode, p.ipPrefer, p.opts.IPv6Rand, p.directProbe, p.bgCheck,
		p.opts.ConnectTimeout, p.opts.CheckInterval, p.opts.CheckTimeout, p.opts.CheckFall, p.opts.CheckRise, p.opts.CheckRST,
		strings.Join(p.dnsServers, ","), p.opts.DNSTimeout, p.opts.DNSTTL,
		iface, laddr, mark)
	return b.String()
}

func (p *backendPool) addrsLabel() string {
	if len(p.nodes) == 1 {
		return p.nodes[0].rawAddr
	}
	parts := make([]string, len(p.nodes))
	for i, n := range p.nodes {
		parts[i] = n.rawAddr
	}
	return strings.Join(parts, ",")
}

func (p *backendPool) hasDomain() bool {
	for _, n := range p.nodes {
		if n.isDomain {
			return true
		}
	}
	return false
}

func (p *backendPool) hasIPv6CIDR() bool {
	for _, n := range p.nodes {
		if n.isIPv6CIDR {
			return true
		}
	}
	return false
}

func (p *backendPool) hasFixedIPv6() bool {
	return p.opts.IPv6Rand > 0 && p.hasIPv6CIDR()
}

func (p *backendPool) needsLifecycle() bool {
	if p == nil {
		return false
	}
	return p.bgCheck || p.hasFixedIPv6() ||
		(p.directProbe && p.opts.CheckInterval == 0 && (len(p.nodes) > 1 || p.hasDomain() || p.hasIPv6CIDR())) ||
		(!p.directProbe && len(p.nodes) > 1 && p.lb == LBFailover)
}

// Start 以引用计数方式启动后台解析与 TCP 探活协程(或打印一次静态配置摘要),多服务共享同一池时只执行一次。
func (p *backendPool) Start() {
	if !p.needsLifecycle() {
		return
	}
	p.mu.Lock()
	p.refs++
	if p.refs > 1 {
		p.mu.Unlock()
		return
	}
	for _, node := range p.nodes {
		if node.isIPv6CIDR && len(node.fixedIPv6) > 0 {
			log.Printf("backend ipv6 pool (count=%d): %s -> %s", len(node.fixedIPv6), node.rawAddr, formatIPv6PoolSample(node.fixedIPv6, 8))
		}
	}
	if !p.bgCheck {
		if p.directProbe && p.opts.CheckInterval == 0 {
			log.Printf("backend check disabled (check-interval=0, all targets always UP): targets=[%s] lb=%s", p.addrsLabel(), p.lb)
		} else if !p.directProbe && len(p.nodes) > 1 && p.lb == LBFailover {
			log.Printf("backend warning: remote multi-target [%s] uses lb=failover without local healthcheck (secondary targets will not be used over 0-RTT tunnels or multi-hop chains; consider lb=rr or lb=random)", p.addrsLabel())
		}
		p.mu.Unlock()
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	p.cancel = cancel

	extra := fmt.Sprintf(" mode=%s", p.checkMode)
	if p.checkMode == checkModeTCP {
		extra += fmt.Sprintf(" rst=%v", p.opts.CheckRST)
	}
	if p.hasIPv6CIDR() {
		extra += fmt.Sprintf(" ipv6-rand=%d", p.opts.IPv6Rand)
	}
	if p.hasDomain() {
		dnsLabel := "system"
		if len(p.dnsServers) > 0 {
			dnsLabel = strings.Join(p.dnsServers, ",")
		}
		log.Printf("backend check started: targets=[%s] lb=%s interval=%s timeout=%s fall=%d rise=%d%s dns=%s dns-mode=%s dns-timeout=%s dns-ttl=%s ip-prefer=%s",
			p.addrsLabel(), p.lb, p.opts.CheckInterval, p.opts.CheckTimeout, p.opts.CheckFall, p.opts.CheckRise,
			extra, dnsLabel, p.dnsMode, p.opts.DNSTimeout, p.opts.DNSTTL, p.ipPrefer)
	} else {
		log.Printf("backend check started: targets=[%s] lb=%s interval=%s timeout=%s fall=%d rise=%d%s",
			p.addrsLabel(), p.lb, p.opts.CheckInterval, p.opts.CheckTimeout, p.opts.CheckFall, p.opts.CheckRise, extra)
	}
	for _, node := range p.nodes {
		node := node
		p.wg.Add(1)
		go func() {
			defer p.wg.Done()
			p.probeNode(ctx, node)
		}()
	}
	p.mu.Unlock()
}

// Stop 递减引用计数,归零时取消所有在途探活/DNS 请求并持锁等待后台协程退出(防止并发 Start/Stop 复用 WaitGroup)。
func (p *backendPool) Stop() {
	if !p.needsLifecycle() {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.refs <= 0 {
		return
	}
	p.refs--
	if p.refs > 0 {
		return
	}
	if p.cancel != nil {
		p.cancel()
		p.cancel = nil
	}
	p.wg.Wait()
}

func (p *backendPool) lookupIPs(parent context.Context, host string) ([]netip.Addr, error) {
	lookupNet := p.ipPrefer.lookupNetwork()
	runOne := func(ctx context.Context, res *net.Resolver) ([]netip.Addr, error) {
		raw, err := res.LookupNetIP(ctx, lookupNet, host)
		if err != nil {
			return nil, err
		}
		out := make([]netip.Addr, 0, len(raw))
		for _, ip := range raw {
			ip = ip.WithZone("").Unmap()
			if !ip.IsValid() || slices.Contains(out, ip) {
				continue
			}
			if (p.ipPrefer == ipPreferV4Only && !ip.Is4()) || (p.ipPrefer == ipPreferV6Only && !ip.Is6()) {
				continue
			}
			out = append(out, ip)
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("dns lookup %s (%s): no valid IP returned", host, lookupNet)
		}
		return out, nil
	}

	if p.customRes != nil {
		ctx, cancel := context.WithTimeout(parent, p.opts.DNSTimeout)
		defer cancel()
		return runOne(ctx, p.customRes)
	}
	if len(p.resolvers) <= 1 {
		ctx, cancel := context.WithTimeout(parent, p.opts.DNSTimeout)
		defer cancel()
		if len(p.resolvers) == 0 {
			return runOne(ctx, net.DefaultResolver)
		}
		return runOne(ctx, p.resolvers[0])
	}

	// 多自定义 DNS 服务器并行解析:
	//   - merge(默认): 等待全部 DNS 返回(或达到 DNSTimeout)后合并去重全部有效 IP, 部分 DNS 超时/失败时仍返回已收到的有效 IP;
	//   - fastest: 首个返回有效 IP 的结果立即采用并取消其余在途请求。
	ctx, cancel := context.WithTimeout(parent, p.opts.DNSTimeout)
	defer cancel()

	type dnsResult struct {
		idx int
		ips []netip.Addr
		err error
	}
	resCh := make(chan dnsResult, len(p.resolvers))
	for i, res := range p.resolvers {
		i, res := i, res
		go func() {
			ips, err := runOne(ctx, res)
			resCh <- dnsResult{idx: i, ips: ips, err: err}
		}()
	}

	var (
		merged   []netip.Addr
		gotFirst bool
		lastErr  error
	)
	for i := 0; i < len(p.resolvers); i++ {
		select {
		case r := <-resCh:
			if r.err == nil && len(r.ips) > 0 {
				if !gotFirst {
					gotFirst = true
					p.dnsIdx.Store(uint32(r.idx))
				}
				if p.dnsMode == dnsModeFastest {
					cancel()
					return r.ips, nil
				}
				for _, ip := range r.ips {
					if !slices.Contains(merged, ip) {
						merged = append(merged, ip)
					}
				}
				continue
			}
			if r.err != nil {
				lastErr = r.err
			}
		case <-ctx.Done():
			if parent.Err() != nil {
				return nil, parent.Err()
			}
			if len(merged) > 0 {
				return merged, nil
			}
			if lastErr == nil {
				lastErr = ctx.Err()
			}
			return nil, lastErr
		}
	}
	if len(merged) > 0 {
		return merged, nil
	}
	if lastErr == nil {
		lastErr = ctx.Err()
	}
	return nil, lastErr
}

// fallbackResolver 返回前台无可用缓存 IP 回落直连时传给 Go net.Dialer 的解析器:
// 未配置自定义 -dns 时返回 nil(走 Go 默认系统 DNS); 配置了自定义 -dns 时使用最近成功/首个解析器。
func (p *backendPool) fallbackResolver() *net.Resolver {
	if p.customRes != nil {
		return p.customRes
	}
	if len(p.resolvers) == 0 {
		return nil
	}
	return p.resolvers[int(p.dnsIdx.Load())%len(p.resolvers)]
}

func (p *backendPool) probeTCP(parent context.Context, target string) error {
	ctx, cancel := context.WithTimeout(parent, p.opts.CheckTimeout)
	defer cancel()
	d := &net.Dialer{Timeout: p.opts.CheckTimeout}
	network := "tcp"
	if p.bind != nil {
		var err error
		network, err = p.bind.configureDialer(d, target)
		if err != nil {
			return err
		}
	}
	conn, err := d.DialContext(ctx, network, target)
	if err != nil {
		return err
	}
	if p.opts.CheckRST {
		if tc, ok := conn.(*net.TCPConn); ok {
			_ = tc.SetLinger(0)
		}
	}
	_ = conn.Close()
	return nil
}

var icmpProbeSeq atomic.Uint32

func icmpChecksum(b []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func (p *backendPool) probeICMP(parent context.Context, ip netip.Addr) error {
	ip = ip.WithZone("").Unmap()
	if !ip.IsValid() {
		return fmt.Errorf("icmp probe: invalid IP")
	}
	ctx, cancel := context.WithTimeout(parent, p.opts.CheckTimeout)
	defer cancel()
	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(p.opts.CheckTimeout)
	}

	conn, isRaw, err := dialICMPConn(ctx, p.bind, ip)
	if err != nil {
		return err
	}
	defer conn.Close()

	if err := conn.SetDeadline(dl); err != nil {
		return err
	}
	stopCancel := context.AfterFunc(ctx, func() {
		_ = conn.SetDeadline(time.Unix(1, 0))
	})
	defer stopCancel()

	id := uint16(rand.Uint32())
	seq := uint16(icmpProbeSeq.Add(1))
	token := rand.Uint64()

	var req [16]byte
	wantType := byte(0) // ICMPv4 Echo Reply
	if ip.Is4() {
		req[0] = 8 // ICMPv4 Echo Request
	} else {
		req[0] = 128 // ICMPv6 Echo Request
		wantType = 129
	}
	binary.BigEndian.PutUint16(req[4:6], id)
	binary.BigEndian.PutUint16(req[6:8], seq)
	binary.BigEndian.PutUint64(req[8:16], token)
	if ip.Is4() {
		binary.BigEndian.PutUint16(req[2:4], icmpChecksum(req[:]))
	}

	if _, err := conn.Write(req[:]); err != nil {
		return err
	}

	var buf [256]byte
	for {
		n, err := conn.Read(buf[:])
		if err != nil {
			return err
		}
		msg := buf[:n]
		if isRaw && ip.Is4() {
			if n < 20 || buf[0]>>4 != 4 {
				continue
			}
			ihl := int(buf[0]&0x0f) * 4
			if ihl < 20 || n < ihl {
				continue
			}
			msg = buf[ihl:n]
		}
		if len(msg) != len(req) {
			continue
		}
		if msg[0] != wantType || msg[1] != 0 {
			continue
		}
		if isRaw && binary.BigEndian.Uint16(msg[4:6]) != id {
			continue
		}
		if binary.BigEndian.Uint16(msg[6:8]) != seq {
			continue
		}
		if binary.BigEndian.Uint64(msg[8:16]) != token {
			continue
		}
		return nil
	}
}

func (p *backendPool) probeNode(ctx context.Context, node *backendNode) {
	if !node.isDomain {
		p.probeDirectNode(ctx, node)
		return
	}
	p.probeDomainNode(ctx, node)
}

func (p *backendPool) probeDirectNode(ctx context.Context, node *backendNode) {
	failCount := 0
	okCount := 0

	var fixedIP netip.Addr
	if !node.isIPv6CIDR {
		if ip, err := netip.ParseAddr(node.host); err == nil {
			fixedIP = ip.WithZone("").Unmap()
		}
	}

	nextProbeTarget := func() string {
		if node.isIPv6CIDR {
			addr, _ := node.formatWithIP(node.pickIPv6())
			return addr
		}
		if node.portLo == node.portHi {
			return node.rawAddr
		}
		_, portStr := node.pickPort()
		return net.JoinHostPort(node.host, portStr)
	}

	probeOnce := func() {
		var (
			target string
			err    error
		)
		if p.checkMode == checkModeICMP {
			ip := fixedIP
			if node.isIPv6CIDR {
				ip = node.pickIPv6()
			}
			target = ip.String()
			err = p.probeICMP(ctx, ip)
		} else {
			target = nextProbeTarget()
			err = p.probeTCP(ctx, target)
		}
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			failCount = 0
			if !node.up.Load() {
				okCount++
				if okCount >= p.opts.CheckRise {
					node.up.Store(true)
					okCount = 0
					log.Printf("backend check UP: %s (after %d consecutive successes)", node.rawAddr, p.opts.CheckRise)
				} else {
					debugf("backend check %s (%s) ok (%d/%d to UP)", node.rawAddr, target, okCount, p.opts.CheckRise)
				}
			}
			return
		}
		okCount = 0
		if node.up.Load() {
			failCount++
			if failCount >= p.opts.CheckFall {
				node.up.Store(false)
				failCount = 0
				log.Printf("backend check DOWN: %s (target=%s, after %d consecutive failures, err: %v)", node.rawAddr, target, p.opts.CheckFall, err)
			} else {
				debugf("backend check %s (%s) fail (%d/%d to DOWN): %v", node.rawAddr, target, failCount, p.opts.CheckFall, err)
			}
		}
	}

	probeOnce()
	ticker := time.NewTicker(p.opts.CheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			probeOnce()
		}
	}
}

func (p *backendPool) probeDomainNode(ctx context.Context, node *backendNode) {
	var (
		cachedIPs   []netip.Addr
		lastUpIPs   []netip.Addr
		resolvedAt  time.Time
		prevPrimary netip.Addr
		failCount   int
		okCount     int
	)

	publishUp := func(upIPs []netip.Addr) {
		ordered := orderResolvedIPs(upIPs, p.ipPrefer, prevPrimary)
		rt := &resolvedTarget{ips: ordered}
		if node.portLo == node.portHi {
			rt.addrs = make([]string, len(ordered))
			for i, ip := range ordered {
				rt.addrs[i] = net.JoinHostPort(ip.String(), node.portStr)
			}
		}
		prev := prevPrimary
		prevPrimary = ordered[0]
		lastUpIPs = ordered
		node.resolved.Store(rt)
		if !prev.IsValid() {
			log.Printf("backend dns resolved: %s -> %s (up=%d)", node.rawAddr, prevPrimary, len(ordered))
		} else if prev != prevPrimary {
			log.Printf("backend dns updated: %s -> %s (was %s, up=%d)", node.rawAddr, prevPrimary, prev, len(ordered))
		}
	}

	markSuccess := func() {
		failCount = 0
		if !node.up.Load() {
			okCount++
			if okCount >= p.opts.CheckRise {
				node.up.Store(true)
				okCount = 0
				log.Printf("backend check UP: %s (ip=%s, after %d consecutive successes)",
					node.rawAddr, prevPrimary, p.opts.CheckRise)
			} else {
				debugf("backend check %s (ip=%s) ok (%d/%d to UP)",
					node.rawAddr, prevPrimary, okCount, p.opts.CheckRise)
			}
		}
	}

	markFailure := func(err error) {
		okCount = 0
		if node.up.Load() {
			failCount++
			if failCount >= p.opts.CheckFall {
				node.up.Store(false)
				failCount = 0
				lastUpIPs = nil
				node.resolved.Store(nil)
				if prevPrimary.IsValid() {
					log.Printf("backend check DOWN: %s (ip=%s, after %d consecutive failures, err: %v)",
						node.rawAddr, prevPrimary, p.opts.CheckFall, err)
				} else {
					log.Printf("backend check DOWN: %s (after %d consecutive failures, err: %v)",
						node.rawAddr, p.opts.CheckFall, err)
				}
			} else {
				debugf("backend check %s fail (%d/%d to DOWN): %v", node.rawAddr, failCount, p.opts.CheckFall, err)
			}
		} else {
			lastUpIPs = nil
			node.resolved.Store(nil)
		}
	}

	probeIP := func(ip netip.Addr) error {
		if p.checkMode == checkModeICMP {
			return p.probeICMP(ctx, ip)
		}
		target, _ := node.formatWithIP(ip)
		return p.probeTCP(ctx, target)
	}

	probeAll := func(ips []netip.Addr) ([]netip.Addr, []netip.Addr, error) {
		cands := selectProbeIPs(ips, p.ipPrefer, maxProbeIPsPerDomain)
		if len(cands) == 0 {
			return nil, nil, fmt.Errorf("no candidate IP for %s", node.rawAddr)
		}
		if len(cands) == 1 {
			if err := probeIP(cands[0]); err != nil {
				return nil, cands, err
			}
			return []netip.Addr{cands[0]}, cands, nil
		}
		errs := make([]error, len(cands))
		var wg sync.WaitGroup
		for i, ip := range cands {
			i, ip := i, ip
			wg.Add(1)
			go func() {
				defer wg.Done()
				errs[i] = probeIP(ip)
			}()
		}
		wg.Wait()
		var up []netip.Addr
		var lastErr error
		for i, ip := range cands {
			if errs[i] == nil {
				up = append(up, ip)
			} else {
				lastErr = errs[i]
			}
		}
		return up, cands, lastErr
	}

	// probeOnce 执行一轮完整的 DNS 解析与并发 TCP 探活:
	//   - 成功探活的 IP 按 ip-prefer 排序后原子发布到 node.resolved 供前台无锁使用;
	//   - UP 状态下连续失败达 check-fall 标 DOWN 时(或本就处于 DOWN 状态探活失败时)清空 node.resolved 供前台回落 Go 原生 DNS 拨号;
	//   - countFailure=false 用于建连失败触发的即时刷新, 仅尽快更新可用列表, 不提前消耗 fall 计数。
	probeOnce := func(forceResolve bool, countFailure bool) {
		now := time.Now()
		cacheExpired := len(cachedIPs) == 0 || p.opts.DNSTTL <= 0 || now.Sub(resolvedAt) >= p.opts.DNSTTL
		didResolve := false

		// 1. 首次解析 / DNS 缓存过期 / 强制刷新时查询 DNS
		if forceResolve || cacheExpired {
			didResolve = true
			ips, err := p.lookupIPs(ctx, node.host)
			if ctx.Err() != nil {
				return
			}
			if err == nil && len(ips) > 0 {
				cachedIPs = ips
				resolvedAt = time.Now()
			} else if len(cachedIPs) == 0 {
				node.resolved.Store(nil)
				if countFailure {
					markFailure(err)
				}
				return
			} else {
				debugf("backend dns refresh %s failed (%v), keeping %d cached IP(s)", node.rawAddr, err, len(cachedIPs))
			}
		}

		// 2. 并发探测当前缓存的全部候选 IP(最多 maxProbeIPsPerDomain 个)
		upIPs, tested, probeErr := probeAll(cachedIPs)
		if ctx.Err() != nil {
			return
		}
		if len(upIPs) > 0 {
			publishUp(upIPs)
			markSuccess()
			return
		}

		// 3. 当前缓存 IP 全部不通且本轮尚未查 DNS: 立即忽略剩余 TTL 重解析并探测新出现的 IP
		if !didResolve {
			debugf("backend check %s all %d cached IP(s) failed (%v), re-resolving DNS immediately", node.rawAddr, len(tested), probeErr)
			ips, dnsErr := p.lookupIPs(ctx, node.host)
			if ctx.Err() != nil {
				return
			}
			if dnsErr == nil && len(ips) > 0 {
				cachedIPs = ips
				resolvedAt = time.Now()
				var fresh []netip.Addr
				for _, ip := range selectProbeIPs(ips, p.ipPrefer, maxProbeIPsPerDomain) {
					if !slices.Contains(tested, ip) {
						fresh = append(fresh, ip)
					}
				}
				if len(fresh) > 0 {
					upIPs, testedFresh, err2 := probeAll(fresh)
					if ctx.Err() != nil {
						return
					}
					tested = append(tested[:len(tested):len(tested)], testedFresh...)
					if len(upIPs) > 0 {
						publishUp(upIPs)
						markSuccess()
						return
					}
					if err2 != nil {
						probeErr = err2
					}
				}
			} else if dnsErr != nil {
				debugf("backend dns re-resolve %s failed: %v", node.rawAddr, dnsErr)
			}
		}

		// 4. DNS 返回新 IP 全部不通时, 复测上一批曾健康且本轮未测过的旧 IP: 仍可达则继续保底, 并置过期以便下轮复查新 IP
		if len(lastUpIPs) > 0 {
			var fallbackOld []netip.Addr
			for _, ip := range lastUpIPs {
				if !slices.Contains(tested, ip) {
					fallbackOld = append(fallbackOld, ip)
				}
			}
			if len(fallbackOld) > 0 {
				upIPs, _, err2 := probeAll(fallbackOld)
				if ctx.Err() != nil {
					return
				}
				if len(upIPs) > 0 {
					resolvedAt = time.Time{}
					publishUp(upIPs)
					markSuccess()
					debugf("backend check %s new IP(s) failed (%v), keeping reachable previous IP %s (up=%d)", node.rawAddr, probeErr, prevPrimary, len(upIPs))
					return
				}
				if err2 != nil {
					probeErr = err2
				}
			}
		}

		// 5. 无可用 IP: UP 状态下保留旧缓存直到连续失败满 check-fall 标 DOWN 时再清空;
		// 若节点已处于 DOWN 状态(例如半恢复后再次失败), 立即清空避免残留失效 IP。
		if countFailure {
			markFailure(probeErr)
		} else if !node.up.Load() {
			okCount = 0
			lastUpIPs = nil
			node.resolved.Store(nil)
		}
	}

	probeOnce(true, true)

	minTriggerGap := min(p.opts.CheckInterval, time.Second)
	var lastTrigger time.Time
	ticker := time.NewTicker(p.opts.CheckInterval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			probeOnce(false, true)
		case <-node.triggerCh:
			if time.Since(lastTrigger) < minTriggerGap {
				continue
			}
			lastTrigger = time.Now()
			probeOnce(true, false)
		}
	}
}

// notifyDialFail 在前台真实建连失败时非阻塞唤醒后台协程尽快重查 DNS 并重探(限频防风暴), 不修改缓存状态。
func (p *backendPool) notifyDialFail(node *backendNode) {
	if p == nil || !p.bgCheck || node == nil || !node.isDomain {
		return
	}
	select {
	case node.triggerCh <- struct{}{}:
	default:
	}
}

// dialTarget 返回本次建连应使用的目标地址与端口(纯只读无锁):
//   - IPv6 CIDR 网段: ipv6-rand=0 每次随机生成后缀, >0 从启动预生成的去重 IP 池中随机挑选;
//   - 直连域名且后台已有探活通过的可用 IP: 返回排在首位的最优 IP;
//   - 其余情况(纯 IP、非直连域名、或暂无后台可用 IP): 返回原始 host:port(含随机端口展开)。
func (p *backendPool) dialTarget(node *backendNode) (string, uint16) {
	if node.isIPv6CIDR {
		return node.formatWithIP(node.pickIPv6())
	}
	if node.isDomain && p.directProbe {
		if rt := node.resolved.Load(); rt != nil && len(rt.ips) > 0 {
			if node.portLo == node.portHi && len(rt.addrs) > 0 {
				return rt.addrs[0], node.portLo
			}
			return node.formatWithIP(rt.ips[0])
		}
	}
	if node.portLo == node.portHi {
		return node.rawAddr, node.portLo
	}
	port, portStr := node.pickPort()
	return net.JoinHostPort(node.host, portStr), port
}

// dialCandidate 拨号单个候选节点(前台纯只读无锁, 与后台探活彻底解耦):
//   - 纯 IP、IPv6 CIDR 或非直连节点: 直接展开地址拨号;
//   - 直连域名且后台已有可用 IP 列表: 按优先顺序逐个尝试, 失败一个自动重试下一个并唤醒后台刷新;
//   - 直连域名暂无可用 IP(冷启动 / 全探活失败 / check-interval=0): 直接交由 Go 原生 net.Dialer 与 DNS 拨号(遵循 v4only/v6only)。
func (p *backendPool) dialCandidate(
	ctx context.Context,
	node *backendNode,
	dialFn func(ctx context.Context, forceNet, addr string, res *net.Resolver) (net.Conn, error),
) (net.Conn, string, uint16, error) {
	if !node.isDomain || !p.directProbe {
		targetAddr, port := p.dialTarget(node)
		conn, err := dialFn(ctx, "", targetAddr, nil)
		if err != nil {
			return nil, targetAddr, port, err
		}
		return conn, targetAddr, port, nil
	}

	if rt := node.resolved.Load(); rt != nil && len(rt.ips) > 0 {
		var (
			lastAddr string
			lastPort uint16
			lastErr  error
			hadFail  bool
		)
		for i, ip := range rt.ips {
			if cerr := ctx.Err(); cerr != nil {
				if lastErr == nil {
					lastErr = cerr
				}
				break
			}
			var targetAddr string
			var port uint16
			if node.portLo == node.portHi && i < len(rt.addrs) {
				targetAddr, port = rt.addrs[i], node.portLo
			} else {
				targetAddr, port = node.formatWithIP(ip)
			}

			ipCtx := ctx
			var ipCancel context.CancelFunc
			if i+1 < len(rt.ips) && p.opts.ConnectTimeout > 0 {
				ipCtx, ipCancel = context.WithTimeout(ctx, p.opts.ConnectTimeout)
			}
			conn, derr := dialFn(ipCtx, "", targetAddr, nil)
			if ipCancel != nil {
				ipCancel()
			}
			if derr == nil {
				if hadFail {
					p.notifyDialFail(node)
				}
				return conn, targetAddr, port, nil
			}
			hadFail = true
			lastAddr, lastPort, lastErr = targetAddr, port, derr
			if i+1 < len(rt.ips) {
				debugf("domain %s ip %s failed (%v), trying next resolved IP", node.rawAddr, targetAddr, derr)
			}
		}
		p.notifyDialFail(node)
		if lastErr == nil {
			lastErr = fmt.Errorf("no resolved IP available for %s", node.rawAddr)
		}
		return nil, lastAddr, lastPort, lastErr
	}

	var targetAddr string
	var port uint16
	if node.portLo == node.portHi {
		targetAddr, port = node.rawAddr, node.portLo
	} else {
		var portStr string
		port, portStr = node.pickPort()
		targetAddr = net.JoinHostPort(node.host, portStr)
	}
	conn, err := dialFn(ctx, p.ipPrefer.dialNetwork(), targetAddr, p.fallbackResolver())
	if err != nil {
		p.notifyDialFail(node)
		return nil, targetAddr, port, err
	}
	return conn, targetAddr, port, nil
}

// appendCandidates 按负载均衡策略将候选节点追加到 dst:
//   - 优先从在线节点中选路(全部 DOWN 时回退到全部节点兜底; check-interval=0 时全部节点恒为在线);
//   - failover: 保持配置顺序;
//   - rr: 在在线节点列表中无锁原子轮询旋转;
//   - random: 在在线节点列表中就地随机打乱(零额外分配)。
func (p *backendPool) appendCandidates(dst []*backendNode) []*backendNode {
	if len(p.nodes) == 1 {
		return append(dst, p.nodes[0])
	}
	base := len(dst)
	for _, n := range p.nodes {
		if n.up.Load() {
			dst = append(dst, n)
		}
	}
	if len(dst) == base {
		dst = append(dst, p.nodes...)
	}
	cands := dst[base:]
	if len(cands) <= 1 {
		return dst
	}
	switch p.lb {
	case LBRoundRobin:
		start := int((p.rrIdx.Add(1) - 1) % uint64(len(cands)))
		if start > 0 {
			reverseNodes(cands[:start])
			reverseNodes(cands[start:])
			reverseNodes(cands)
		}
	case LBRandom:
		for i := len(cands) - 1; i > 0; i-- {
			j := rand.IntN(i + 1)
			cands[i], cands[j] = cands[j], cands[i]
		}
	}
	return dst
}

func reverseNodes(s []*backendNode) {
	for i, j := 0, len(s)-1; i < j; i, j = i+1, j-1 {
		s[i], s[j] = s[j], s[i]
	}
}

// pickTargetAddr 用于非直连中间跳(如 Hops[1+])按 LB 策略选出目标并展开 IPv6 CIDR 与随机端口(域名保持原样不做本地解析)。
func (p *backendPool) pickTargetAddr() string {
	var buf [8]*backendNode
	cands := p.appendCandidates(buf[:0])
	if len(cands) == 0 {
		return ""
	}
	addr, _ := p.dialTarget(cands[0])
	return addr
}

type backendPoolRegistry struct {
	mu    sync.Mutex
	pools map[string]*backendPool
}

func newBackendPoolRegistry() *backendPoolRegistry {
	return &backendPoolRegistry{pools: make(map[string]*backendPool)}
}

func (r *backendPoolRegistry) getOrCreate(addrs []string, opts BackendOpts, bind *parsedBind, directProbe bool, customRes *net.Resolver) (*backendPool, error) {
	p, err := newBackendPool(addrs, opts, bind, directProbe, customRes)
	if err != nil {
		return nil, err
	}
	if r == nil || !p.needsLifecycle() || customRes != nil {
		return p, nil
	}
	k := p.key()
	r.mu.Lock()
	defer r.mu.Unlock()
	if existing, ok := r.pools[k]; ok {
		return existing, nil
	}
	r.pools[k] = p
	return p, nil
}
