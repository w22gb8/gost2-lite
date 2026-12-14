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
	ConnectTimeout time.Duration // 多候选场景下非末尾候选的单次拨号超时(0 表示不单独截断,沿用剩余总超时)
	CheckInterval  time.Duration // 0 表示禁用后台检测,按所有目标一直在线处理
	CheckTimeout  time.Duration
	CheckFall     int
	CheckRise     int
	CheckRST      bool   // true 表示后台 TCP 探活结束时通过 SO_LINGER=0 直接发送 RST 终止
	IPv6Rand      int    // 0 表示每次连接随机生成后缀; >0 表示启动时预生成并去重该数量的 IP
	DNS           string
	DNSTimeout    time.Duration
	DNSTTL        time.Duration
}

var defaultBackendOpts = BackendOpts{
	LB:             "failover",
	ConnectTimeout: defaultConnectTimeout,
	CheckInterval:  defaultCheckInterval,
	CheckTimeout:  defaultCheckTimeout,
	CheckFall:     defaultCheckFall,
	CheckRise:     defaultCheckRise,
	CheckRST:      true,
	IPv6Rand:      0,
	DNSTimeout:    defaultDNSTimeout,
	DNSTTL:        defaultDNSTTL,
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
	if o.DNSTimeout <= 0 {
		return fmt.Errorf("dns-timeout must be > 0 (got %s)", o.DNSTimeout)
	}
	if o.DNSTTL < 0 {
		return fmt.Errorf("dns-ttl must be >= 0 (got %s)", o.DNSTTL)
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
		if _, err := parseTargetSpec(tok); err != nil {
			return nil, err
		}
		if seen[tok] {
			return nil, fmt.Errorf("duplicate address %q", tok)
		}
		seen[tok] = true
		out = append(out, tok)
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

// resolvedTarget 保存域名节点最近一次解析并缓存的 IP(单端口时顺带预格式化 ip:port 消除热路径分配)。
type resolvedTarget struct {
	ip       netip.Addr
	addr     string
	ips      []netip.Addr // check-interval=0 按需解析模式下保留的完整去重 IP 列表(最多 maxProbeIPsPerDomain 个)
	expireAt int64        // UnixNano,仅在 check-interval=0 按需缓存模式下用于判断 TTL 过期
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

	resolveMu sync.Mutex    // 串行化按需 DNS 解析(冷启动或 check-interval=0 过期/失效时)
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
	nodes    []*backendNode
	lb       LBStrategy
	opts     BackendOpts
	bind     *parsedBind

	dnsServers []string
	resolvers  []*net.Resolver
	customRes  *net.Resolver // 单测注入优先

	// directProbe 表示该池由本机直连拨号(Hops[0] 或直连 tcp://);
	// bgCheck 表示需要启动后台 TCP 探活与定时 DNS 解析协程(check-interval > 0 且多节点或含域名)。
	directProbe bool
	bgCheck     bool

	rrIdx atomic.Uint64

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
	fmt.Fprintf(&b, "\x00%d\x00%d\x00%v\x00%v\x00%d\x00%d\x00%d\x00%d\x00%d\x00%v\x00%s\x00%d\x00%d\x00%s\x00%s\x00%d",
		p.lb, p.opts.IPv6Rand, p.directProbe, p.bgCheck,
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

	extra := fmt.Sprintf(" rst=%v", p.opts.CheckRST)
	if p.hasIPv6CIDR() {
		extra += fmt.Sprintf(" ipv6-rand=%d", p.opts.IPv6Rand)
	}
	if p.hasDomain() {
		dnsLabel := "system"
		if len(p.dnsServers) > 0 {
			dnsLabel = strings.Join(p.dnsServers, ",")
		}
		log.Printf("backend check started: targets=[%s] lb=%s interval=%s timeout=%s fall=%d rise=%d%s dns=%s dns-timeout=%s dns-ttl=%s",
			p.addrsLabel(), p.lb, p.opts.CheckInterval, p.opts.CheckTimeout, p.opts.CheckFall, p.opts.CheckRise,
			extra, dnsLabel, p.opts.DNSTimeout, p.opts.DNSTTL)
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

// Stop 递减引用计数,归零时取消所有在途探活/DNS 请求并等待后台协程退出。
func (p *backendPool) Stop() {
	if !p.needsLifecycle() {
		return
	}
	p.mu.Lock()
	if p.refs <= 0 {
		p.mu.Unlock()
		return
	}
	p.refs--
	if p.refs > 0 {
		p.mu.Unlock()
		return
	}
	cancel := p.cancel
	p.cancel = nil
	p.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	p.wg.Wait()
}

func (p *backendPool) lookupIPs(parent context.Context, host string) ([]netip.Addr, error) {
	runOne := func(res *net.Resolver) ([]netip.Addr, error) {
		ctx, cancel := context.WithTimeout(parent, p.opts.DNSTimeout)
		defer cancel()
		raw, err := res.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		out := make([]netip.Addr, 0, len(raw))
		for _, ip := range raw {
			ip = ip.WithZone("").Unmap()
			if !ip.IsValid() || slices.Contains(out, ip) {
				continue
			}
			out = append(out, ip)
		}
		if len(out) == 0 {
			return nil, fmt.Errorf("dns lookup %s: no valid IP returned", host)
		}
		return out, nil
	}

	if p.customRes != nil {
		return runOne(p.customRes)
	}
	if len(p.resolvers) == 0 {
		return runOne(net.DefaultResolver)
	}
	var lastErr error
	for _, res := range p.resolvers {
		if parent.Err() != nil {
			if lastErr == nil {
				lastErr = parent.Err()
			}
			break
		}
		ips, err := runOne(res)
		if err == nil {
			return ips, nil
		}
		lastErr = err
	}
	return nil, lastErr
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
		target := nextProbeTarget()
		err := p.probeTCP(ctx, target)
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
		cachedIPs  []netip.Addr
		resolvedAt time.Time
		activeIP   netip.Addr
		failCount  int
		okCount    int
	)

	setActiveIP := func(ip netip.Addr) {
		prev := activeIP
		activeIP = ip
		rt := &resolvedTarget{ip: ip}
		if node.portLo == node.portHi {
			rt.addr = net.JoinHostPort(ip.String(), node.portStr)
		}
		node.resolved.Store(rt)
		if !prev.IsValid() {
			log.Printf("backend dns resolved: %s -> %s", node.rawAddr, ip)
		} else if prev != ip {
			log.Printf("backend dns updated: %s -> %s (was %s)", node.rawAddr, ip, prev)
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
					node.rawAddr, activeIP, p.opts.CheckRise)
			} else {
				debugf("backend check %s (ip=%s) ok (%d/%d to UP)",
					node.rawAddr, activeIP, okCount, p.opts.CheckRise)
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
				if activeIP.IsValid() {
					log.Printf("backend check DOWN: %s (ip=%s, after %d consecutive failures, err: %v)",
						node.rawAddr, activeIP, p.opts.CheckFall, err)
				} else {
					log.Printf("backend check DOWN: %s (after %d consecutive failures, err: %v)",
						node.rawAddr, p.opts.CheckFall, err)
				}
			} else {
				debugf("backend check %s fail (%d/%d to DOWN): %v", node.rawAddr, failCount, p.opts.CheckFall, err)
			}
		}
	}

	probeIP := func(ip netip.Addr) error {
		target, _ := node.formatWithIP(ip)
		return p.probeTCP(ctx, target)
	}

	probeIPList := func(ips []netip.Addr, skipIP netip.Addr) (netip.Addr, error) {
		var lastErr error
		tried := 0
		for _, ip := range ips {
			if skipIP.IsValid() && ip == skipIP {
				continue
			}
			if tried >= maxProbeIPsPerDomain {
				break
			}
			tried++
			if err := probeIP(ip); err == nil {
				return ip, nil
			} else {
				lastErr = err
			}
			if ctx.Err() != nil {
				return netip.Addr{}, ctx.Err()
			}
		}
		return netip.Addr{}, lastErr
	}

	// probeOnce 执行一轮完整的 DNS 缓存校验 + TCP 探活。
	// countFailure=false 用于建连失败触发的即时 DNS 刷新:仅在发现可用新 IP 时立刻切换,不提前消耗 fall 计数。
	probeOnce := func(forceResolve bool, countFailure bool) {
		now := time.Now()
		cacheExpired := len(cachedIPs) == 0 || p.opts.DNSTTL <= 0 || now.Sub(resolvedAt) >= p.opts.DNSTTL
		didResolve := false

		// 1. 首次解析 / DNS 缓存过期 / 强制刷新时先解析域名
		if forceResolve || cacheExpired || !activeIP.IsValid() {
			didResolve = true
			ips, err := p.lookupIPs(ctx, node.host)
			if ctx.Err() != nil {
				return
			}
			if err == nil && len(ips) > 0 {
				cachedIPs = ips
				resolvedAt = time.Now()
				if activeIP.IsValid() && slices.Contains(cachedIPs, activeIP) {
					if perr := probeIP(activeIP); perr == nil {
						markSuccess()
						return
					} else if ctx.Err() != nil {
						return
					} else {
						if okIP, err2 := probeIPList(cachedIPs, activeIP); okIP.IsValid() {
							setActiveIP(okIP)
							markSuccess()
							return
						} else if ctx.Err() != nil {
							return
						} else if err2 != nil {
							perr = err2
						}
						if countFailure {
							markFailure(perr)
						}
						return
					}
				}
				// 初次解析或 DNS 已切换到新 IP 集合
				if okIP, perr := probeIPList(cachedIPs, netip.Addr{}); okIP.IsValid() {
					setActiveIP(okIP)
					markSuccess()
					return
				} else if ctx.Err() != nil {
					return
				} else {
					if !activeIP.IsValid() || !slices.Contains(cachedIPs, activeIP) {
						setActiveIP(cachedIPs[0])
					}
					if countFailure {
						markFailure(perr)
					}
					return
				}
			}
			if !activeIP.IsValid() {
				if countFailure {
					markFailure(err)
				}
				return
			}
			debugf("backend dns refresh %s failed (%v), keeping cached ip %s", node.rawAddr, err, activeIP)
		}

		// 2. DNS 缓存在有效期内:直接探测当前缓存的 activeIP
		probeErr := probeIP(activeIP)
		if ctx.Err() != nil {
			return
		}
		if probeErr == nil {
			markSuccess()
			return
		}

		// 3. 当前缓存 IP 探测不通:立即忽略剩余 TTL 重新解析 DNS 并验证新 IP
		if !didResolve {
			debugf("backend check %s (ip=%s) failed (%v), re-resolving DNS immediately", node.rawAddr, activeIP, probeErr)
			ips, dnsErr := p.lookupIPs(ctx, node.host)
			if ctx.Err() != nil {
				return
			}
			if dnsErr == nil && len(ips) > 0 {
				cachedIPs = ips
				resolvedAt = time.Now()
				if okIP, err2 := probeIPList(cachedIPs, activeIP); okIP.IsValid() {
					setActiveIP(okIP)
					markSuccess()
					return
				} else if ctx.Err() != nil {
					return
				} else if err2 != nil {
					probeErr = err2
				}
				if !slices.Contains(cachedIPs, activeIP) {
					setActiveIP(cachedIPs[0])
				}
			} else if dnsErr != nil {
				debugf("backend dns re-resolve %s failed: %v", node.rawAddr, dnsErr)
			}
		}
		if countFailure {
			markFailure(probeErr)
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

// notifyDialFail 在真实建连失败时通知域名节点刷新 DNS:
//   - 后台检测启用时: 非阻塞唤醒后台协程立即重解析(限频防风暴);
//   - 后台检测禁用(check-interval=0)时: 立即清空按需 DNS 缓存,使下一次建连/重试立刻重新解析。
func (p *backendPool) notifyDialFail(node *backendNode) {
	if p == nil || !p.directProbe || node == nil || !node.isDomain {
		return
	}
	if !p.bgCheck {
		node.resolved.Store(nil)
		return
	}
	select {
	case node.triggerCh <- struct{}{}:
	default:
	}
}

func (p *backendPool) resolveDomainOnDemand(ctx context.Context, node *backendNode) (*resolvedTarget, bool, error) {
	if rt := node.resolved.Load(); rt != nil && rt.ip.IsValid() {
		if p.bgCheck || (p.opts.DNSTTL > 0 && time.Now().UnixNano() < rt.expireAt) {
			return rt, true, nil
		}
	}
	node.resolveMu.Lock()
	defer node.resolveMu.Unlock()
	if rt := node.resolved.Load(); rt != nil && rt.ip.IsValid() {
		if p.bgCheck || (p.opts.DNSTTL > 0 && time.Now().UnixNano() < rt.expireAt) {
			return rt, true, nil
		}
	}
	ips, err := p.lookupIPs(ctx, node.host)
	if err != nil {
		return nil, false, err
	}
	if len(ips) > maxProbeIPsPerDomain {
		ips = ips[:maxProbeIPsPerDomain]
	}
	rt := &resolvedTarget{ip: ips[0], ips: ips}
	if node.portLo == node.portHi {
		rt.addr = net.JoinHostPort(ips[0].String(), node.portStr)
	}
	if !p.bgCheck && p.opts.DNSTTL > 0 {
		rt.expireAt = time.Now().Add(p.opts.DNSTTL).UnixNano()
	}
	node.resolved.Store(rt)
	return rt, false, nil
}

// promoteResolvedIP 在 check-interval=0 多 IP 回退成功连上备选 IP 时,将其无竞态地提升为缓存首选 IP。
func (p *backendPool) promoteResolvedIP(node *backendNode, rt *resolvedTarget, goodIP netip.Addr) {
	if p.bgCheck || rt == nil || !goodIP.IsValid() || rt.ip == goodIP {
		return
	}
	node.resolveMu.Lock()
	defer node.resolveMu.Unlock()
	if node.resolved.Load() != rt {
		return
	}
	ips := make([]netip.Addr, 0, max(len(rt.ips), 1))
	ips = append(ips, goodIP)
	for _, ip := range rt.ips {
		if ip != goodIP {
			ips = append(ips, ip)
		}
	}
	updated := &resolvedTarget{
		ip:       goodIP,
		ips:      ips,
		expireAt: rt.expireAt,
	}
	if node.portLo == node.portHi {
		updated.addr = net.JoinHostPort(goodIP.String(), node.portStr)
	}
	node.resolved.Store(updated)
}

// invalidateResolved 仅在缓存指针仍等于 rt 时清空按需 DNS 缓存,避免误删并发协程刚写回的新结果。
func (p *backendPool) invalidateResolved(node *backendNode, rt *resolvedTarget) {
	if p.bgCheck || rt == nil {
		return
	}
	node.resolveMu.Lock()
	if node.resolved.Load() == rt {
		node.resolved.Store(nil)
	}
	node.resolveMu.Unlock()
}

// useNativeDomainDial 判断直连域名是否应绕过本地按需解析、直接交由 Go 原生 net.Dialer 处理:
// 仅在禁用后台探活(check-interval=0)、禁用 DNS 缓存(dns-ttl=0)且使用系统默认解析器时生效，
// 保留 RFC 6555 Happy Eyeballs 300ms 并发竞速并免去 resolveMu 锁串行化。
func (p *backendPool) useNativeDomainDial() bool {
	return !p.bgCheck && p.opts.DNSTTL == 0 && len(p.resolvers) == 0 && p.customRes == nil
}

// dialTarget 返回本次建连实际使用的 concrete target(ip:port 或域名:port)与实际端口号:
//   - IPv6 CIDR 网段: ipv6-rand=0 每次随机生成后缀, >0 从启动预生成的去重 IP 池中随机挑选;
//   - 端口范围: 在 [portLo, portHi] 内随机选择一个端口;
//   - 直连域名: 优先无锁读取后台探活验证通过的 IP(check-interval=0 且 dns-ttl>0 或自定义 DNS 时走按需解析;
//     check-interval=0 且 dns-ttl=0 且系统默认 DNS 时保留原始域名交由 Go 原生 net.Dialer);
//   - 非直连域名(Hops[1+] 或经 -F 链的 tcp://): 保留原始域名不做本地解析,仅展开随机端口。
func (p *backendPool) dialTarget(ctx context.Context, node *backendNode) (string, uint16, error) {
	if node.isIPv6CIDR {
		addr, port := node.formatWithIP(node.pickIPv6())
		return addr, port, nil
	}
	if node.isDomain && p.directProbe && !p.useNativeDomainDial() {
		rt, _, err := p.resolveDomainOnDemand(ctx, node)
		if err != nil {
			return "", 0, err
		}
		if node.portLo == node.portHi {
			return rt.addr, node.portLo, nil
		}
		addr, port := node.formatWithIP(rt.ip)
		return addr, port, nil
	}
	if node.portLo == node.portHi {
		return node.rawAddr, node.portLo, nil
	}
	port, portStr := node.pickPort()
	return net.JoinHostPort(node.host, portStr), port, nil
}

// dialCandidate 拨号单个候选节点:
//   - 启用后台探活(check-interval>0)、纯 IP、IPv6 CIDR、非直连节点或走 Go 原生域名拨号: 直接展开单目标拨号;
//   - 禁用后台探活(check-interval=0)且启用了 DNS 缓存或自定义 DNS 的直连域名: 保留解析出的全部 IP 依次回退,
//     连通后提升为缓存首选 IP,若缓存内全部 IP 均失败则清空缓存并立即重解析一次尝试新 IP。
func (p *backendPool) dialCandidate(
	ctx context.Context,
	node *backendNode,
	dialFn func(ctx context.Context, addr string, port uint16) (net.Conn, error),
) (net.Conn, string, uint16, error) {
	if !node.isDomain || !p.directProbe || p.bgCheck || p.useNativeDomainDial() {
		targetAddr, port, err := p.dialTarget(ctx, node)
		if err != nil {
			p.notifyDialFail(node)
			return nil, "", 0, err
		}
		conn, err := dialFn(ctx, targetAddr, port)
		if err != nil {
			p.notifyDialFail(node)
			return nil, targetAddr, port, err
		}
		return conn, targetAddr, port, nil
	}

	var (
		triedIPs   [maxProbeIPsPerDomain * 2]netip.Addr
		triedCount int
		lastAddr   string
		lastPort   uint16
		lastErr    error
	)
	alreadyTried := func(ip netip.Addr) bool {
		for k := 0; k < triedCount; k++ {
			if triedIPs[k] == ip {
				return true
			}
		}
		return false
	}

	for pass := 0; pass < 2; pass++ {
		if cerr := ctx.Err(); cerr != nil {
			if lastErr == nil {
				lastErr = cerr
			}
			break
		}
		rt, fromCache, err := p.resolveDomainOnDemand(ctx, node)
		if err != nil {
			lastErr = err
			break
		}
		ips := rt.ips
		if len(ips) == 0 && rt.ip.IsValid() {
			ips = []netip.Addr{rt.ip}
		}
		for j, ip := range ips {
			if alreadyTried(ip) {
				continue
			}
			if cerr := ctx.Err(); cerr != nil {
				if lastErr == nil {
					lastErr = cerr
				}
				break
			}
			if triedCount < len(triedIPs) {
				triedIPs[triedCount] = ip
				triedCount++
			}
			var targetAddr string
			var port uint16
			if j == 0 && ip == rt.ip && node.portLo == node.portHi && rt.addr != "" {
				targetAddr, port = rt.addr, node.portLo
			} else {
				targetAddr, port = node.formatWithIP(ip)
			}

			hasMoreUntried := false
			for k := j + 1; k < len(ips); k++ {
				if !alreadyTried(ips[k]) {
					hasMoreUntried = true
					break
				}
			}
			ipCtx := ctx
			var ipCancel context.CancelFunc
			if (hasMoreUntried || (pass == 0 && fromCache)) && p.opts.ConnectTimeout > 0 {
				ipCtx, ipCancel = context.WithTimeout(ctx, p.opts.ConnectTimeout)
			}
			conn, derr := dialFn(ipCtx, targetAddr, port)
			if ipCancel != nil {
				ipCancel()
			}
			if derr == nil {
				p.promoteResolvedIP(node, rt, ip)
				return conn, targetAddr, port, nil
			}
			lastAddr, lastPort, lastErr = targetAddr, port, derr
			if hasMoreUntried {
				debugf("domain %s ip %s failed (%v), trying next resolved IP", node.rawAddr, targetAddr, derr)
			} else if pass == 0 && fromCache {
				debugf("domain %s cached ip %s failed (%v), re-resolving DNS", node.rawAddr, targetAddr, derr)
			}
		}
		p.invalidateResolved(node, rt)
		if fromCache {
			continue
		}
		break
	}
	return nil, lastAddr, lastPort, lastErr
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
	addr, _, _ := p.dialTarget(context.Background(), cands[0])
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
