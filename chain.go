package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/go-gost/go-shadowsocks2/core"
	"github.com/go-gost/go-shadowsocks2/socks"
)

// Chain 是一条代理链: local -> Hops[0] -> Hops[1] -> ... -> target
// 没有 hop 时为 TCP 直连。支持的 hop:socks5、ss、http(CONNECT/转发)、tcp(纯 TCP 转发节点)。
type Chain struct {
	Hops      []*Node
	Retries   int
	Timeout   time.Duration
	Sock      SockOpts      // 作用于链路主动拨出的连接
	Bind      BindOpts      // 出口网卡 / 本机源 IP
	bindCache *parsedBind   // 启动时预解析并缓存的最终生效出口设置(含第一跳 -F 覆写)
	Blacklist *IPBlacklist         // 目标 IP/网段黑名单(nil 表示未配置,完全走原有连接方式)
	Backend   BackendOpts          // 后端负载均衡、后台 TCP 探活与域名解析缓存配置
	hopPools  []*backendPool       // 与 Hops 一一对应的后端池(仅 Hops[0] 启用直连后台探活/DNS 解析)
	poolReg   *backendPoolRegistry // 跨服务共享相同后端池的注册表
	resolver  *net.Resolver        // 可选自定义解析器(默认 nil 使用 net.DefaultResolver,供单测注入)
}

// bindOpts 返回实际生效的出口设置:第一跳节点上的 ?interface= ?laddr= ?mark= 优先于服务级设置
// (只有第一跳是由本机直接拨号的,其他跳上的该参数无意义,被忽略)。
func (c *Chain) bindOpts() BindOpts {
	b := c.Bind
	if len(c.Hops) > 0 {
		h := c.Hops[0]
		if h.Params.Has("interface") {
			b.Interface = h.Params.Get("interface")
		}
		if h.Params.Has("laddr") {
			b.LAddr = joinParamValues(h.Params["laddr"])
		}
		if h.Params.Has("mark") {
			if m, err := parseMark(h.Params.Get("mark")); err == nil {
				b.Mark = m
			}
		}
	}
	return b
}

// prepareBind 在服务启动时校验并缓存最终生效的出口设置(含第一跳 -F 的 ?interface=/?laddr=/?mark=),
// 避免每次拨号或重试重复解析 laddr 与查询 IPv6 zone 网卡索引。
func (c *Chain) prepareBind() error {
	b := c.bindOpts()
	if err := b.validate(); err != nil {
		return err
	}
	c.bindCache = b.cached
	return nil
}

// preparePools 为代理链各跳初始化后端池:
//   - 第一跳 Hops[0] 由本机直连拨号,在多节点或含域名时启用后台 TCP 探活与 DNS 解析缓存;
//   - 后续跳 Hops[1+] 经上游代理拨号,多节点时仅做被动 LB 选路,不做本机直连探活(避免泄露流量/DNS)。
func (c *Chain) preparePools() ([]*backendPool, error) {
	if len(c.Hops) == 0 {
		c.hopPools = nil
		return nil, nil
	}
	baseOpts := c.Backend.orDefault()
	hopPools := make([]*backendPool, len(c.Hops))
	var activePools []*backendPool
	for i, hop := range c.Hops {
		addrs := hop.Addrs
		if len(addrs) == 0 && hop.Addr != "" {
			addrs = []string{hop.Addr}
		}
		bo, err := baseOpts.applyNodeParams(hop)
		if err != nil {
			return nil, fmt.Errorf("hop %d (%s): %w", i+1, hop, err)
		}
		directProbe := i == 0
		var p *backendPool
		if directProbe {
			p, err = c.poolReg.getOrCreate(addrs, bo, c.bindCache, true, c.resolver)
		} else {
			p, err = newBackendPool(addrs, bo, nil, false, nil)
		}
		if err != nil {
			return nil, fmt.Errorf("hop %d (%s): %w", i+1, hop, err)
		}
		hopPools[i] = p
		if p.needsLifecycle() {
			activePools = append(activePools, p)
		}
	}
	c.hopPools = hopPools
	return activePools, nil
}

func NewChain(nodes []string, retries int) (*Chain, error) {
	c := &Chain{Retries: retries, Sock: defaultSockOpts}
	for _, s := range nodes {
		n, err := ParseNode(s)
		if err != nil {
			return nil, err
		}
		switch n.Scheme {
		case "socks5", "ss", "http", "tcp":
		default:
			return nil, fmt.Errorf("%q: %s cannot be used as a forward (-F) node", s, n.Scheme)
		}
		if n.Params.Has("blacklist") {
			return nil, fmt.Errorf("%q: blacklist is only supported on direct egress (-L without -F) nodes or globally, not on forward (-F) nodes", s)
		}
		if n.Params.Has("laddr") {
			if _, _, err := parseLAddrs(joinParamValues(n.Params["laddr"])); err != nil {
				return nil, fmt.Errorf("%q: %w", s, err)
			}
		}
		for i, a := range n.Addrs {
			ts, err := parseTargetSpec(a)
			if err != nil {
				return nil, fmt.Errorf("%q: forward (-F) node %w", s, err)
			}
			n.Addrs[i] = ts.raw
		}
		if len(n.Addrs) > 0 {
			n.Addr = n.Addrs[0]
		}
		if n.Params.Has("mark") {
			if _, err := parseMark(n.Params.Get("mark")); err != nil {
				return nil, fmt.Errorf("%q: %w", s, err)
			}
		}
		if bo, err := defaultBackendOpts.applyNodeParams(n); err != nil {
			return nil, fmt.Errorf("%q: %w", s, err)
		} else if err := bo.validate(); err != nil {
			return nil, fmt.Errorf("%q: %w", s, err)
		}
		if n.Scheme == "ss" && n.Pad.Enabled {
			debugf("ss2022 ext-pad (forward %s, %s): chunks=%d pad=%d..%d",
				n.Addr, n.Method, n.Pad.PadChunks, n.Pad.MinPad, n.Pad.MaxPad)
		}
		c.Hops = append(c.Hops, n)
	}
	return c, nil
}

// 最后一跳是 http 代理且未指定 mode=connect 时,普通 HTTP 请求走转发(绝对 URI)模式。
func (c *Chain) lastIsForwardProxy() bool {
	if len(c.Hops) == 0 {
		return false
	}
	l := c.Hops[len(c.Hops)-1]
	return l.Scheme == "http" && l.Params.Get("mode") != "connect"
}

// Dial 通过整条链建立到 addr 的隧道。
// 多跳握手期间使用建连截止时间(来自 ctx.Deadline 或 c.Timeout),建连成功后自动清零。
func (c *Chain) Dial(ctx context.Context, addr string) (net.Conn, error) {
	conn, _, err := c.dial(ctx, addr, false)
	return conn, err
}

// DialForward 用于普通 HTTP 请求。若最后一跳是 http 代理(转发模式),
// 则不发送 CONNECT,直接返回到该代理的连接及其节点,由调用方以绝对 URI 形式发送请求。
func (c *Chain) DialForward(ctx context.Context, addr string) (net.Conn, *Node, error) {
	return c.dial(ctx, addr, true)
}

func (c *Chain) dial(ctx context.Context, addr string, forward bool) (net.Conn, *Node, error) {
	//if ctx == nil {
	//	ctx = context.Background()
	//}
	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(c.Timeout)
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, dl)
		defer cancel()
	}

	// 仅无 -F 直连出口时启用 blacklist: 此步对 IP 字面量零 FD 快速拦截,域名则在 dialOnce 的 Dialer.Control 中校验;
	// 存在 -F 转发链时本机不做任何黑名单过滤(不查本地 DNS 也不拦字面量),交由远端出口服务端统一过滤。
	var bl *IPBlacklist
	if len(c.Hops) == 0 && !c.Blacklist.Empty() {
		bl = c.Blacklist
		if err := checkLiteralBlacklist(bl, addr); err != nil {
			return nil, nil, err
		}
	}

	var err error
	attempts := max(c.Retries, 0) + 1
	for i := 0; i < attempts; i++ {
		if cerr := ctx.Err(); cerr != nil {
			if err == nil {
				err = cerr
			}
			break
		}
		var (
			conn        net.Conn
			proxy       *Node
			blockedOnly bool
		)
		if conn, proxy, blockedOnly, err = c.dialOnce(ctx, dl, addr, bl, forward); err == nil {
			return conn, proxy, nil
		}
		debugf("dial %s attempt %d/%d: %v", addr, i+1, attempts, err)
		if blockedOnly {
			break
		}
	}
	return nil, nil, err
}

// dialAttempt 对单个静态转发目标执行单次建连尝试(豁免 blacklist),供直连多后端端口转发按轮次遍历全部候选。
func (c *Chain) dialAttempt(ctx context.Context, forceNet, addr string, res *net.Resolver) (net.Conn, error) {
	pb := c.bindCache
	if pb == nil {
		var err error
		if pb, err = c.bindOpts().resolve(); err != nil {
			return nil, err
		}
	}
	return c.dialRawTargetWithOpts(ctx, pb, forceNet, addr, res, nil, nil)
}

func (c *Chain) dialRawTarget(ctx context.Context, pb *parsedBind, target string, bl *IPBlacklist, allowedTried *atomic.Bool) (net.Conn, error) {
	return c.dialRawTargetWithOpts(ctx, pb, "", target, nil, bl, allowedTried)
}

func (c *Chain) dialRawTargetWithOpts(ctx context.Context, pb *parsedBind, forceNet, target string, res *net.Resolver, bl *IPBlacklist, allowedTried *atomic.Bool) (net.Conn, error) {
	if res == nil {
		res = c.resolver
	}
	d := &net.Dialer{
		KeepAliveConfig: c.Sock.keepAliveConfig(),
		Resolver:        res,
	}
	network, err := pb.configureDialerNetwork(d, forceNet, target)
	if err != nil {
		return nil, err
	}
	if !bl.Empty() {
		wrapBlacklistControl(d, bl, allowedTried)
	}
	conn, err := d.DialContext(ctx, network, target)
	if err != nil {
		return nil, err
	}
	c.Sock.apply(conn)
	return conn, nil
}

func (c *Chain) dialHopPool(ctx context.Context, pb *parsedBind, pool *backendPool) (net.Conn, error) {
	var candBuf [8]*backendNode
	candidates := pool.appendCandidates(candBuf[:0])

	var lastErr error
	for i, node := range candidates {
		if cerr := ctx.Err(); cerr != nil {
			if lastErr == nil {
				lastErr = cerr
			}
			break
		}
		candCtx := ctx
		var candCancel context.CancelFunc
		if i+1 < len(candidates) && pool.opts.ConnectTimeout > 0 {
			candCtx, candCancel = context.WithTimeout(ctx, pool.opts.ConnectTimeout)
		}
		conn, targetAddr, _, err := pool.dialCandidate(candCtx, node, func(ipCtx context.Context, forceNet, addr string, res *net.Resolver) (net.Conn, error) {
			return c.dialRawTargetWithOpts(ipCtx, pb, forceNet, addr, res, nil, nil)
		})
		if candCancel != nil {
			candCancel()
		}
		if err != nil {
			lastErr = err
			if i+1 < len(candidates) {
				debugf("hop1 dial %s (%s) failed (%v), trying next backend %s", node.rawAddr, targetAddr, err, candidates[i+1].rawAddr)
			}
			continue
		}
		if targetAddr != node.rawAddr {
			debugf("hop1 connected %s (%s)", node.rawAddr, targetAddr)
		}
		return conn, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no backend available")
	}
	return nil, lastErr
}

func (c *Chain) dialOnce(ctx context.Context, dl time.Time, addr string, bl *IPBlacklist, forward bool) (conn net.Conn, proxy *Node, blockedOnly bool, err error) {
	pb := c.bindCache
	if pb == nil {
		if pb, err = c.bindOpts().resolve(); err != nil {
			return nil, nil, false, err
		}
	}
	if len(c.Hops) == 0 {
		// 仅直连目标(无 -F 上游跳)时将黑名单挂入 Dialer.Control(包在最外层):
		// 运行期在 connect(2) 前严格按序执行: 黑名单校验 -> SO_BINDTODEVICE -> SO_MARK -> 选择性 Bind,
		// 既保留 Go 原生 Happy Eyeballs 并发竞速与 RFC 6724 排序,又不误拦 -F 跳点地址。
		var allowedTried atomic.Bool
		directBL := !bl.Empty()
		conn, err = c.dialRawTarget(ctx, pb, addr, bl, &allowedTried)
		if err != nil {
			if directBL && errors.Is(err, errBlacklisted) {
				if !allowedTried.Load() {
					return nil, nil, true, err
				}
				// 至少有一个允许 IP 已尝试建连但失败,避免 Go 返回首个黑名单错误导致误判为纯黑名单拒绝
				err = fmt.Errorf("dial %s: all allowed IPs failed (some resolved IPs blocked)", addr)
			}
			return nil, nil, false, err
		}
		return conn, nil, false, nil
	}

	if len(c.hopPools) > 0 && c.hopPools[0] != nil {
		conn, err = c.dialHopPool(ctx, pb, c.hopPools[0])
	} else {
		conn, err = c.dialRawTarget(ctx, pb, c.Hops[0].Addr, nil, nil)
	}
	if err != nil {
		return nil, nil, false, err
	}
	raw := conn
	cur := conn
	defer func() {
		if err != nil {
			raw.Close()
			releaseRead(cur)
		}
	}()
	end := len(c.Hops)
	if forward && c.lastIsForwardProxy() {
		end--
		proxy = c.Hops[end]
	}
	if end > 0 {
		if err = raw.SetDeadline(dl); err != nil {
			return nil, nil, false, err
		}
		for i := 0; i < end; i++ {
			hop := c.Hops[i]
			next := addr
			if i+1 < len(c.Hops) {
				if i+1 < len(c.hopPools) && c.hopPools[i+1] != nil {
					next = c.hopPools[i+1].pickTargetAddr()
				} else {
					next = c.Hops[i+1].Addr
				}
			}
			if conn, err = hop.connect(conn, next); err != nil {
				return nil, nil, false, fmt.Errorf("hop %d (%s): %w", i+1, hop, err)
			}
			cur = conn
		}
		if err = raw.SetDeadline(time.Time{}); err != nil {
			return nil, nil, false, err
		}
	}
	return conn, proxy, false, nil
}

func (n *Node) String() string {
	if len(n.Addrs) > 1 {
		return n.Scheme + "://" + strings.Join(n.Addrs, ",")
	}
	return n.Scheme + "://" + n.Addr
}

// connect 在已建立到该 hop 的连接 conn 上,让该 hop 去连接 target(失败时由调用方关闭底层连接)。
// ss 加密跳通过 layer() 包装为 *halfConn 保留底层 TCP 的半关闭能力;tcp/socks5/http 跳直接返回原连接或 *socksPrefixConn。
func (n *Node) connect(conn net.Conn, target string) (net.Conn, error) {
	switch n.Scheme {
	case "tcp":
		// 纯 TCP 转发节点:该节点自己固定转发到远端,无需握手
		return conn, nil
	case "socks5":
		return n.connectSocks5(conn, target)
	case "http":
		return n.connectHTTP(conn, target)
	case "ss":
		sa := socks.ParseAddr(target)
		if sa == nil {
			return nil, fmt.Errorf("invalid target %q", target)
		}
		// 懒握手:目标地址随第一次读/写一起发出
		c, err := n.ssClient.WrapConn(conn, sa)
		if err != nil {
			return nil, err
		}
		return layer(conn, c), nil
	}
	return nil, fmt.Errorf("unsupported hop %s", n.Scheme)
}

var (
	socksClientNoAuth   = [...]byte{5, 1, 0}
	socksClientUserPass = [...]byte{5, 1, 2}
	errNotIP            = errors.New("not an IP literal")
)

// socksReader 在复用缓冲上做贪婪读，将多次按字段小 Read 合并为单次 Read，同时正确处理 TCP 分包与粘包。
type socksReader struct {
	c    net.Conn
	buf  []byte
	r, w int
}

func (s *socksReader) ensure(n int) error {
	if s.w-s.r >= n {
		return nil
	}
	if s.r > 0 {
		s.w = copy(s.buf, s.buf[s.r:s.w])
		s.r = 0
	}
	for s.w < n {
		nr, err := s.c.Read(s.buf[s.w:])
		s.w += nr
		if err != nil {
			if s.w >= n {
				return nil
			}
			if err == io.EOF && s.w > 0 {
				err = io.ErrUnexpectedEOF
			}
			return err
		}
	}
	return nil
}

// socksPrefixConn 仅在服务端先发协议(如 SSH/SMTP)把首包与 SOCKS5 响应粘在一起时使用。
type socksPrefixConn struct {
	net.Conn
	buf []byte
}

func (c *socksPrefixConn) Read(p []byte) (int, error) {
	if len(c.buf) > 0 {
		n := copy(p, c.buf)
		c.buf = c.buf[n:]
		if len(c.buf) == 0 {
			c.buf = nil
		}
		return n, nil
	}
	return c.Conn.Read(p)
}

func (c *socksPrefixConn) CloseWrite() error {
	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return errors.ErrUnsupported
}

func (c *socksPrefixConn) ReleaseRead() {
	if rr, ok := c.Conn.(readReleaser); ok {
		rr.ReleaseRead()
	}
}

func (c *socksPrefixConn) LargeReadBuf() bool {
	if lr, ok := c.Conn.(largeReadBufer); ok {
		return lr.LargeReadBuf()
	}
	return false
}

// parseIPLiteral 先用廉价检查排除明显的域名:netip.ParseAddr 解析失败时会分配错误对象。
func parseIPLiteral(h string) (netip.Addr, error) {
	if len(h) == 0 {
		return netip.Addr{}, errNotIP
	}
	if strings.IndexByte(h, ':') < 0 { // 不含 ':' 就只可能是 IPv4:必须全是数字和点
		for i := 0; i < len(h); i++ {
			if c := h[i]; (c < '0' || c > '9') && c != '.' {
				return netip.Addr{}, errNotIP
			}
		}
	}
	return netip.ParseAddr(h)
}

// appendSocksAddr 零分配地将 host:port 按 SOCKS5 ATYP 格式追加到 dst。
func appendSocksAddr(dst []byte, target string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("socks5: invalid target address %q", target)
	}
	port, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || port == 0 {
		return nil, fmt.Errorf("socks5: invalid target port %q", target)
	}
	if ip, err := parseIPLiteral(host); err == nil && ip.Zone() == "" {
		ip = ip.Unmap()
		if ip.Is4() {
			a4 := ip.As4()
			dst = append(dst, socks.AtypIPv4, a4[0], a4[1], a4[2], a4[3])
		} else {
			a16 := ip.As16()
			dst = append(dst, socks.AtypIPv6)
			dst = append(dst, a16[:]...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("socks5: invalid domain %q", host)
		}
		dst = append(dst, socks.AtypDomainName, byte(len(host)))
		dst = append(dst, host...)
	}
	return append(dst, byte(port>>8), byte(port)), nil
}

func (n *Node) connectSocks5(conn net.Conn, target string) (net.Conn, error) {
	var err error
	bp := core.GetBuf4K()
	defer core.PutBuf4K(bp)
	sr := socksReader{c: conn, buf: *bp}

	// 1. 认证协商阶段 (VER, NMETHODS, METHODS)
	greeting := socksClientNoAuth[:]
	if n.User != nil {
		greeting = socksClientUserPass[:]
	}
	if _, err = conn.Write(greeting); err != nil {
		return nil, err
	}
	if err = sr.ensure(2); err != nil {
		return nil, err
	}
	if sr.buf[sr.r] != 5 {
		return nil, fmt.Errorf("socks5: invalid version %d", sr.buf[sr.r])
	}
	method := sr.buf[sr.r+1]
	sr.r += 2

	// 2. 用户名密码认证阶段 (RFC 1929)
	if method == 2 {
		if n.User == nil {
			return nil, errors.New("socks5: server requires auth, but no user provided")
		}
		user := n.User.Username()
		pass, _ := n.User.Password()
		if len(user) > 255 || len(pass) > 255 {
			return nil, errors.New("socks5: username or password exceeds 255 bytes")
		}
		sr.r, sr.w = 0, 0
		sr.buf[0] = 1
		sr.buf[1] = byte(len(user))
		pos := 2 + copy(sr.buf[2:], user)
		sr.buf[pos] = byte(len(pass))
		pos++
		pos += copy(sr.buf[pos:], pass)
		if _, err = conn.Write(sr.buf[:pos]); err != nil {
			return nil, err
		}
		if err = sr.ensure(2); err != nil {
			return nil, err
		}
		if sr.buf[sr.r] != 1 {
			return nil, fmt.Errorf("socks5: invalid auth response version %d", sr.buf[sr.r])
		}
		if sr.buf[sr.r+1] != 0 {
			return nil, fmt.Errorf("socks5: auth failed, status %d", sr.buf[sr.r+1])
		}
		sr.r += 2
	} else if method != 0 {
		return nil, fmt.Errorf("socks5: unsupported auth method %d", method)
	}

	// 3. 发起 CONNECT 请求
	sr.r, sr.w = 0, 0
	sr.buf[0], sr.buf[1], sr.buf[2] = 5, 1, 0
	req, err := appendSocksAddr(sr.buf[:3], target)
	if err != nil {
		return nil, err
	}
	if _, err = conn.Write(req); err != nil {
		return nil, err
	}

	// 4. 一次贪婪读接收完整响应(VER, REP, RSV, ATYP, BND.ADDR, BND.PORT)
	if err = sr.ensure(4); err != nil {
		return nil, err
	}
	if sr.buf[sr.r] != 5 {
		return nil, fmt.Errorf("socks5: invalid response version %d", sr.buf[sr.r])
	}
	if sr.buf[sr.r+1] != 0 {
		return nil, fmt.Errorf("socks5: connect failed, REP code %d", sr.buf[sr.r+1])
	}
	var need int
	switch sr.buf[sr.r+3] {
	case socks.AtypIPv4:
		need = 4 + net.IPv4len + 2
	case socks.AtypIPv6:
		need = 4 + net.IPv6len + 2
	case socks.AtypDomainName:
		if err = sr.ensure(5); err != nil {
			return nil, err
		}
		need = 5 + int(sr.buf[sr.r+4]) + 2
	default:
		return nil, fmt.Errorf("socks5: unsupported reply atyp %d", sr.buf[sr.r+3])
	}
	if err = sr.ensure(need); err != nil {
		return nil, fmt.Errorf("socks5: read bound address failed: %w", err)
	}
	sr.r += need

	if sr.r < sr.w {
		extra := make([]byte, sr.w-sr.r)
		copy(extra, sr.buf[sr.r:sr.w])
		return &socksPrefixConn{Conn: conn, buf: extra}, nil
	}
	return conn, nil
}
