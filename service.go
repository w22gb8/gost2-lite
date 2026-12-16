package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-gost/go-shadowsocks2/core"
	"github.com/go-gost/go-shadowsocks2/socks"
	"github.com/go-gost/go-shadowsocks2/utils"
)

type Handler interface {
	Handle(conn net.Conn)
}

// Service 是一个 -L 监听服务。
type Service struct {
	node         *Node
	sock         SockOpts
	handler      Handler
	ln           net.Listener
	pools        []*backendPool
	poolsMu      sync.Mutex
	poolsStarted bool
}

func NewService(n *Node, base *Chain, opts RelayOpts, sock SockOpts) (*Service, error) {
	if len(n.Addrs) > 1 || n.dynamicAddr {
		return nil, fmt.Errorf("%q: listen node (-L) does not support multiple addresses, port ranges, or IPv6 CIDR", n.Raw)
	}
	chain := *base // 每个 -L 可用查询参数覆盖
	if len(base.Hops) > 0 {
		chain.Hops = append([]*Node(nil), base.Hops...)
	}
	chain.Backend = chain.Backend.orDefault()
	if cnt, ok, err := n.paramInt("retries"); err != nil {
		return nil, fmt.Errorf("%q: %w", n.Raw, err)
	} else if ok {
		chain.Retries = cnt
	}
	if d, ok, err := n.paramDuration("timeout"); err != nil {
		return nil, fmt.Errorf("%q: %w", n.Raw, err)
	} else if ok && d > 0 {
		chain.Timeout = d
	}
	if d, ok, err := n.paramDuration("idle"); err != nil {
		return nil, fmt.Errorf("%q: %w", n.Raw, err)
	} else if ok {
		opts.IdleTimeout = d
	}
	if d, ok, err := n.paramDuration("close-up-timeout"); err != nil {
		return nil, fmt.Errorf("%q: %w", n.Raw, err)
	} else if ok {
		opts.CloseUpTimeout = d
	}
	if d, ok, err := n.paramDuration("close-down-timeout"); err != nil {
		return nil, fmt.Errorf("%q: %w", n.Raw, err)
	} else if ok {
		opts.CloseDownTimeout = d
	}
	if b, ok, err := n.paramBool("error-close"); err != nil {
		return nil, fmt.Errorf("%q: %w", n.Raw, err)
	} else if ok {
		opts.ErrorClose = b
	}
	if b, ok, err := n.paramBool("splice"); err != nil {
		return nil, fmt.Errorf("%q: %w", n.Raw, err)
	} else if ok {
		opts.Splice = b
	}
	if d, ok, err := n.paramDuration("first-write-wait"); err != nil {
		return nil, fmt.Errorf("%q: %w", n.Raw, err)
	} else if ok {
		opts.FirstWriteWait = d
	}
	if n.Params.Has("nowait-ports") {
		var ps PortSet
		for _, v := range n.Params["nowait-ports"] {
			if err := ps.Set(v); err != nil {
				return nil, fmt.Errorf("%q: nowait-ports: %w", n.Raw, err)
			}
		}
		opts.NoWaitPorts = ps
	}
	if d, ok, err := n.paramDuration("keepalive-idle"); err != nil {
		return nil, fmt.Errorf("%q: %w", n.Raw, err)
	} else if ok {
		sock.KeepAliveIdle = d
	}
	if d, ok, err := n.paramDuration("keepalive-time"); err != nil {
		return nil, fmt.Errorf("%q: %w", n.Raw, err)
	} else if ok {
		sock.KeepAliveTime = d
	}
	if cnt, ok, err := n.paramInt("keepalive-cnt"); err != nil {
		return nil, fmt.Errorf("%q: %w", n.Raw, err)
	} else if ok {
		sock.KeepAliveCnt = cnt
	}
	if b, ok, err := n.paramBool("tcp-nodelay"); err != nil {
		return nil, fmt.Errorf("%q: %w", n.Raw, err)
	} else if ok {
		sock.NoDelay = b
	}
	if d, ok, err := n.paramDuration("user-timeout"); err != nil {
		return nil, fmt.Errorf("%q: %w", n.Raw, err)
	} else if ok {
		sock.UserTimeout = d
	}
	chain.Sock = sock
	if n.Params.Has("interface") {
		chain.Bind.Interface = n.Params.Get("interface")
	}
	if n.Params.Has("laddr") {
		chain.Bind.LAddr = joinParamValues(n.Params["laddr"])
	}
	if n.Params.Has("mark") {
		m, err := parseMark(n.Params.Get("mark"))
		if err != nil {
			return nil, fmt.Errorf("%q: %w", n.Raw, err)
		}
		chain.Bind.Mark = m
	}
	var tcpBackend BackendOpts
	if n.Scheme == "tcp" {
		bo, err := chain.Backend.applyNodeParams(n)
		if err != nil {
			return nil, fmt.Errorf("%q: %w", n.Raw, err)
		}
		if err := bo.validate(); err != nil {
			return nil, fmt.Errorf("%q: %w", n.Raw, err)
		}
		tcpBackend = bo
		// 存在 -F 跳点时，-L tcp:// 上的后端参数（如 ?lb=rr）仅作用于 tcp 目标池，
		// 不覆写 chain.Backend，避免泄漏污染 -F 跳点并破坏共享池复用。
		if len(chain.Hops) == 0 {
			chain.Backend = bo
		}
	} else {
		if bo, err := chain.Backend.applyNodeParams(n); err != nil {
			return nil, fmt.Errorf("%q: %w", n.Raw, err)
		} else if err := bo.validate(); err != nil {
			return nil, fmt.Errorf("%q: %w", n.Raw, err)
		} else {
			chain.Backend = bo
		}
	}
	if err := chain.prepareBind(); err != nil {
		return nil, fmt.Errorf("%q: %w", n.Raw, err)
	}
	activePools, err := chain.preparePools()
	if err != nil {
		return nil, fmt.Errorf("%q: %w", n.Raw, err)
	}
	if n.Scheme == "tcp" {
		if n.Params.Has("blacklist") {
			return nil, fmt.Errorf("%q: blacklist is not supported on tcp forward (-L tcp://) nodes", n.Raw)
		}
		// tcp:// 端口转发目标由管理员静态配置,豁免全局/路由级 blacklist(仅直连出口动态代理目标启用黑名单)
		chain.Blacklist = nil
	} else if len(chain.Hops) > 0 {
		if n.Params.Has("blacklist") {
			return nil, fmt.Errorf("%q: blacklist is only supported on direct egress (-L without -F) nodes; forward chains delegate filtering to the exit server", n.Raw)
		}
		// 存在 -F 转发链时豁免全局/路由级 blacklist,交由远端出口服务端统一做完整 IP+域名过滤
		chain.Blacklist = nil
	} else if n.Params.Has("blacklist") {
		var paths []string
		for _, v := range n.Params["blacklist"] {
			v = strings.TrimSpace(v)
			if v != "" {
				paths = append(paths, v)
			}
		}
		if len(paths) > 0 {
			bl, err := LoadIPBlacklistFiles(paths...)
			if err != nil {
				return nil, fmt.Errorf("%q: blacklist: %w", n.Raw, err)
			}
			chain.Blacklist = bl
		} else {
			chain.Blacklist = nil
		}
	}
	if !chain.Blacklist.Empty() {
		debugf("blacklist (%s %s): %d ranges", n.Scheme, n.Addr, len(chain.Blacklist.ranges))
	}
	s := &Service{node: n, sock: sock, pools: activePools}
	switch n.Scheme {
	case "socks5":
		s.handler = newSocks5Handler(n, &chain, opts)
	case "ss":
		h, err := newSSHandler(n, &chain, opts)
		if err != nil {
			return nil, err
		}
		s.handler = h
	case "tcp":
		if len(n.Remotes) == 0 {
			return nil, fmt.Errorf("%q: tcp forward needs a remote, e.g. tcp://:8080/host:80", n.Raw)
		}
		remoteAddrs := make([]string, len(n.Remotes))
		for i, r := range n.Remotes {
			remoteAddrs[i] = r.addr
		}
		directProbe := len(chain.Hops) == 0
		var (
			pool *backendPool
			err  error
		)
		if directProbe {
			pool, err = chain.poolReg.getOrCreate(remoteAddrs, tcpBackend, chain.bindCache, true, chain.resolver)
		} else {
			pool, err = newBackendPool(remoteAddrs, tcpBackend, nil, false, nil)
		}
		if err != nil {
			return nil, fmt.Errorf("%q: %w", n.Raw, err)
		}
		if pool.needsLifecycle() {
			s.pools = append(s.pools, pool)
		}
		s.handler = &tcpForwardHandler{pool: pool, chain: &chain, opts: opts}
	case "http":
		s.handler = newHTTPHandler(n, &chain, opts)
	default:
		return nil, fmt.Errorf("unsupported listener %q", n.Scheme)
	}
	return s, nil
}

func (s *Service) Listen() error {
	ln, err := (&net.ListenConfig{KeepAliveConfig: s.sock.keepAliveConfig()}).Listen(context.Background(), "tcp", s.node.Addr)
	if err != nil {
		return err
	}
	s.ln = ln
	s.poolsMu.Lock()
	if !s.poolsStarted {
		s.poolsStarted = true
		for _, p := range s.pools {
			p.Start()
		}
	}
	s.poolsMu.Unlock()
	log.Printf("listening on %s (%s)", ln.Addr(), s.node.Scheme)
	return nil
}

func (s *Service) Run() error {
	if s.ln == nil {
		if err := s.Listen(); err != nil {
			return err
		}
	}
	ln := s.ln
	var delay time.Duration
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return err
			}
			if delay == 0 {
				delay = 5 * time.Millisecond
			} else if delay *= 2; delay > time.Second {
				delay = time.Second
			}
			log.Printf("accept %s: %v (retrying in %v)", s.node.Addr, err, delay)
			time.Sleep(delay)
			continue
		}
		delay = 0
		s.sock.apply(c)
		go s.handler.Handle(c)
	}
}

func (s *Service) Close() {
	if s.ln != nil {
		s.ln.Close()
	}
	s.poolsMu.Lock()
	if s.poolsStarted {
		s.poolsStarted = false
		for _, p := range s.pools {
			p.Stop()
		}
	}
	s.poolsMu.Unlock()
}

// ---------------- socks5 server ----------------

var (
	socksMethodNoAuth         = [...]byte{5, 0}
	socksMethodUserPass       = [...]byte{5, 2}
	socksMethodNoAccept       = [...]byte{5, 0xFF}
	socksAuthOK               = [...]byte{1, 0}
	socksAuthFail             = [...]byte{1, 1}
	socksReplyOK              = [...]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}
	socksReplyNotAllowed      = [...]byte{5, byte(socks.ErrConnectionNotAllowed), 0, 1, 0, 0, 0, 0, 0, 0}
	socksReplyHostUnreach     = [...]byte{5, byte(socks.ErrHostUnreachable), 0, 1, 0, 0, 0, 0, 0, 0}
	socksReplyCmdUnsupported  = [...]byte{5, byte(socks.ErrCommandNotSupported), 0, 1, 0, 0, 0, 0, 0, 0}
	socksReplyAddrUnsupported = [...]byte{5, byte(socks.ErrAddressNotSupported), 0, 1, 0, 0, 0, 0, 0, 0}
)

type socks5Handler struct {
	chain *Chain
	user  []byte
	pass  []byte
	auth  bool
	opts  RelayOpts
}

func newSocks5Handler(n *Node, chain *Chain, opts RelayOpts) *socks5Handler {
	h := &socks5Handler{chain: chain, opts: opts}
	if n.User != nil {
		h.auth = true
		h.user = []byte(n.User.Username())
		pass, _ := n.User.Password()
		h.pass = []byte(pass)
	}
	return h
}

// formatSocksTarget 在栈上格式化目标地址，仅对最终返回的 string 产生 1 次分配。
func formatSocksTarget(atyp byte, raw []byte) (string, uint16) {
	var tmp [264]byte
	var port uint16
	out := tmp[:0]
	switch atyp {
	case socks.AtypIPv4:
		port = binary.BigEndian.Uint16(raw[4:6])
		out = netip.AddrFrom4([4]byte(raw[:4])).AppendTo(out)
		out = append(out, ':')
		out = strconv.AppendUint(out, uint64(port), 10)
	case socks.AtypIPv6:
		port = binary.BigEndian.Uint16(raw[16:18])
		out = append(out, '[')
		out = netip.AddrFrom16([16]byte(raw[:16])).AppendTo(out)
		out = append(out, ']', ':')
		out = strconv.AppendUint(out, uint64(port), 10)
	case socks.AtypDomainName:
		dlen := int(raw[0])
		host := raw[1 : 1+dlen]
		port = binary.BigEndian.Uint16(raw[1+dlen : 3+dlen])
		if len(host) > 0 && host[0] != '[' && bytes.IndexByte(host, ':') >= 0 {
			out = append(out, '[')
			out = append(out, host...)
			out = append(out, ']')
		} else {
			out = append(out, host...)
		}
		out = append(out, ':')
		out = strconv.AppendUint(out, uint64(port), 10)
	}
	return string(out), port
}

func (h *socks5Handler) handshake(conn net.Conn) (target string, port uint16, leftover []byte, err error) {
	bp := core.GetBuf4K()
	defer core.PutBuf4K(bp)
	sr := socksReader{c: conn, buf: *bp}

	// 1. 握手阶段 (VER, NMETHODS, METHODS)
	if err = sr.ensure(2); err != nil {
		return "", 0, nil, err
	}
	if sr.buf[sr.r] != 5 {
		return "", 0, nil, fmt.Errorf("unsupported version %d", sr.buf[sr.r])
	}
	nmethods := int(sr.buf[sr.r+1])
	if err = sr.ensure(2 + nmethods); err != nil {
		return "", 0, nil, err
	}

	want := byte(0)
	if h.auth {
		want = 2
	}
	if bytes.IndexByte(sr.buf[sr.r+2:sr.r+2+nmethods], want) < 0 {
		_, _ = conn.Write(socksMethodNoAccept[:])
		return "", 0, nil, errors.New("no acceptable methods")
	}
	sr.r += 2 + nmethods

	if want == 2 {
		if _, err = conn.Write(socksMethodUserPass[:]); err != nil {
			return "", 0, nil, err
		}
		// 2. 认证阶段 (RFC 1929)
		if err = sr.ensure(2); err != nil {
			return "", 0, nil, err
		}
		if sr.buf[sr.r] != 1 {
			return "", 0, nil, fmt.Errorf("unsupported auth version %d", sr.buf[sr.r])
		}
		ulen := int(sr.buf[sr.r+1])
		if err = sr.ensure(2 + ulen + 1); err != nil {
			return "", 0, nil, err
		}
		plen := int(sr.buf[sr.r+2+ulen])
		total := 2 + ulen + 1 + plen
		if err = sr.ensure(total); err != nil {
			return "", 0, nil, err
		}
		u := sr.buf[sr.r+2 : sr.r+2+ulen]
		p := sr.buf[sr.r+3+ulen : sr.r+total]
		sr.r += total

		if subtle.ConstantTimeCompare(u, h.user)&subtle.ConstantTimeCompare(p, h.pass) != 1 {
			_, _ = conn.Write(socksAuthFail[:])
			return "", 0, nil, errors.New("auth failed")
		}
		if _, err = conn.Write(socksAuthOK[:]); err != nil {
			return "", 0, nil, err
		}
	} else {
		if _, err = conn.Write(socksMethodNoAuth[:]); err != nil {
			return "", 0, nil, err
		}
	}

	// 3. 读取请求头 (VER, CMD, RSV, ATYP) 与目标地址
	if err = sr.ensure(4); err != nil {
		return "", 0, nil, err
	}
	if sr.buf[sr.r] != 5 {
		return "", 0, nil, fmt.Errorf("unsupported request version %d", sr.buf[sr.r])
	}
	if cmd := sr.buf[sr.r+1]; cmd != socks.CmdConnect {
		_, _ = conn.Write(socksReplyCmdUnsupported[:])
		return "", 0, nil, fmt.Errorf("unsupported cmd %d", cmd)
	}

	atyp := sr.buf[sr.r+3]
	var addrLen int
	switch atyp {
	case socks.AtypIPv4:
		addrLen = net.IPv4len + 2
	case socks.AtypIPv6:
		addrLen = net.IPv6len + 2
	case socks.AtypDomainName:
		if err = sr.ensure(5); err != nil {
			return "", 0, nil, err
		}
		dlen := int(sr.buf[sr.r+4])
		if dlen == 0 {
			_, _ = conn.Write(socksReplyAddrUnsupported[:])
			return "", 0, nil, errors.New("empty domain")
		}
		addrLen = 1 + dlen + 2
	default:
		_, _ = conn.Write(socksReplyAddrUnsupported[:])
		return "", 0, nil, fmt.Errorf("unsupported atyp %d", atyp)
	}
	if err = sr.ensure(4 + addrLen); err != nil {
		return "", 0, nil, err
	}
	if atyp == socks.AtypDomainName {
		dlen := int(sr.buf[sr.r+4])
		if !isValidHostBytes(sr.buf[sr.r+5 : sr.r+5+dlen]) {
			_, _ = conn.Write(socksReplyAddrUnsupported[:])
			return "", 0, nil, errors.New("invalid domain")
		}
	}
	target, port = formatSocksTarget(atyp, sr.buf[sr.r+4:sr.r+4+addrLen])
	if port == 0 {
		_, _ = conn.Write(socksReplyAddrUnsupported[:])
		return "", 0, nil, errors.New("invalid port 0")
	}
	sr.r += 4 + addrLen

	if sr.r < sr.w {
		leftover = make([]byte, sr.w-sr.r)
		copy(leftover, sr.buf[sr.r:sr.w])
	}
	return target, port, leftover, nil
}

func (h *socks5Handler) Handle(conn net.Conn) {
	defer conn.Close()
	dl := time.Now().Add(h.chain.Timeout)
	conn.SetDeadline(dl)
	target, port, leftover, err := h.handshake(conn)
	if err != nil {
		debugf("socks5 %s: %v", conn.RemoteAddr(), err)
		return
	}

	ctx, cancel := context.WithDeadline(context.Background(), dl)
	rc, err := h.chain.Dial(ctx, target)
	cancel()
	if err != nil {
		replyDeadline(conn, dl, h.chain.Timeout)
		if errors.Is(err, errBlacklisted) {
			_, _ = conn.Write(socksReplyNotAllowed[:])
		} else {
			_, _ = conn.Write(socksReplyHostUnreach[:])
		}
		debugf("socks5 %s -> %s: %v", conn.RemoteAddr(), target, err)
		return
	}
	conn.SetDeadline(time.Time{})
	if _, err := conn.Write(socksReplyOK[:]); err != nil {
		rc.Close()
		releaseRead(rc)
		return
	}
	if len(leftover) > 0 {
		if _, err := rc.Write(leftover); err != nil {
			rc.Close()
			releaseRead(rc)
			return
		}
	}
	debugf("socks5 %s <-> %s", conn.RemoteAddr(), target)
	relay(conn, rc, h.opts, target, port)
}

const maxProbeDrain = 64 << 10

// drainProbe 在握手校验失败后直接借用共享 4 KiB 池缓冲循环吸收残余数据直到对端关闭或建连超时 dl 到期,
// 避免在固定阈值处提前断开产生探测指纹,也避免 io.Discard 额外借用内置 8 KiB 缓冲。
func drainProbe(conn net.Conn) {
	bp := core.GetBuf4K()
	defer core.PutBuf4K(bp)
	buf := *bp
	for rem := maxProbeDrain; rem > 0; {
		n, err := conn.Read(buf[:min(len(buf), rem)])
		rem -= n
		if err != nil || n == 0 {
			return
		}
	}
}

// ---------------- shadowsocks server ----------------

type ssHandler struct {
	server core.TCPServer
	chain  *Chain
	opts   RelayOpts
}

func newSSHandler(n *Node, chain *Chain, opts RelayOpts) (*ssHandler, error) {
	cfg, err := utils.NewServerConfig(n.Method, n.Password, nil)
	if err != nil {
		return nil, err
	}
	if err := applySSPad(cfg.Cipher, n.Pad); err != nil {
		return nil, err
	}
	if n.Pad.Enabled {
		debugf("ss2022 ext-pad (listen %s, %s): chunks=%d pad=%d..%d",
			n.Addr, n.Method, n.Pad.PadChunks, n.Pad.MinPad, n.Pad.MaxPad)
	}
	srv := core.NewTCPServer(cfg)
	if err := srv.Init(); err != nil {
		return nil, err
	}
	return &ssHandler{server: srv, chain: chain, opts: opts}, nil
}

func (h *ssHandler) Handle(conn net.Conn) {
	defer conn.Close()
	dl := time.Now().Add(h.chain.Timeout)
	conn.SetDeadline(dl)
	sc, err := h.server.WrapConn(conn)
	if err != nil {
		debugf("ss %s: %v", conn.RemoteAddr(), err)
		return
	}
	defer releaseRead(sc)
	tc, ok := sc.(interface{ Target() socks.Addr })
	if !ok {
		return
	}
	target := tc.Target() // 触发握手,读取目标地址
	if target == nil {
		// 握手失败:在剩余 dl 预算内有限度地吞掉数据,避免被主动探测
		debugf("ss %s: bad handshake", conn.RemoteAddr())
		drainProbe(conn)
		return
	}

	var port uint16
	if len(target) >= 2 {
		port = binary.BigEndian.Uint16(target[len(target)-2:])
	}
	if port == 0 {
		debugf("ss %s: invalid port 0", conn.RemoteAddr())
		return
	}
	if target[0] == socks.AtypDomainName {
		dlen := int(target[1])
		if 2+dlen+2 > len(target) || !isValidHostBytes(target[2:2+dlen]) {
			debugf("ss %s: invalid domain", conn.RemoteAddr())
			return
		}
	}

	targetStr := target.String()
	ctx, cancel := context.WithDeadline(context.Background(), dl)
	rc, err := h.chain.Dial(ctx, targetStr)
	cancel()
	if err != nil {
		debugf("ss %s -> %s: %v", conn.RemoteAddr(), targetStr, err)
		return
	}
	debugf("ss %s <-> %s", conn.RemoteAddr(), targetStr)
	relay(layer(conn, sc), rc, h.opts, targetStr, port)
}

// ---------------- tcp port forward ----------------

type tcpForwardHandler struct {
	pool  *backendPool
	chain *Chain
	opts  RelayOpts
}

func (h *tcpForwardHandler) Handle(conn net.Conn) {
	dl := time.Now().Add(h.chain.Timeout)
	ctx, cancel := context.WithDeadline(context.Background(), dl)
	defer cancel()

	// 经 -F 转发链时，外层只按策略选一次目标并把完整建连预算交给 Chain.Dial，
	// 避免 connect-timeout 误截断上游 -F 链，以及 -F 故障时按目标数乘数级重复拨号。
	if len(h.chain.Hops) > 0 {
		var candBuf [8]*backendNode
		candidates := h.pool.appendCandidates(candBuf[:0])
		if len(candidates) == 0 {
			conn.Close()
			debugf("tcp %s -> %s: no target available", conn.RemoteAddr(), h.pool.addrsLabel())
			return
		}
		chosen := candidates[0]
		dialed, chosenPort := h.pool.dialTarget(chosen)
		rc, err := h.chain.Dial(ctx, dialed)
		if err != nil {
			conn.Close()
			debugf("tcp %s -> %s: %v", conn.RemoteAddr(), dialed, err)
			return
		}
		if dialed != chosen.rawAddr {
			debugf("tcp %s <-> %s (%s)", conn.RemoteAddr(), chosen.rawAddr, dialed)
		} else {
			debugf("tcp %s <-> %s", conn.RemoteAddr(), chosen.rawAddr)
		}
		cancel()
		relay(conn, rc, h.opts, dialed, chosenPort)
		return
	}

	attempts := max(h.chain.Retries, 0) + 1
	var (
		rc         net.Conn
		chosen     *backendNode
		chosenPort uint16
		dialed     string
		lastErr    error
	)
	for attempt := 0; attempt < attempts; attempt++ {
		if cerr := ctx.Err(); cerr != nil {
			if lastErr == nil {
				lastErr = cerr
			}
			break
		}
		var candBuf [8]*backendNode
		candidates := h.pool.appendCandidates(candBuf[:0])
		for i, node := range candidates {
			if cerr := ctx.Err(); cerr != nil {
				if lastErr == nil {
					lastErr = cerr
				}
				break
			}
			candCtx := ctx
			var candCancel context.CancelFunc
			if i+1 < len(candidates) && h.pool.opts.ConnectTimeout > 0 {
				candCtx, candCancel = context.WithTimeout(ctx, h.pool.opts.ConnectTimeout)
			}
			c, targetAddr, port, err := h.pool.dialCandidate(candCtx, node, func(ipCtx context.Context, forceNet, addr string, res *net.Resolver) (net.Conn, error) {
				return h.chain.dialAttempt(ipCtx, forceNet, addr, res)
			})
			if candCancel != nil {
				candCancel()
			}
			if err != nil {
				lastErr = err
				if i+1 < len(candidates) {
					debugf("tcp %s -> %s (%s) failed (%v), trying next backend %s", conn.RemoteAddr(), node.rawAddr, targetAddr, err, candidates[i+1].rawAddr)
				}
				continue
			}
			rc = c
			chosen = node
			chosenPort = port
			dialed = targetAddr
			break
		}
		if rc != nil {
			break
		}
	}
	if rc == nil {
		conn.Close()
		debugf("tcp %s -> %s: %v", conn.RemoteAddr(), h.pool.addrsLabel(), lastErr)
		return
	}
	if dialed != chosen.rawAddr {
		debugf("tcp %s <-> %s (%s)", conn.RemoteAddr(), chosen.rawAddr, dialed)
	} else {
		debugf("tcp %s <-> %s", conn.RemoteAddr(), chosen.rawAddr)
	}
	cancel()
	relay(conn, rc, h.opts, dialed, chosenPort)
}
