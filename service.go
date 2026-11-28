package main

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"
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
	node    *Node
	sock    SockOpts
	handler Handler
	ln      net.Listener
}

func NewService(n *Node, base *Chain, opts RelayOpts, sock SockOpts) (*Service, error) {
	chain := *base // 每个 -L 可用查询参数覆盖
	if v := n.Params.Get("retries"); v != "" {
		if cnt, err := strconv.Atoi(v); err == nil {
			chain.Retries = cnt
		}
	}
	if d, ok := n.paramDuration("timeout"); ok && d > 0 {
		chain.Timeout = d
	}
	if d, ok := n.paramDuration("idle"); ok {
		opts.IdleTimeout = d
	}
	if d, ok := n.paramDuration("halfclose"); ok {
		opts.HalfCloseTimeout = d
	}
	if b, ok, err := n.paramBool("splice"); err != nil {
		return nil, fmt.Errorf("%q: %w", n.Raw, err)
	} else if ok {
		opts.Splice = b
	}
	if d, ok := n.paramDuration("first_write_wait"); ok {
		opts.FirstWriteWait = d
	}
	if n.Params.Has("nowait_ports") {
		var ps PortSet
		for _, v := range n.Params["nowait_ports"] {
			if err := ps.Set(v); err != nil {
				return nil, fmt.Errorf("%q: nowait_ports: %w", n.Raw, err)
			}
		}
		opts.NoWaitPorts = ps
	}
	if d, ok := n.paramDuration("keepalive_idle"); ok {
		sock.KeepAliveIdle = d
	}
	if d, ok := n.paramDuration("keepalive_time"); ok {
		sock.KeepAliveTime = d
	}
	if v := n.Params.Get("keepalive_cnt"); v != "" {
		if cnt, err := strconv.Atoi(v); err == nil {
			sock.KeepAliveCnt = cnt
		}
	}
	if b, ok, err := n.paramBool("tcp_nodelay"); err != nil {
		return nil, fmt.Errorf("%q: %w", n.Raw, err)
	} else if ok {
		sock.NoDelay = b
	}
	if d, ok := n.paramDuration("user_timeout"); ok {
		sock.UserTimeout = d
	}
	chain.Sock = sock
	if n.Params.Has("interface") {
		chain.Bind.Interface = n.Params.Get("interface")
	}
	if n.Params.Has("laddr") {
		chain.Bind.LAddr = n.Params.Get("laddr")
	}
	if err := chain.bindOpts().validate(); err != nil {
		return nil, fmt.Errorf("%q: %w", n.Raw, err)
	}
	s := &Service{node: n, sock: sock}
	switch n.Scheme {
	case "socks5":
		s.handler = newSocks5Handler(n, &chain, opts)
	case "ssc":
		// 本地 ss 客户端:接收 SOCKS5,经链(+ 末端 ss 跳)转发到 ss 服务器
		srv := n.Params.Get("server")
		if h, p, err := net.SplitHostPort(srv); err != nil || h == "" || p == "" {
			return nil, fmt.Errorf("%q: bad server %q", n.Raw, srv)
		}
		debugf("ss free_buf (ssc %s -> %s, %s): %v", n.Addr, srv, n.Method, n.FreeBuf)
		hop := &Node{
			Scheme:   "ss",
			Addr:     srv,
			Method:   n.Method,
			Password: n.Password,
			FreeBuf:  n.FreeBuf,
			ssClient: n.ssClient,
		}
		chain.Hops = append(append([]*Node{}, chain.Hops...), hop)
		s.handler = newSocks5Handler(&Node{Addr: n.Addr}, &chain, opts)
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
		s.handler = &tcpForwardHandler{remotes: n.Remotes, chain: &chain, opts: opts}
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
}

// ---------------- socks5 server ----------------

var (
	socksMethodNoAuth         = [...]byte{5, 0}
	socksMethodUserPass       = [...]byte{5, 2}
	socksMethodNoAccept       = [...]byte{5, 0xFF}
	socksAuthOK               = [...]byte{1, 0}
	socksAuthFail             = [...]byte{1, 1}
	socksReplyOK              = [...]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}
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
	target, port = formatSocksTarget(atyp, sr.buf[sr.r+4:sr.r+4+addrLen])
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
		_, _ = conn.Write(socksReplyHostUnreach[:])
		log.Printf("socks5 %s -> %s: %v", conn.RemoteAddr(), target, err)
		return
	}
	if _, err := conn.Write(socksReplyOK[:]); err != nil {
		rc.Close()
		return
	}
	if len(leftover) > 0 {
		if _, err := rc.Write(leftover); err != nil {
			rc.Close()
			return
		}
	}
	debugf("socks5 %s <-> %s", conn.RemoteAddr(), target)
	relay(conn, rc, h.opts, target, port, dl)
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
	if applySSFreeBuf(cfg.Cipher, n.FreeBuf) {
		debugf("ss free_buf (listen %s, %s): %v", n.Addr, n.Method, n.FreeBuf)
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
	tc, ok := sc.(interface{ Target() socks.Addr })
	if !ok {
		return
	}
	target := tc.Target() // 触发握手,读取目标地址
	if target == nil {
		// 握手失败:在剩余 dl 预算内有限度地吞掉数据,避免被主动探测
		debugf("ss %s: bad handshake", conn.RemoteAddr())
		io.Copy(io.Discard, io.LimitReader(conn, 64<<10))
		return
	}

	targetStr := target.String()
	ctx, cancel := context.WithDeadline(context.Background(), dl)
	rc, err := h.chain.Dial(ctx, targetStr)
	cancel()
	if err != nil {
		log.Printf("ss %s -> %s: %v", conn.RemoteAddr(), targetStr, err)
		return
	}
	var port uint16
	if len(target) >= 2 {
		port = binary.BigEndian.Uint16(target[len(target)-2:])
	}
	debugf("ss %s <-> %s", conn.RemoteAddr(), targetStr)
	relay(layer(conn, sc), rc, h.opts, targetStr, port, dl)
}

// ---------------- tcp port forward ----------------

type tcpForwardHandler struct {
	remotes []tcpRemote
	chain   *Chain
	opts    RelayOpts
	idx     atomic.Uint64
}

func (h *tcpForwardHandler) Handle(conn net.Conn) {
	dl := time.Now().Add(h.chain.Timeout)
	remote := h.remotes[(h.idx.Add(1)-1)%uint64(len(h.remotes))]
	ctx, cancel := context.WithDeadline(context.Background(), dl)
	rc, err := h.chain.Dial(ctx, remote.addr)
	cancel()
	if err != nil {
		conn.Close()
		log.Printf("tcp %s -> %s: %v", conn.RemoteAddr(), remote.addr, err)
		return
	}
	debugf("tcp %s <-> %s", conn.RemoteAddr(), remote.addr)
	relay(conn, rc, h.opts, remote.addr, remote.port, dl)
}
