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
	"time"

	"github.com/go-gost/go-shadowsocks2/core"
	"github.com/go-gost/go-shadowsocks2/socks"
)

// Chain 是一条代理链: local -> Hops[0] -> Hops[1] -> ... -> target
// 没有 hop 时为 TCP 直连。支持的 hop:socks5、ss、http(CONNECT/转发)、tcp(纯 TCP 转发节点)。
type Chain struct {
	Hops    []*Node
	Retries int
	Timeout time.Duration
	Sock    SockOpts // 作用于链路主动拨出的连接
	Bind    BindOpts // 出口网卡 / 本机源 IP
}

// bindOpts 返回实际生效的出口设置:第一跳节点上的 ?interface= ?laddr= 优先于服务级设置
// (只有第一跳是由本机直接拨号的,其他跳上的该参数无意义,被忽略)。
func (c *Chain) bindOpts() BindOpts {
	b := c.Bind
	if len(c.Hops) > 0 {
		h := c.Hops[0]
		if h.Params.Has("interface") {
			b.Interface = h.Params.Get("interface")
		}
		if h.Params.Has("laddr") {
			b.LAddr = h.Params.Get("laddr")
		}
	}
	return b
}

func NewChain(nodes []string, retries int, defaultFreeBuf bool) (*Chain, error) {
	c := &Chain{Retries: retries, Sock: defaultSockOpts}
	for _, s := range nodes {
		n, err := ParseNode(s, "socks5", defaultFreeBuf)
		if err != nil {
			return nil, err
		}
		switch n.Scheme {
		case "socks5", "ss", "http", "tcp":
		default:
			return nil, fmt.Errorf("%q: %s cannot be used as a forward (-F) node", s, n.Scheme)
		}
		if n.Scheme == "ss" {
			debugf("ss free_buf (forward %s, %s): %v", n.Addr, n.Method, n.FreeBuf)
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
// 返回的连接保留建连截止时间(来自 ctx.Deadline 或 c.Timeout),待上层完成建连回写后由 relay 统一清零。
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

	var err error
	attempts := max(c.Retries, 0) + 1
	for i := 0; i < attempts; i++ {
		if cerr := ctx.Err(); cerr != nil {
			if err == nil {
				err = cerr
			}
			break
		}
		//if time.Until(dl) <= 0 {
		//	if err == nil {
		//		err = context.DeadlineExceeded
		//	}
		//	break
		//}
		var conn net.Conn
		var proxy *Node
		if conn, proxy, err = c.dialOnce(ctx, dl, addr, forward); err == nil {
			return conn, proxy, nil
		}
		debugf("dial %s attempt %d/%d: %v", addr, i+1, attempts, err)
	}
	return nil, nil, err
}

func (c *Chain) dialOnce(ctx context.Context, dl time.Time, addr string, forward bool) (conn net.Conn, proxy *Node, err error) {
	first := addr
	if len(c.Hops) > 0 {
		first = c.Hops[0].Addr
	}
	d := &net.Dialer{KeepAliveConfig: c.Sock.keepAliveConfig()}
	if err = c.bindOpts().configure(d); err != nil {
		return nil, nil, err
	}
	conn, err = d.DialContext(ctx, "tcp", first)
	if err != nil {
		return nil, nil, err
	}
	c.Sock.apply(conn)
	raw := conn
	defer func() {
		if err != nil {
			raw.Close()
		}
	}()
	if err = raw.SetDeadline(dl); err != nil {
		return nil, nil, err
	}

	end := len(c.Hops)
	if forward && c.lastIsForwardProxy() {
		end--
		proxy = c.Hops[end]
	}
	for i := 0; i < end; i++ {
		hop := c.Hops[i]
		next := addr
		if i+1 < len(c.Hops) {
			next = c.Hops[i+1].Addr
		}
		if conn, err = hop.connect(conn, next); err != nil {
			return nil, nil, fmt.Errorf("hop %d (%s): %w", i+1, hop, err)
		}
	}
	return conn, proxy, nil
}

func (n *Node) String() string { return n.Scheme + "://" + n.Addr }

// connect 在已建立到该 hop 的连接 conn 上,让该 hop 去连接 target(失败时由调用方关闭底层连接)。
// 所有返回值都通过 layer() 保留了底层 TCP 的半关闭能力。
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
	socksClientUserPass = [...]byte{5, 2, 0, 2}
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
	return errors.New("half-close not supported")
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
	if err != nil {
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
