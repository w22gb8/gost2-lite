package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// 本文件直接在 TCP 字节流上解析/生成 HTTP,不使用 net/http。

const maxHead = 16 << 10

var (
	errHeadTooLarge = errors.New("http: header too large")
	errMalformed    = errors.New("http: malformed message")

	httpConnectOK = []byte("HTTP/1.1 200 Connection established\r\n\r\n")
)

type hdr struct{ k, v string }

type httpReq struct {
	method, target, version string
	headers                 []hdr
}

func (r *httpReq) get(k string) string {
	for _, h := range r.headers {
		if strings.EqualFold(h.k, k) {
			return h.v
		}
	}
	return ""
}

func (r *httpReq) hasBody() bool {
	cl := r.get("Content-Length")
	return (cl != "" && cl != "0") || r.get("Transfer-Encoding") != ""
}

// isUpgrade 判断是否是 Upgrade(如 WebSocket)请求。
func (r *httpReq) isUpgrade() bool {
	if r.get("Upgrade") == "" {
		return false
	}
	for _, h := range r.headers {
		if !strings.EqualFold(h.k, "Connection") {
			continue
		}
		for _, t := range strings.Split(h.v, ",") {
			if strings.EqualFold(strings.TrimSpace(t), "upgrade") {
				return true
			}
		}
	}
	return false
}

// flushBuffered 将 bufio.Reader 在解析头部时顺带预读出的后续数据直接写入 dst,
// 之后即可丢弃 br 并直接使用原生 net.Conn。
func flushBuffered(dst io.Writer, br *bufio.Reader) error {
	if n := br.Buffered(); n > 0 {
		buf, _ := br.Peek(n)
		_, err := dst.Write(buf)
		return err
	}
	return nil
}

// readHead 读取起始行和头部,直到空行;parseHeaders 为 false 时仅消费到空行不分配头切片。
func readHead(br *bufio.Reader, parseHeaders bool) (string, []hdr, error) {
	total := 0
	readLine := func() (string, error) {
		l, err := br.ReadSlice('\n')
		if err == bufio.ErrBufferFull {
			// 单行超过 4KB 缓冲时按需拼接(上限 maxHead)
			buf := append([]byte(nil), l...)
			for err == bufio.ErrBufferFull {
				if total+len(buf) > maxHead {
					return "", errHeadTooLarge
				}
				l, err = br.ReadSlice('\n')
				buf = append(buf, l...)
			}
			l = buf
		}
		if err != nil {
			if err == io.EOF && len(l) > 0 {
				return "", io.ErrUnexpectedEOF
			}
			return "", err
		}
		total += len(l)
		if total > maxHead {
			return "", errHeadTooLarge
		}
		l = l[:len(l)-1]
		if len(l) > 0 && l[len(l)-1] == '\r' {
			l = l[:len(l)-1]
		}
		if bytes.IndexByte(l, '\r') >= 0 {
			return "", errMalformed
		}
		return string(l), nil
	}
	first, err := readLine()
	for err == nil && first == "" { // 容忍起始行前的空行
		first, err = readLine()
	}
	if err != nil {
		return "", nil, err
	}
	var hs []hdr
	for {
		l, err := readLine()
		if err != nil {
			return "", nil, err
		}
		if l == "" {
			return first, hs, nil
		}
		if !parseHeaders {
			continue
		}
		if l[0] == ' ' || l[0] == '\t' {
			return "", nil, errMalformed
		}
		k, v, ok := strings.Cut(l, ":")
		if !ok || strings.TrimSpace(k) == "" {
			return "", nil, errMalformed
		}
		hs = append(hs, hdr{strings.TrimSpace(k), strings.TrimSpace(v)})
	}
}

func readRequest(br *bufio.Reader) (*httpReq, error) {
	first, hs, err := readHead(br, true)
	if err != nil {
		return nil, err
	}
	p := strings.Split(first, " ")
	if len(p) != 3 || p[0] == "" || p[1] == "" || !strings.HasPrefix(p[2], "HTTP/") {
		return nil, errMalformed
	}
	return &httpReq{method: p[0], target: p[1], version: p[2], headers: hs}, nil
}

func basicCred(u *url.Userinfo) string {
	p, _ := u.Password()
	return base64.StdEncoding.EncodeToString([]byte(u.Username() + ":" + p))
}

// isValidHost 校验主机名/目标串非空且仅含可见 ASCII 字符 (0x21..0x7e)，防止控制字符、空白或非 ASCII 注入。
func isValidHost(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c <= ' ' || c >= 0x7f {
			return false
		}
	}
	return true
}

func isValidHostBytes(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	for _, c := range b {
		if c <= ' ' || c >= 0x7f {
			return false
		}
	}
	return true
}

// withPort 保证 host:port 形式,缺省端口使用 def,并校验端口范围 1..65535。
func withPort(auth string, def uint16) (string, uint16, error) {
	if auth == "" {
		return "", 0, errMalformed
	}
	if h, p, err := net.SplitHostPort(auth); err == nil {
		if !isValidHost(h) {
			return "", 0, errMalformed
		}
		if p == "" {
			return net.JoinHostPort(h, strconv.Itoa(int(def))), def, nil
		}
		port, err := strconv.ParseUint(p, 10, 16)
		if err != nil || port == 0 {
			return "", 0, errMalformed
		}
		return net.JoinHostPort(h, strconv.Itoa(int(port))), uint16(port), nil
	}
	h := strings.TrimSuffix(strings.TrimPrefix(auth, "["), "]")
	if !isValidHost(h) || (strings.Contains(h, ":") && (!strings.HasPrefix(auth, "[") || !strings.HasSuffix(auth, "]"))) {
		return "", 0, errMalformed
	}
	return net.JoinHostPort(h, strconv.Itoa(int(def))), def, nil
}

func writeResp(w io.Writer, code int, text string, closeConn bool, extra ...string) {
	var b bytes.Buffer
	b.Grow(128)
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", code, text)
	for _, e := range extra {
		b.WriteString(e)
		b.WriteString("\r\n")
	}
	if closeConn {
		b.WriteString("Connection: close\r\n")
	}
	b.WriteString("Content-Length: 0\r\n\r\n")
	_, _ = w.Write(b.Bytes())
}

// ---------------- http 代理服务端 ----------------

// httpHandler 支持:
//   - CONNECT host:port         隧道模式
//   - GET http://host/path ...  普通代理(绝对 URI)
//   - GET /path + Host 头       透明(origin-form)模式
type httpHandler struct {
	chain    *Chain
	authCred []byte
	opts     RelayOpts
}

func newHTTPHandler(n *Node, chain *Chain, opts RelayOpts) *httpHandler {
	h := &httpHandler{chain: chain, opts: opts}
	if n.User != nil {
		h.authCred = []byte(basicCred(n.User))
	}
	return h
}

func (h *httpHandler) authorized(r *httpReq) bool {
	if len(h.authCred) == 0 {
		return true
	}
	scheme, cred, _ := strings.Cut(r.get("Proxy-Authorization"), " ")
	if !strings.EqualFold(scheme, "basic") {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(strings.TrimSpace(cred)), h.authCred) == 1
}

func (h *httpHandler) Handle(conn net.Conn) {
	defer conn.Close()
	dl := time.Now().Add(h.chain.Timeout)
	conn.SetDeadline(dl)
	br := bufio.NewReader(conn)
	const maxAttempts = 4
	for attempt := 0; attempt < maxAttempts; attempt++ {
		req, err := readRequest(br)
		if err != nil {
			if err != io.EOF && !isTimeout(err) {
				debugf("http %s: %v", conn.RemoteAddr(), err)
				writeResp(conn, 400, "Bad Request", true)
			}
			return
		}
		if !h.authorized(req) {
			// 请求带 body 或达到最大认证次数时无法安全复用连接
			closeIt := req.hasBody() || attempt == maxAttempts-1
			writeResp(conn, 407, "Proxy Authentication Required", closeIt,
				`Proxy-Authenticate: Basic realm="gost2"`)
			if closeIt {
				return
			}
			continue
		}
		h.serve(conn, br, req, dl)
		return
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func (h *httpHandler) serve(conn net.Conn, br *bufio.Reader, req *httpReq, dl time.Time) {
	if strings.EqualFold(req.method, "CONNECT") {
		target, port, err := withPort(req.target, 443)
		if err != nil {
			writeResp(conn, 400, "Bad Request", true)
			return
		}
		ctx, cancel := context.WithDeadline(context.Background(), dl)
		rc, err := h.chain.Dial(ctx, target)
		cancel()
		if err != nil {
			debugf("http CONNECT %s -> %s: %v", conn.RemoteAddr(), target, err)
			replyDeadline(conn, dl, h.chain.Timeout)
			if errors.Is(err, errBlacklisted) {
				writeResp(conn, 403, "Forbidden", true)
			} else {
				writeResp(conn, 502, "Bad Gateway", true)
			}
			return
		}
		conn.SetDeadline(time.Time{})
		if _, err := conn.Write(httpConnectOK); err != nil {
			rc.Close()
			releaseRead(rc)
			return
		}
		if err := flushBuffered(rc, br); err != nil {
			rc.Close()
			releaseRead(rc)
			return
		}
		debugf("http CONNECT %s <-> %s", conn.RemoteAddr(), target)
		relay(conn, rc, h.opts, target, port)
		return
	}

	dest, authority, path, err := forwardTarget(req)
	if err != nil || dest == conn.LocalAddr().String() {
		writeResp(conn, 400, "Bad Request", true)
		return
	}
	var (
		rc    net.Conn
		proxy *Node
	)
	ctx, cancel := context.WithDeadline(context.Background(), dl)
	if req.isUpgrade() {
		// Upgrade(如 WebSocket)强制走隧道模式,避免上游普通 HTTP 代理拒绝协议升级
		rc, err = h.chain.Dial(ctx, dest)
	} else {
		rc, proxy, err = h.chain.DialForward(ctx, dest)
	}
	cancel()
	if err != nil {
		debugf("http %s %s -> %s: %v", req.method, req.target, dest, err)
		replyDeadline(conn, dl, h.chain.Timeout)
		if errors.Is(err, errBlacklisted) {
			writeResp(conn, 403, "Forbidden", true)
		} else {
			writeResp(conn, 502, "Bad Gateway", true)
		}
		return
	}
	var extra []byte
	if n := br.Buffered(); n > 0 {
		extra, _ = br.Peek(n)
	}
	head := buildForwardHead(req, authority, path, proxy, extra)
	if _, err := rc.Write(head); err != nil {
		rc.Close()
		releaseRead(rc)
		return
	}
	mode := "tunnel"
	if proxy != nil {
		mode = "via-proxy(forward)"
	}
	debugf("http forward %s %s %s <-> %s [%s]", req.method, req.target, conn.RemoteAddr(), dest, mode)
	// 请求带 Connection: close,后续请求体/响应都按字节流原样转发(head 已写出,不会触发首包等待)
	relay(conn, rc, h.opts, dest, 0)
}

// forwardTarget 解析非 CONNECT 请求的目标:
// 绝对 URI(http://host/path)或透明模式(/path + Host 头)。
func forwardTarget(r *httpReq) (dest, authority, path string, err error) {
	t := r.target
	switch {
	case len(t) >= 7 && strings.EqualFold(t[:7], "http://"):
		rest := t[7:]
		authority, path = rest, "/"
		if i := strings.IndexAny(rest, "/?"); i >= 0 {
			authority, path = rest[:i], rest[i:]
			if path[0] == '?' {
				path = "/" + path
			}
		}
		if at := strings.LastIndexByte(authority, '@'); at >= 0 {
			authority = authority[at+1:]
		}
	case strings.HasPrefix(t, "/"):
		authority, path = r.get("Host"), t
	default:
		return "", "", "", errMalformed
	}
	dest, _, err = withPort(authority, 80)
	return
}

// buildForwardHead 生成转发给上游的请求头,并合并已预读的请求体以便单次 Write 发出。
// proxy != nil 时以绝对 URI 形式发给上游 http 代理(并附带代理认证),否则发 origin-form。
func buildForwardHead(r *httpReq, authority, path string, proxy *Node, extra []byte) []byte {
	var b bytes.Buffer
	b.Grow(256 + len(extra))
	target := path
	if proxy != nil {
		target = "http://" + authority + path
	}
	fmt.Fprintf(&b, "%s %s %s\r\nHost: %s\r\n", r.method, target, r.version, authority)
	up := r.isUpgrade()
	for _, h := range r.headers {
		switch strings.ToLower(h.k) {
		case "host", "proxy-connection", "proxy-authorization", "keep-alive":
			continue
		case "connection":
			if !up {
				continue
			}
		}
		fmt.Fprintf(&b, "%s: %s\r\n", h.k, h.v)
	}
	if proxy != nil && proxy.User != nil {
		fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", basicCred(proxy.User))
	}
	if !up {
		b.WriteString("Connection: close\r\n")
	}
	b.WriteString("\r\n")
	if len(extra) > 0 {
		b.Write(extra)
	}
	return b.Bytes()
}

// ---------------- http 代理客户端(链中的 http 跳) ----------------

// connectHTTP 在 conn 上向 http 代理发送 CONNECT target。
func (n *Node) connectHTTP(conn net.Conn, target string) (net.Conn, error) {
	if !isValidHost(target) {
		return nil, fmt.Errorf("http CONNECT: invalid target %q", target)
	}
	var b bytes.Buffer
	if n.User == nil {
		b.Grow(64 + len(target)*2)
	} else {
		b.Grow(128 + len(target)*2)
	}
	fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
	if n.User != nil {
		fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", basicCred(n.User))
	}
	b.WriteString("Proxy-Connection: keep-alive\r\n\r\n")
	if _, err := conn.Write(b.Bytes()); err != nil {
		return nil, err
	}
	br := bufio.NewReader(conn)
	first, _, err := readHead(br, false)
	if err != nil {
		return nil, err
	}
	f := strings.Fields(first)
	code := 0
	if len(f) >= 2 && strings.HasPrefix(f[0], "HTTP/") {
		code, _ = strconv.Atoi(f[1])
	}
	if code < 200 || code >= 300 {
		return nil, fmt.Errorf("http CONNECT %s failed: %s", target, first)
	}
	if n := br.Buffered(); n > 0 {
		peek, _ := br.Peek(n)
		extra := make([]byte, n)
		copy(extra, peek)
		return &socksPrefixConn{Conn: conn, buf: extra}, nil
	}
	return conn, nil
}
