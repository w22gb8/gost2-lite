package main

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/go-gost/go-shadowsocks2/socks"
)

func writeTempBlacklist(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

// startMockDNS 启动本地 UDP 模拟 DNS 服务器(支持 A 与 AAAA 记录),用于端到端测试原生 net.Dialer + Dialer.Control。
func startMockDNS(t *testing.T, records map[string][]netip.Addr) (*net.Resolver, func() int) {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })

	var queries atomic.Int32
	go func() {
		buf := make([]byte, 512)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			if n < 12 {
				continue
			}
			// 解析 Question 中的 QNAME / QTYPE / QCLASS
			pos := 12
			var labels []string
			valid := true
			for pos < n {
				l := int(buf[pos])
				pos++
				if l == 0 {
					break
				}
				if pos+l > n {
					valid = false
					break
				}
				labels = append(labels, strings.ToLower(string(buf[pos:pos+l])))
				pos += l
			}
			if !valid || pos+4 > n {
				continue
			}
			qtype := binary.BigEndian.Uint16(buf[pos : pos+2])
			qend := pos + 4
			name := strings.Join(labels, ".")
			queries.Add(1)

			ips, exists := records[name]
			var ans []byte
			var anCount uint16
			if exists {
				for _, ip := range ips {
					ip = ip.Unmap()
					if qtype == 1 && ip.Is4() {
						a4 := ip.As4()
						ans = append(ans, 0xC0, 0x0C, 0x00, 0x01, 0x00, 0x01, 0, 0, 0, 60, 0, 4)
						ans = append(ans, a4[:]...)
						anCount++
					} else if qtype == 28 && ip.Is6() {
						a16 := ip.As16()
						ans = append(ans, 0xC0, 0x0C, 0x00, 0x1C, 0x00, 0x01, 0, 0, 0, 60, 0, 16)
						ans = append(ans, a16[:]...)
						anCount++
					}
				}
			}
			resp := make([]byte, 0, qend+len(ans))
			resp = append(resp, buf[0], buf[1]) // ID
			if exists {
				resp = append(resp, 0x81, 0x80) // QR=1 RD=1 RA=1 RCODE=0
			} else {
				resp = append(resp, 0x81, 0x83) // NXDOMAIN
			}
			resp = append(resp, 0, 1) // QDCOUNT=1
			resp = binary.BigEndian.AppendUint16(resp, anCount)
			resp = append(resp, 0, 0, 0, 0) // NSCOUNT=0 ARCOUNT=0
			resp = append(resp, buf[12:qend]...)
			resp = append(resp, ans...)
			_, _ = pc.WriteTo(resp, addr)
		}
	}()

	dnsAddr := pc.LocalAddr().String()
	res := &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "udp", dnsAddr)
		},
	}
	return res, func() int { return int(queries.Load()) }
}

func TestLoadIPBlacklistAndMatch(t *testing.T) {
	p := writeTempBlacklist(t, "bl.txt", "\xef\xbb\xbf"+`
# 注释与空行
127.0.0.0/8 // loopback
10.0.0.1, 10.0.0.2  10.0.0.3 # 连续单 IP 合并
192.168.0.0/24
192.168.1.0/24 # 与前一条相邻, 合并为 192.168.0.0 - 192.168.1.255
::1
fe80::1
fc00::/7 # IPv6 ULA
172.16.0.0/12
`)

	bl, err := LoadIPBlacklist(p)
	if err != nil {
		t.Fatalf("LoadIPBlacklist failed: %v", err)
	}
	if bl.Empty() {
		t.Fatal("expected non-empty blacklist")
	}

	shouldMatch := []string{
		"127.0.0.1",
		"127.255.255.254",
		"::ffff:127.0.0.1",
		"10.0.0.1",
		"10.0.0.2",
		"10.0.0.3",
		"192.168.0.5",
		"192.168.1.255",
		"172.16.0.1",
		"172.31.255.254",
		"::1",
		"fe80::1",
		"fe80::1%eth0",
		"fc00::1234",
		"fdff:ffff::1",
	}
	for _, s := range shouldMatch {
		ip := netip.MustParseAddr(s)
		if !bl.Contains(ip) {
			t.Errorf("expected %s to match blacklist", s)
		}
	}

	shouldAllow := []string{
		"1.1.1.1",
		"8.8.8.8",
		"10.0.0.4",
		"192.168.2.1",
		"172.32.0.1",
		"2606:4700:4700::1111",
		"fe80::2",
	}
	for _, s := range shouldAllow {
		ip := netip.MustParseAddr(s)
		if bl.Contains(ip) {
			t.Errorf("expected %s to be allowed", s)
		}
	}

	badPath := writeTempBlacklist(t, "bad.txt", "127.0.0.1\nnot-an-ip\n")
	if _, err := LoadIPBlacklist(badPath); err == nil || !strings.Contains(err.Error(), ":2:") {
		t.Fatalf("expected line-2 parse error, got: %v", err)
	}
	for _, badTok := range []string{"[fe80::1]", "fe80::1%eth0", "::ffff:192.0.2.1", "::ffff:172.16.0.0/108", "::ffff:192.0.2.0/80"} {
		if _, err := parseBlacklistToken(badTok); err == nil {
			t.Fatalf("parseBlacklistToken(%q) expected error for non-standard IP/CIDR", badTok)
		}
	}
}

func TestBlacklistDirectControlAndHappyEyeballs(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, openPort, _ := net.SplitHostPort(ln.Addr().String())

	// 找一个立即可触发连接拒绝的关闭端口
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, closedPort, _ := net.SplitHostPort(closedLn.Addr().String())
	closedLn.Close()

	res, queryCount := startMockDNS(t, map[string][]netip.Addr{
		"blocked.example":   {netip.MustParseAddr("10.1.2.3")},
		"mixed.example":     {netip.MustParseAddr("10.1.2.3"), netip.MustParseAddr("127.0.0.1")},
		"allowed.example":   {netip.MustParseAddr("127.0.0.1")},
		"dualstack.example": {netip.MustParseAddr("fc00::1"), netip.MustParseAddr("127.0.0.1")},
	})

	// 1. 不包含黑名单配置时直接连接, 零额外逻辑
	noBL := &Chain{
		Timeout:  2 * time.Second,
		Sock:     defaultSockOpts,
		resolver: res,
	}
	c, err := noBL.Dial(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatalf("dial without blacklist failed: %v", err)
	}
	c.Close()
	if q := queryCount(); q != 0 {
		t.Fatalf("literal IP without blacklist queried DNS %d times, want 0", q)
	}

	// 2. 包含黑名单配置: 服务端/直连走 Dialer.Control
	blPath := writeTempBlacklist(t, "bl.txt", "deny 10.0.0.0/8\ndeny 192.168.0.0/16\ndeny fc00::/7\n")
	bl, err := LoadIPBlacklist(blPath)
	if err != nil {
		t.Fatal(err)
	}

	withBL := &Chain{
		Timeout:   2 * time.Second,
		Retries:   2,
		Sock:      defaultSockOpts,
		Blacklist: bl,
		resolver:  res,
	}

	// 2a. 字面量 IP 命中黑名单: 零 DNS 解析、不重试, 直接返回 errBlacklisted
	if _, err := withBL.Dial(context.Background(), "10.2.3.4:80"); !errors.Is(err, errBlacklisted) {
		t.Fatalf("expected errBlacklisted for literal IP, got: %v", err)
	}
	if q := queryCount(); q != 0 {
		t.Fatalf("literal IP unexpectedly queried DNS %d times", q)
	}

	// 2b. 域名全部解析到黑名单 IP: 仅 1 轮解析(不因 Retries=2 重复重试)并返回 errBlacklisted
	qBefore := queryCount()
	if _, err := withBL.Dial(context.Background(), "blocked.example:80"); !errors.Is(err, errBlacklisted) {
		t.Fatalf("expected errBlacklisted for blocked domain, got: %v", err)
	}
	if delta := queryCount() - qBefore; delta > 2 {
		t.Fatalf("blocked domain triggered retries: DNS queries=%d (expected <=2 for single A+AAAA lookup)", delta)
	}

	// 2c. 域名解析到允许 IP: 正常直连成功
	conn, err := withBL.Dial(context.Background(), "allowed.example:"+openPort)
	if err != nil {
		t.Fatalf("allowed domain dial failed: %v", err)
	}
	conn.Close()

	// 2d. 域名同时解析到黑名单 IPv4 和允许 IPv4: Control 拒掉 10.1.2.3, 立刻改连 127.0.0.1 成功
	conn, err = withBL.Dial(context.Background(), "mixed.example:"+openPort)
	if err != nil {
		t.Fatalf("mixed domain dial failed: %v", err)
	}
	conn.Close()

	// 2e. 双栈域名(黑名单 IPv6 + 允许 IPv4): Control 瞬时拒掉 fc00::1, 无 300ms 延迟直接切到 127.0.0.1 成功
	start := time.Now()
	conn, err = withBL.Dial(context.Background(), "dualstack.example:"+openPort)
	if err != nil {
		t.Fatalf("dualstack domain dial failed: %v", err)
	}
	conn.Close()
	if elapsed := time.Since(start); elapsed > 250*time.Millisecond {
		t.Fatalf("dualstack fallback took too long: %v", elapsed)
	}

	// 2f. 混合域名但允许 IP 不可达(端口关闭): 不能误判为 errBlacklisted, 且应按 Retries=1 正常重试
	retryChain := &Chain{
		Timeout:   2 * time.Second,
		Retries:   1,
		Sock:      defaultSockOpts,
		Blacklist: bl,
		resolver:  res,
	}
	qBefore = queryCount()
	_, err = retryChain.Dial(context.Background(), "mixed.example:"+closedPort)
	if err == nil {
		t.Fatal("expected dial error on closed port")
	}
	if errors.Is(err, errBlacklisted) {
		t.Fatalf("mixed domain with unreachable allowed IP should not return errBlacklisted, got: %v", err)
	}
	if delta := queryCount() - qBefore; delta < 2 {
		t.Fatalf("expected retry on unreachable allowed IP, DNS queries delta=%d", delta)
	}

	// 2g. 验证 wrapBlacklistControl 兼容已有 Control (模拟 bindInterface 链式回调)
	var prevCalled atomic.Int32
	d := &net.Dialer{
		Control: func(network, address string, c syscall.RawConn) error {
			prevCalled.Add(1)
			return nil
		},
	}
	var allowedTried atomic.Bool
	wrapBlacklistControl(d, bl, &allowedTried)
	if err := d.Control("tcp4", "10.0.0.1:80", nil); !errors.Is(err, errBlacklisted) {
		t.Fatalf("expected errBlacklisted from wrapped Control, got: %v", err)
	}
	if prevCalled.Load() != 0 || allowedTried.Load() {
		t.Fatalf("prev Control should not run for blacklisted IP: prev=%d allowedTried=%v", prevCalled.Load(), allowedTried.Load())
	}
	if err := d.Control("tcp4", "127.0.0.1:80", nil); err != nil {
		t.Fatalf("unexpected error for allowed IP: %v", err)
	}
	if prevCalled.Load() != 1 || !allowedTried.Load() {
		t.Fatalf("prev Control should run for allowed IP: prev=%d allowedTried=%v", prevCalled.Load(), allowedTried.Load())
	}
}

func TestBlacklistOnListenAndForwardNodes(t *testing.T) {
	blA := writeTempBlacklist(t, "a.txt", "deny 10.0.0.0/8\n")
	blAllow := writeTempBlacklist(t, "allow.txt", "allow 10.0.0.1\n")
	blGlobal := writeTempBlacklist(t, "g.txt", "deny 172.16.0.0/12\n")

	globalBL, err := LoadIPBlacklist(blGlobal)
	if err != nil {
		t.Fatal(err)
	}

	// 1. -F 节点不允许配置 ?blacklist= (无论路径是否存在或为空均直接报错拒绝)
	for _, rawF := range []string{
		"socks5://127.0.0.1:1080?blacklist=" + blA,
		"socks5://127.0.0.1:1080?blacklist=/nonexistent/path.txt",
		"socks5://127.0.0.1:1080?blacklist=",
	} {
		if _, err := NewChain([]string{rawF}, 0); err == nil || !strings.Contains(err.Error(), "forward (-F)") {
			t.Fatalf("NewChain(%q) expected -F unsupported error, got: %v", rawF, err)
		}
	}

	// 2. -L 节点加载多个 ?blacklist= 文件, 后者 allow 正常抠除前者 deny
	nodeLMulti, err := ParseNode("socks5://:0?blacklist=" + blA + "&blacklist=" + blAllow)
	if err != nil {
		t.Fatal(err)
	}
	baseEmpty := &Chain{Timeout: 2 * time.Second, Sock: defaultSockOpts}
	svcMulti, err := NewService(nodeLMulti, baseEmpty, RelayOpts{}, defaultSockOpts)
	if err != nil {
		t.Fatal(err)
	}
	shMulti := svcMulti.handler.(*socks5Handler)
	if shMulti.chain.Blacklist.Contains(netip.MustParseAddr("10.0.0.1")) {
		t.Fatal("multi-file allow on -L should carve out 10.0.0.1")
	}
	if !shMulti.chain.Blacklist.Contains(netip.MustParseAddr("10.0.0.2")) {
		t.Fatal("multi-file deny on -L should still block 10.0.0.2")
	}

	// 3. 全局 -blacklist 被 -L 继承、覆盖或空值 (?blacklist=) 清除
	baseWithGlobal := &Chain{Timeout: 2 * time.Second, Sock: defaultSockOpts, Blacklist: globalBL}
	nodeInherit, err := ParseNode("socks5://:0")
	if err != nil {
		t.Fatal(err)
	}
	svcInherit, err := NewService(nodeInherit, baseWithGlobal, RelayOpts{}, defaultSockOpts)
	if err != nil {
		t.Fatal(err)
	}
	if !svcInherit.handler.(*socks5Handler).chain.Blacklist.Contains(netip.MustParseAddr("172.16.0.1")) {
		t.Fatal("-L without ?blacklist= should inherit route/global default blacklist")
	}
	nodeClear, err := ParseNode("socks5://:0?blacklist=")
	if err != nil {
		t.Fatal(err)
	}
	svcClear, err := NewService(nodeClear, baseWithGlobal, RelayOpts{}, defaultSockOpts)
	if err != nil {
		t.Fatal(err)
	}
	if !svcClear.handler.(*socks5Handler).chain.Blacklist.Empty() {
		t.Fatal("empty ?blacklist= on -L should clear route/global default blacklist")
	}

	// 4. 存在 -F 转发链时: -L 禁止显式 ?blacklist=, 全局/路由级 blacklist 自动豁免,
	//    纯 IP 与域名均不做本地过滤与本地 DNS 解析, 原样透传给上游由远端出口服务端过滤。
	var (
		upMu      sync.Mutex
		upGotAtyp byte
		upGotHost string
		upGotPort uint16
	)
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 512)
				if _, err := io.ReadFull(c, buf[:3]); err != nil {
					return
				}
				_, _ = c.Write([]byte{5, 0})
				if _, err := io.ReadFull(c, buf[:4]); err != nil {
					return
				}
				atyp := buf[3]
				var (
					host string
					port uint16
				)
				switch atyp {
				case socks.AtypIPv4:
					if _, err := io.ReadFull(c, buf[:6]); err != nil {
						return
					}
					host = net.IP(buf[:4]).String()
					port = binary.BigEndian.Uint16(buf[4:6])
				case socks.AtypDomainName:
					if _, err := io.ReadFull(c, buf[:1]); err != nil {
						return
					}
					dlen := int(buf[0])
					if _, err := io.ReadFull(c, buf[:dlen+2]); err != nil {
						return
					}
					host = string(buf[:dlen])
					port = binary.BigEndian.Uint16(buf[dlen : dlen+2])
				default:
					return
				}
				upMu.Lock()
				upGotAtyp = atyp
				upGotHost = host
				upGotPort = port
				upMu.Unlock()
				_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				_, _ = c.Write([]byte("OK"))
			}(c)
		}
	}()

	res, queryCount := startMockDNS(t, map[string][]netip.Addr{
		"remote-only.corp": {netip.MustParseAddr("10.9.9.9")},
	})
	baseFwd, err := NewChain([]string{"socks5://" + upLn.Addr().String()}, 0)
	if err != nil {
		t.Fatal(err)
	}
	baseFwd.Timeout = 2 * time.Second
	baseFwd.resolver = res
	baseFwd.Blacklist = globalBL

	// 4a. 存在 -F 时, -L 上显式配置 ?blacklist= (无论有值、无效路径或空值)一律启动报错
	for _, rawL := range []string{
		"socks5://:0?blacklist=" + blA,
		"socks5://:0?blacklist=/nonexistent/path.txt",
		"socks5://:0?blacklist=",
	} {
		nL, err := ParseNode(rawL)
		if err != nil {
			t.Fatalf("ParseNode(%q) failed: %v", rawL, err)
		}
		if _, err := NewService(nL, baseFwd, RelayOpts{}, defaultSockOpts); err == nil {
			t.Fatalf("NewService(%q) with -F chain expected error rejecting ?blacklist=", rawL)
		}
	}

	// 4b. 存在 -F 且未写 ?blacklist= 时: 自动豁免全局/路由级 Blacklist, 交由远端服务端过滤
	nodeLFwd, err := ParseNode("socks5://:0")
	if err != nil {
		t.Fatal(err)
	}
	svcFwd, err := NewService(nodeLFwd, baseFwd, RelayOpts{}, defaultSockOpts)
	if err != nil {
		t.Fatal(err)
	}
	fwdChain := svcFwd.handler.(*socks5Handler).chain
	if !fwdChain.Blacklist.Empty() {
		t.Fatal("expected forward (-F) chain to exempt global/route blacklist")
	}

	// 纯 IP 目标命中全局黑名单(172.16.0.1)依然放行给上游 -F, 且不触发本地 DNS
	rcIP, err := fwdChain.Dial(context.Background(), "172.16.0.1:80")
	if err != nil {
		t.Fatalf("-F chain literal IP forward failed: %v", err)
	}
	dataIP, _ := io.ReadAll(rcIP)
	rcIP.Close()
	if string(dataIP) != "OK" {
		t.Fatalf("literal IP got %q, want OK", string(dataIP))
	}
	upMu.Lock()
	gotAtyp, gotHost, gotPort := upGotAtyp, upGotHost, upGotPort
	upMu.Unlock()
	if gotAtyp != socks.AtypIPv4 || gotHost != "172.16.0.1" || gotPort != 80 {
		t.Fatalf("upstream received atyp=%d host=%q port=%d, want ipv4 172.16.0.1:80", gotAtyp, gotHost, gotPort)
	}

	// 域名目标同样原样透传给上游 -F, 不做本地 DNS 解析(queryCount==0)
	rc, err := fwdChain.Dial(context.Background(), "remote-only.corp:443")
	if err != nil {
		t.Fatalf("-F chain domain forward failed: %v", err)
	}
	data, _ := io.ReadAll(rc)
	rc.Close()
	if string(data) != "OK" {
		t.Fatalf("got %q, want OK", string(data))
	}
	if q := queryCount(); q != 0 {
		t.Fatalf("-F chain leaked DNS query locally (%d queries), want 0", q)
	}
	upMu.Lock()
	gotAtyp, gotHost, gotPort = upGotAtyp, upGotHost, upGotPort
	upMu.Unlock()
	if gotAtyp != socks.AtypDomainName || gotHost != "remote-only.corp" || gotPort != 443 {
		t.Fatalf("upstream received atyp=%d host=%q port=%d, want domain remote-only.corp:443", gotAtyp, gotHost, gotPort)
	}

	// 4c. 直接调用带 Hops 与 Blacklist 的 Chain.Dial 同样兜底豁免本地黑名单
	rcDirect, err := baseFwd.Dial(context.Background(), "172.16.0.9:80")
	if err != nil {
		t.Fatalf("baseFwd.Dial with Hops expected to bypass local blacklist, got: %v", err)
	}
	_ = rcDirect.Close()

	// 5. SOCKS5 服务端命中黑名单返回 RFC 1928 0x02 (ErrConnectionNotAllowed)
	c1, s1 := tcpLoopbackPair(t)
	defer c1.Close()
	h := newSocks5Handler(&Node{}, &Chain{Timeout: 2 * time.Second, Sock: defaultSockOpts, Blacklist: globalBL}, RelayOpts{})
	go h.Handle(s1)

	_, _ = c1.Write([]byte{5, 1, 0})
	resp := make([]byte, 2)
	if _, err := io.ReadFull(c1, resp); err != nil {
		t.Fatal(err)
	}
	// 请求 172.16.0.1:80
	_, _ = c1.Write([]byte{5, 1, 0, 1, 172, 16, 0, 1, 0, 80})
	rep := make([]byte, 10)
	if _, err := io.ReadFull(c1, rep); err != nil {
		t.Fatal(err)
	}
	if rep[1] != byte(socks.ErrConnectionNotAllowed) {
		t.Fatalf("SOCKS5 reply code = %d, want %d (ErrConnectionNotAllowed)", rep[1], socks.ErrConnectionNotAllowed)
	}
}

func TestBlacklistAllowDenyPrefixesAndBoundaries(t *testing.T) {
	// 1. allow / deny 前缀(大小写不敏感、多条同行、顺序无关、默认无前缀按 deny)
	p := writeTempBlacklist(t, "rules.txt", `
# allow 写在 deny 之前同样生效(方案 1: allow 始终优先)
ALLOW 127.0.0.80
allow 192.168.1.10, 192.168.1.20
allow 10.0.10.0/28
allow fd00::1, fe80::10

deny 127.0.0.0/8
DENY 10.0.0.0/8, 192.168.0.0/16
fc00::/7
fe80::/10
`)
	bl, err := LoadIPBlacklist(p)
	if err != nil {
		t.Fatalf("LoadIPBlacklist failed: %v", err)
	}

	mustAllow := []string{
		"127.0.0.80",
		"::ffff:127.0.0.80",
		"192.168.1.10",
		"192.168.1.20",
		"10.0.10.0",
		"10.0.10.15",
		"fd00::1",
		"fe80::10",
		"1.1.1.1",
	}
	for _, s := range mustAllow {
		if bl.Contains(netip.MustParseAddr(s)) {
			t.Errorf("expected %s to be allowed", s)
		}
	}

	mustDeny := []string{
		"127.0.0.79",
		"127.0.0.81",
		"192.168.1.9",
		"192.168.1.11",
		"192.168.1.19",
		"192.168.1.21",
		"10.0.9.255",
		"10.0.10.16",
		"fd00::",
		"fd00::2",
		"fe80::9",
		"fe80::11",
	}
	for _, s := range mustDeny {
		if !bl.Contains(netip.MustParseAddr(s)) {
			t.Errorf("expected %s to be denied", s)
		}
	}

	// 2. 端点与 64 位借位/进位边界挖洞测试 (0.0.0.0 / 255.255.255.255 / :: / ffff:...ffff)
	pEdge := writeTempBlacklist(t, "edge.txt", `
deny 0.0.0.0/0
allow 0.0.0.0
allow 255.255.255.255
allow 8.8.8.8

deny ::/0
allow ::
allow ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff
allow ::1:0:0:0:0
allow 0:0:0:0:ffff:ffff:ffff:ffff
`)
	blEdge, err := LoadIPBlacklist(pEdge)
	if err != nil {
		t.Fatalf("edge blacklist failed: %v", err)
	}
	for _, s := range []string{
		"0.0.0.0", "255.255.255.255", "8.8.8.8",
		"::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
		"::1:0:0:0:0", "0:0:0:0:ffff:ffff:ffff:ffff",
	} {
		if blEdge.Contains(netip.MustParseAddr(s)) {
			t.Errorf("edge: expected %s to be allowed", s)
		}
	}
	for _, s := range []string{
		"0.0.0.1", "255.255.255.254", "8.8.8.7", "8.8.8.9",
		"::1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe",
		"0:0:0:1::1", "0:0:0:0:ffff:ffff:ffff:fffe",
	} {
		if !blEdge.Contains(netip.MustParseAddr(s)) {
			t.Errorf("edge: expected %s to be denied", s)
		}
	}

	// 3. 全部被 allow 覆盖时 Empty() == true (回退零开销原路径)
	pAllCleared := writeTempBlacklist(t, "cleared.txt", "deny 10.0.0.0/8\nallow 10.0.0.0/8\n")
	blCleared, err := LoadIPBlacklist(pAllCleared)
	if err != nil {
		t.Fatal(err)
	}
	if !blCleared.Empty() {
		t.Fatalf("expected Empty() when allow fully covers deny, got %+v", blCleared)
	}

	// 4. 多文件叠加: 第 2 个文件的 allow 抠掉第 1 个文件的 deny
	pDeny := writeTempBlacklist(t, "lan.txt", "deny 192.168.0.0/16\n")
	pAllow := writeTempBlacklist(t, "allow.txt", "allow 192.168.1.50\n")
	blMulti, err := LoadIPBlacklistFiles(pDeny, pAllow)
	if err != nil {
		t.Fatal(err)
	}
	if blMulti.Contains(netip.MustParseAddr("192.168.1.50")) {
		t.Fatal("multi-file allow did not carve out 192.168.1.50")
	}
	if !blMulti.Contains(netip.MustParseAddr("192.168.1.51")) {
		t.Fatal("multi-file deny should still block 192.168.1.51")
	}

	// 5. 语法错误拦截
	for name, body := range map[string]string{
		"bare_allow":   "allow\n",
		"bare_deny":    "deny  # only comment\n",
		"unknown_verb": "block 1.2.3.4\n",
		"mixed_line":   "deny 10.0.0.0/8 allow 10.0.0.1\n",
	} {
		bp := writeTempBlacklist(t, name+".txt", body)
		if _, err := LoadIPBlacklist(bp); err == nil {
			t.Errorf("case %s: expected syntax error, got nil", name)
		}
	}
}
