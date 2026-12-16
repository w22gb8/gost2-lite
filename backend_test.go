package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestParseMultiAddrAndDynamicTargets(t *testing.T) {
	n, err := ParseNode("ss://aes-256-gcm:p@ss,word@10.0.0.1:8388,10.0.0.2:8388?lb=rr&check-interval=3s&dns=1.1.1.1")
	if err != nil {
		t.Fatalf("ParseNode failed: %v", err)
	}
	if n.Method != "aes-256-gcm" || n.Password != "p@ss,word" {
		t.Fatalf("unexpected creds: %q %q", n.Method, n.Password)
	}
	if len(n.Addrs) != 2 || n.Addrs[0] != "10.0.0.1:8388" || n.Addrs[1] != "10.0.0.2:8388" {
		t.Fatalf("unexpected addrs: %v", n.Addrs)
	}

	// 单节点 IPv6 网段 + 端口范围 + 密码含特殊字符
	nV6, err := ParseNode("ss://aes-256-gcm:p@ss/w,d@[2001:db8::/64]:10000-20000?ipv6-rand=4&check-rst=true&check-interval=0")
	if err != nil {
		t.Fatalf("ParseNode ipv6 cidr + port range failed: %v", err)
	}
	if nV6.Password != "p@ss/w,d" {
		t.Fatalf("unexpected password: %q", nV6.Password)
	}
	if len(nV6.Addrs) != 1 || nV6.Addrs[0] != "[2001:db8::/64]:10000-20000" {
		t.Fatalf("unexpected ipv6 cidr addrs: %v", nV6.Addrs)
	}
	if !nV6.dynamicAddr {
		t.Fatal("expected dynamicAddr=true for IPv6 CIDR + port range")
	}

	// 混合多后端 (IPv6 CIDR + 端口范围 + 域名)
	nMix, err := ParseNode("socks5://user:pass@[2001:db8::/64]:1080-1090|example.com:2000-2010?lb=random")
	if err != nil {
		t.Fatalf("ParseNode mixed failed: %v", err)
	}
	if len(nMix.Addrs) != 2 || nMix.Addrs[0] != "[2001:db8::/64]:1080-1090" || nMix.Addrs[1] != "example.com:2000-2010" {
		t.Fatalf("unexpected mixed addrs: %v", nMix.Addrs)
	}

	// 监听端 :0 应继续合法,转发端 :0 与监听端动态目标均应报错
	if _, err := ParseNode("socks5://:0"); err != nil {
		t.Fatalf("ParseNode listen :0 failed: %v", err)
	}
	if _, err := NewChain([]string{"socks5://127.0.0.1:0"}, 0); err == nil {
		t.Fatal("expected error for forward :0")
	}
	if _, err := NewChain([]string{"socks5://:1080"}, 0); err == nil {
		t.Fatal("expected error for empty host in -F node")
	}

	for _, badListenRaw := range []string{
		"socks5://127.0.0.1:1080,127.0.0.1:1081",
		"socks5://127.0.0.1:10000-20000",
		"socks5://[2001:db8::/64]:1080",
	} {
		bl, err := ParseNode(badListenRaw)
		if err != nil {
			t.Fatalf("ParseNode(%q) unexpected err: %v", badListenRaw, err)
		}
		if _, err := NewService(bl, &Chain{Timeout: time.Second, Sock: defaultSockOpts}, RelayOpts{}, defaultSockOpts); err == nil {
			t.Fatalf("NewService(%q) expected error for dynamic/multi listen node", badListenRaw)
		}
	}

	// 非法端口范围 / 非 IPv6 CIDR / 含空白或控制字符
	for _, bad := range []string{
		"10.0.0.1:20000-10000",
		"10.0.0.1:0-100",
		"[10.0.0.0/24]:8388",
		"2001:db8::/64:8388",
		"10.0.0.0/24:8388",
		"example.com: 80",
		"bad host:80",
		"example.com:80\x00",
		"10.0.0.1:+80",
		"[::ffff:10.0.0.1]:80",
		"[fe80::1%eth0]:80",
	} {
		if _, err := parseTargetSpec(bad); err == nil {
			t.Fatalf("parseTargetSpec(%q) expected error", bad)
		}
	}

	// tcp:// 端口转发支持 IPv6 CIDR 与端口范围
	tcpNode, err := ParseNode("tcp://:0/[2001:db8::/64]:10000-20000|10.0.0.2:80-90?lb=rr&ipv6-rand=4")
	if err != nil {
		t.Fatalf("ParseNode tcp cidr remotes failed: %v", err)
	}
	if len(tcpNode.Remotes) != 2 || tcpNode.Remotes[0].addr != "[2001:db8::/64]:10000-20000" || tcpNode.Remotes[1].addr != "10.0.0.2:80-90" {
		t.Fatalf("unexpected tcp remotes: %+v", tcpNode.Remotes)
	}
}

func TestRandomTargetPortAndIPv6SuffixModes(t *testing.T) {
	// 1. 目标端口随机
	opts := defaultBackendOpts
	opts.CheckInterval = 0
	pPort, err := newBackendPool([]string{"127.0.0.1:20000-20010"}, opts, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	seenPorts := make(map[uint16]bool)
	for i := 0; i < 100; i++ {
		addr, port := pPort.dialTarget(pPort.nodes[0])
		if addr == "" {
			t.Fatal("empty dialTarget")
		}
		if port < 20000 || port > 20010 {
			t.Fatalf("port out of range: %d (%s)", port, addr)
		}
		h, pStr, err := net.SplitHostPort(addr)
		if err != nil || h != "127.0.0.1" || pStr != strconv.Itoa(int(port)) {
			t.Fatalf("unexpected addr %q for port %d", addr, port)
		}
		seenPorts[port] = true
	}
	if len(seenPorts) < 5 {
		t.Fatalf("port randomization did not spread across range: %v", seenPorts)
	}

	// 2. IPv6 网段随机后缀: ipv6-rand=1 (启动时生成 1 个固定复用)
	prefix := netip.MustParsePrefix("2001:db8:abcd:ef10::/60")
	optsOnce := defaultBackendOpts
	optsOnce.CheckInterval = 0
	optsOnce.IPv6Rand = 1
	pOnce, err := newBackendPool([]string{"[2001:db8:abcd:ef10::/60]:8388"}, optsOnce, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(pOnce.nodes[0].fixedIPv6) != 1 {
		t.Fatalf("expected 1 pre-generated IP, got %d", len(pOnce.nodes[0].fixedIPv6))
	}
	firstAddr, firstPort := pOnce.dialTarget(pOnce.nodes[0])
	if firstAddr == "" || firstPort != 8388 {
		t.Fatalf("dialTarget ipv6-rand=1 failed: %q %d", firstAddr, firstPort)
	}
	firstHost, _, _ := net.SplitHostPort(firstAddr)
	firstIP := netip.MustParseAddr(firstHost)
	if !prefix.Contains(firstIP) {
		t.Fatalf("generated IP %s not in prefix %s", firstIP, prefix)
	}
	for i := 0; i < 20; i++ {
		a, _ := pOnce.dialTarget(pOnce.nodes[0])
		if a != firstAddr {
			t.Fatalf("ipv6-rand=1 changed address: %q -> %q", firstAddr, a)
		}
	}

	// 3. IPv6 网段随机后缀: ipv6-rand=4 (启动预生成 4 个去重 IP, 每次连接从池内随机挑选)
	optsPool := defaultBackendOpts
	optsPool.CheckInterval = 0
	optsPool.IPv6Rand = 4
	pPool, err := newBackendPool([]string{"[2001:db8:1:2::/64]:8388"}, optsPool, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	prefix64 := netip.MustParsePrefix("2001:db8:1:2::/64")
	poolSet := make(map[netip.Addr]bool, 4)
	for _, ip := range pPool.nodes[0].fixedIPv6 {
		if !prefix64.Contains(ip) {
			t.Fatalf("pre-generated IP %s not in %s", ip, prefix64)
		}
		poolSet[ip] = true
	}
	if len(poolSet) != 4 {
		t.Fatalf("expected 4 unique pre-generated IPs, got %d", len(poolSet))
	}
	pickedSet := make(map[netip.Addr]bool)
	for i := 0; i < 120; i++ {
		addr, port := pPool.dialTarget(pPool.nodes[0])
		if addr == "" || port != 8388 {
			t.Fatalf("dialTarget ipv6-rand=4 failed: %q %d", addr, port)
		}
		h, _, _ := net.SplitHostPort(addr)
		ip := netip.MustParseAddr(h)
		if !poolSet[ip] {
			t.Fatalf("picked IP %s outside pre-generated pool", ip)
		}
		pickedSet[ip] = true
	}
	if len(pickedSet) != 4 {
		t.Fatalf("expected all 4 pre-generated IPs to be picked, got %d", len(pickedSet))
	}

	// 4. 小前缀容量自动截断 (/126 仅 4 个地址, /128 仅 1 个地址, /124 高密度无碰撞抽取)
	optsSmall := defaultBackendOpts
	optsSmall.CheckInterval = 0
	optsSmall.IPv6Rand = 16
	p126, err := newBackendPool([]string{"[2001:db8::/126]:8388"}, optsSmall, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	prefix126 := netip.MustParsePrefix("2001:db8::/126")
	s126 := make(map[netip.Addr]bool)
	for _, ip := range p126.nodes[0].fixedIPv6 {
		if !prefix126.Contains(ip) {
			t.Fatalf("/126 IP %s out of range", ip)
		}
		s126[ip] = true
	}
	if len(p126.nodes[0].fixedIPv6) != 4 || len(s126) != 4 {
		t.Fatalf("/126 expected clamp to 4 unique IPs, got len=%d unique=%d", len(p126.nodes[0].fixedIPv6), len(s126))
	}

	p128, err := newBackendPool([]string{"[2001:db8::5/128]:8388"}, optsSmall, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(p128.nodes[0].fixedIPv6) != 1 || p128.nodes[0].fixedIPv6[0] != netip.MustParseAddr("2001:db8::5") {
		t.Fatalf("/128 expected [2001:db8::5], got %v", p128.nodes[0].fixedIPv6)
	}

	opts124 := defaultBackendOpts
	opts124.CheckInterval = 0
	opts124.IPv6Rand = 10
	p124, err := newBackendPool([]string{"[2001:db8::20/124]:8388"}, opts124, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	prefix124 := netip.MustParsePrefix("2001:db8::20/124")
	s124 := make(map[netip.Addr]bool)
	for _, ip := range p124.nodes[0].fixedIPv6 {
		if !prefix124.Contains(ip) {
			t.Fatalf("/124 IP %s out of range", ip)
		}
		s124[ip] = true
	}
	if len(p124.nodes[0].fixedIPv6) != 10 || len(s124) != 10 {
		t.Fatalf("/124 expected 10 unique IPs, got len=%d unique=%d", len(p124.nodes[0].fixedIPv6), len(s124))
	}

	// 5. IPv6 网段随机后缀: ipv6-rand=0 (每次连接随机) + 端口范围联动
	optsConn := defaultBackendOpts
	optsConn.CheckInterval = 0
	optsConn.IPv6Rand = 0
	pConn, err := newBackendPool([]string{"[2001:db8:1:2::/64]:30000-30100"}, optsConn, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(pConn.nodes[0].fixedIPv6) != 0 {
		t.Fatalf("ipv6-rand=0 should not pre-generate fixedIPv6")
	}
	seenIPs := make(map[netip.Addr]bool)
	for i := 0; i < 30; i++ {
		addr, port := pConn.dialTarget(pConn.nodes[0])
		if port < 30000 || port > 30100 {
			t.Fatalf("port out of range: %d", port)
		}
		h, _, _ := net.SplitHostPort(addr)
		ip := netip.MustParseAddr(h)
		if !prefix64.Contains(ip) {
			t.Fatalf("generated IP %s not in prefix %s", ip, prefix64)
		}
		seenIPs[ip] = true
	}
	if len(seenIPs) < 25 {
		t.Fatalf("ipv6-rand=0 expected unique IPs per connection, got %d unique out of 30", len(seenIPs))
	}

	// 6. 非法 ipv6-rand 校验
	for _, badVal := range []int{-1, maxIPv6RandCount + 1} {
		badOpts := defaultBackendOpts
		badOpts.IPv6Rand = badVal
		if err := badOpts.validate(); err == nil {
			t.Fatalf("expected validate error for ipv6-rand=%d", badVal)
		}
	}
	if _, err := NewChain([]string{"socks5://[2001:db8::/64]:1080?ipv6-rand=-1"}, 0); err == nil {
		t.Fatal("expected error for negative ipv6_rand in URL")
	}
	if _, err := NewChain([]string{"socks5://[2001:db8::/64]:1080?ipv6-rand=once"}, 0); err == nil {
		t.Fatal("expected error for non-integer ipv6_rand in URL")
	}
}

func TestCheckIntervalZeroDisablesHealthCheck(t *testing.T) {
	// 分配两个未监听端口,check-interval=0 时不启探活,所有目标恒为在线
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr1 := ln1.Addr().String()
	_ = ln1.Close()

	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr2 := ln2.Addr().String()
	_ = ln2.Close()

	opts := defaultBackendOpts
	opts.CheckInterval = 0
	opts.LB = "rr"
	pool, err := newBackendPool([]string{addr1, addr2}, opts, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if pool.bgCheck {
		t.Fatal("expected bgCheck=false when check-interval=0")
	}
	pool.Start()
	defer pool.Stop()
	time.Sleep(50 * time.Millisecond)

	for _, n := range pool.nodes {
		if !n.up.Load() {
			t.Fatalf("node %s marked DOWN despite check-interval=0", n.rawAddr)
		}
	}
	var buf1, buf2 [4]*backendNode
	c1 := pool.appendCandidates(buf1[:0])
	c2 := pool.appendCandidates(buf2[:0])
	if len(c1) != 2 || len(c2) != 2 || c1[0].rawAddr != addr1 || c2[0].rawAddr != addr2 {
		t.Fatalf("expected all targets online under rr with check-interval=0, got %v / %v", c1[0].rawAddr, c2[0].rawAddr)
	}
}

func TestCheckRSTTerminatesProbeWithReset(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	readErrCh := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			readErrCh <- err
			return
		}
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		var b [1]byte
		_, err = c.Read(b[:])
		readErrCh <- err
	}()

	if !defaultBackendOpts.CheckRST {
		t.Fatal("expected defaultBackendOpts.CheckRST to be true")
	}
	opts := defaultBackendOpts
	opts.CheckTimeout = time.Second
	pool, err := newBackendPool([]string{ln.Addr().String()}, opts, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := pool.probeTCP(context.Background(), ln.Addr().String()); err != nil {
		t.Fatalf("probeTCP failed: %v", err)
	}

	rerr := <-readErrCh
	if !isConnReset(rerr) {
		t.Fatalf("expected peer Read to observe ECONNRESET with check-rst=true, got: %v", rerr)
	}
}

func TestParseDNSServers(t *testing.T) {
	got, err := parseDNSServers("1.1.1.1,8.8.8.8:5353|2606:4700:4700::1111|[2001:4860:4860::8888]:53")
	if err != nil {
		t.Fatalf("parseDNSServers failed: %v", err)
	}
	want := []string{"1.1.1.1:53", "8.8.8.8:5353", "[2606:4700:4700::1111]:53", "[2001:4860:4860::8888]:53"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("idx %d: got %q, want %q", i, got[i], want[i])
		}
	}
	for _, bad := range []string{
		"bad_dns_no_port",
		"1.1.1.1: 53",
		"1.1.1.1:+53",
		"fe80::1",
		"fe80::1%eth0",
		"[fe80::1]:53",
		"[fe80::1%eth0]:53",
		"[1.1.1.1]:53",
		"[1.1.1.1]",
		"ff02::1",
		"[ff02::1]:53",
		"::ffff:1.1.1.1",
		"[::ffff:1.1.1.1]:53",
		"dns.google:53",
	} {
		if _, err := parseDNSServers(bad); err == nil {
			t.Fatalf("parseDNSServers(%q) expected error, got nil", bad)
		}
	}
}

func TestBackendPoolLBStrategies(t *testing.T) {
	addrs := []string{"10.0.0.1:80", "10.0.0.2:80", "10.0.0.3:80"}

	// 1. failover
	of := defaultBackendOpts
	of.LB = "failover"
	pf, err := newBackendPool(addrs, of, nil, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	var buf [8]*backendNode
	c := pf.appendCandidates(buf[:0])
	if c[0].rawAddr != "10.0.0.1:80" || c[1].rawAddr != "10.0.0.2:80" || c[2].rawAddr != "10.0.0.3:80" {
		t.Fatalf("failover order mismatch: %v", c)
	}
	pf.nodes[0].up.Store(false)
	c = pf.appendCandidates(buf[:0])
	if len(c) != 2 || c[0].rawAddr != "10.0.0.2:80" {
		t.Fatalf("failover after node0 down: len=%d first=%s", len(c), c[0].rawAddr)
	}
	pf.nodes[0].up.Store(true)
	c = pf.appendCandidates(buf[:0])
	if c[0].rawAddr != "10.0.0.1:80" {
		t.Fatalf("failover should recover to node0, got %s", c[0].rawAddr)
	}

	// 2. rr (only healthy nodes participate)
	or := defaultBackendOpts
	or.LB = "rr"
	pr, err := newBackendPool(addrs, or, nil, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	pr.nodes[1].up.Store(false)
	var seq []string
	for i := 0; i < 4; i++ {
		c = pr.appendCandidates(buf[:0])
		if len(c) != 2 {
			t.Fatalf("expected 2 healthy nodes, got %d", len(c))
		}
		seq = append(seq, c[0].rawAddr)
	}
	wantSeq := []string{"10.0.0.1:80", "10.0.0.3:80", "10.0.0.1:80", "10.0.0.3:80"}
	for i := range wantSeq {
		if seq[i] != wantSeq[i] {
			t.Fatalf("rr seq=%v, want=%v", seq, wantSeq)
		}
	}

	// 3. random (only healthy nodes participate)
	orand := defaultBackendOpts
	orand.LB = "random"
	prand, err := newBackendPool(addrs, orand, nil, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	prand.nodes[2].up.Store(false)
	seen := make(map[string]int)
	for i := 0; i < 100; i++ {
		c = prand.appendCandidates(buf[:0])
		if len(c) != 2 {
			t.Fatalf("expected 2 healthy nodes, got %d", len(c))
		}
		if c[0].rawAddr == "10.0.0.3:80" {
			t.Fatal("random selected DOWN node")
		}
		seen[c[0].rawAddr]++
	}
	if seen["10.0.0.1:80"] == 0 || seen["10.0.0.2:80"] == 0 {
		t.Fatalf("random did not distribute across healthy nodes: %v", seen)
	}

	// 4. all DOWN fallback
	for _, n := range pf.nodes {
		n.up.Store(false)
	}
	c = pf.appendCandidates(buf[:0])
	if len(c) != 3 || c[0].rawAddr != "10.0.0.1:80" {
		t.Fatalf("all-down fallback failed: len=%d", len(c))
	}
}

func TestBackendPoolHealthCheckFailoverAndRecovery(t *testing.T) {
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr1 := ln1.Addr().String()
	go func() {
		for {
			c, err := ln1.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln2.Close()
	addr2 := ln2.Addr().String()
	go func() {
		for {
			c, err := ln2.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	opts := BackendOpts{
		LB:            "failover",
		CheckInterval: 40 * time.Millisecond,
		CheckTimeout:  100 * time.Millisecond,
		CheckFall:     2,
		CheckRise:     2,
		DNSTimeout:    time.Second,
	}
	pool, err := newBackendPool([]string{addr1, addr2}, opts, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	pool.Start()
	defer pool.Stop()

	_ = ln1.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var buf [4]*backendNode
		c := pool.appendCandidates(buf[:0])
		if len(c) == 1 && c[0].rawAddr == addr2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	var buf [4]*backendNode
	if c := pool.appendCandidates(buf[:0]); len(c) != 1 || c[0].rawAddr != addr2 {
		t.Fatalf("expected failover to %s, got %+v", addr2, c)
	}

	ln1b, err := net.Listen("tcp", addr1)
	if err != nil {
		t.Skipf("could not rebind %s: %v", addr1, err)
	}
	defer ln1b.Close()
	go func() {
		for {
			c, err := ln1b.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		c := pool.appendCandidates(buf[:0])
		if len(c) == 2 && c[0].rawAddr == addr1 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("expected recovery back to primary %s", addr1)
}

// backendMockDNSServer 提供极简本地 UDP DNS 服务端(支持 A 记录与延迟注入),用于真实测试自定义 -dns / -dns-timeout / -dns-ttl。
type backendMockDNSServer struct {
	pc      net.PacketConn
	mu      sync.Mutex
	records map[string][]netip.Addr
	delay   time.Duration
	queries atomic.Int32
}

func startBackendMockDNS(t *testing.T, initial map[string][]netip.Addr) *backendMockDNSServer {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &backendMockDNSServer{
		pc:      pc,
		records: initial,
	}
	go s.serve()
	t.Cleanup(func() { _ = pc.Close() })
	return s
}

func (s *backendMockDNSServer) setRecord(host string, ips []netip.Addr) {
	s.mu.Lock()
	s.records[host] = ips
	s.mu.Unlock()
}

func (s *backendMockDNSServer) setDelay(d time.Duration) {
	s.mu.Lock()
	s.delay = d
	s.mu.Unlock()
}

func (s *backendMockDNSServer) addr() string { return s.pc.LocalAddr().String() }

func (s *backendMockDNSServer) serve() {
	buf := make([]byte, 1500)
	for {
		n, peer, err := s.pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if n < 12 {
			continue
		}
		pkt := make([]byte, n)
		copy(pkt, buf[:n])
		go s.handleQuery(pkt, peer)
	}
}

func (s *backendMockDNSServer) handleQuery(req []byte, peer net.Addr) {
	s.mu.Lock()
	delay := s.delay
	s.mu.Unlock()
	if delay > 0 {
		time.Sleep(delay)
	}

	pos := 12
	var labels []string
	for pos < len(req) {
		l := int(req[pos])
		pos++
		if l == 0 {
			break
		}
		if pos+l > len(req) {
			return
		}
		labels = append(labels, string(req[pos:pos+l]))
		pos += l
	}
	if pos+4 > len(req) {
		return
	}
	qtype := binary.BigEndian.Uint16(req[pos : pos+2])
	qEnd := pos + 4
	host := ""
	for i, lb := range labels {
		if i > 0 {
			host += "."
		}
		host += lb
	}
	if qtype == 1 {
		s.queries.Add(1)
	}

	s.mu.Lock()
	ips := append([]netip.Addr(nil), s.records[host]...)
	s.mu.Unlock()

	var ans []netip.Addr
	for _, ip := range ips {
		if (qtype == 1 && ip.Is4()) || (qtype == 28 && ip.Is6()) {
			ans = append(ans, ip)
		}
	}

	resp := make([]byte, 0, qEnd+len(ans)*28)
	resp = append(resp, req[:qEnd]...)
	resp[2] = 0x80 | (req[2] & 0x01)
	resp[3] = 0x80
	binary.BigEndian.PutUint16(resp[4:6], 1)
	binary.BigEndian.PutUint16(resp[6:8], uint16(len(ans)))
	binary.BigEndian.PutUint16(resp[8:10], 0)
	binary.BigEndian.PutUint16(resp[10:12], 0)

	for _, ip := range ans {
		resp = append(resp, 0xc0, 0x0c)
		if ip.Is4() {
			a4 := ip.As4()
			resp = binary.BigEndian.AppendUint16(resp, 1)
			resp = binary.BigEndian.AppendUint16(resp, 1)
			resp = binary.BigEndian.AppendUint32(resp, 60)
			resp = binary.BigEndian.AppendUint16(resp, 4)
			resp = append(resp, a4[:]...)
		} else {
			a16 := ip.As16()
			resp = binary.BigEndian.AppendUint16(resp, 28)
			resp = binary.BigEndian.AppendUint16(resp, 1)
			resp = binary.BigEndian.AppendUint32(resp, 60)
			resp = binary.BigEndian.AppendUint16(resp, 16)
			resp = append(resp, a16[:]...)
		}
	}
	_, _ = s.pc.WriteTo(resp, peer)
}

func TestSingleDomainBackgroundResolveCacheAndReresolveOnFail(t *testing.T) {
	lnA, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, _ := net.SplitHostPort(lnA.Addr().String())
	lnB, err := net.Listen("tcp", "127.0.0.2:"+portStr)
	if err != nil {
		lnA.Close()
		t.Skipf("cannot listen on 127.0.0.2:%s: %v", portStr, err)
	}
	defer lnB.Close()

	serveTag := func(ln net.Listener, tag string) {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.WriteString(c, tag)
			}(c)
		}
	}
	go serveTag(lnA, "A")
	go serveTag(lnB, "B")

	dnsSrv := startBackendMockDNS(t, map[string][]netip.Addr{
		"ddns.test": {netip.MustParseAddr("127.0.0.1")},
	})

	opts := BackendOpts{
		LB:            "failover",
		CheckInterval: 40 * time.Millisecond,
		CheckTimeout:  100 * time.Millisecond,
		CheckFall:     3,
		CheckRise:     1,
		DNS:           dnsSrv.addr(),
		DNSTimeout:    500 * time.Millisecond,
		DNSTTL:        10 * time.Minute,
	}

	pool, err := newBackendPool([]string{"ddns.test:" + portStr}, opts, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !pool.bgCheck {
		t.Fatal("single domain backend must activate background resolution & health check")
	}
	pool.Start()
	defer pool.Stop()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if rt := pool.nodes[0].resolved.Load(); rt != nil && len(rt.addrs) > 0 && rt.addrs[0] == "127.0.0.1:"+portStr {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got, _ := pool.dialTarget(pool.nodes[0]); got != "127.0.0.1:"+portStr {
		t.Fatalf("initial resolved addr = %q, want 127.0.0.1:%s", got, portStr)
	}

	qAfterInit := dnsSrv.queries.Load()
	time.Sleep(150 * time.Millisecond)
	if qNow := dnsSrv.queries.Load(); qNow != qAfterInit {
		t.Fatalf("DNS cache did not hold during TTL: queries grew %d -> %d", qAfterInit, qNow)
	}

	dnsSrv.setRecord("ddns.test", []netip.Addr{netip.MustParseAddr("127.0.0.2")})
	_ = lnA.Close()

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if rt := pool.nodes[0].resolved.Load(); rt != nil && len(rt.addrs) > 0 && rt.addrs[0] == "127.0.0.2:"+portStr {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got, _ := pool.dialTarget(pool.nodes[0]); got != "127.0.0.2:"+portStr {
		t.Fatalf("expected immediate re-resolve to 127.0.0.2:%s, got %q", portStr, got)
	}

	nL, err := ParseNode("tcp://127.0.0.1:0/ddns.test:" + portStr + "?dns=" + dnsSrv.addr() + "&dns-ttl=10m&check-interval=40ms&check-timeout=100ms")
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(nL, &Chain{Timeout: 2 * time.Second, Sock: defaultSockOpts, Backend: defaultBackendOpts}, RelayOpts{Splice: false}, defaultSockOpts)
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Listen(); err != nil {
		t.Fatal(err)
	}
	defer svc.Close()
	go func() { _ = svc.Run() }()

	c, err := net.DialTimeout("tcp", svc.ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	gotBytes, _ := io.ReadAll(c)
	if string(gotBytes) != "B" {
		t.Fatalf("expected response from B (127.0.0.2), got %q", string(gotBytes))
	}
}

func TestDNSTimeout(t *testing.T) {
	dnsSrv := startBackendMockDNS(t, map[string][]netip.Addr{
		"slow.test": {netip.MustParseAddr("127.0.0.1")},
	})
	dnsSrv.setDelay(400 * time.Millisecond)

	opts := defaultBackendOpts
	opts.DNS = dnsSrv.addr()
	opts.DNSTimeout = 80 * time.Millisecond
	opts.DNSTTL = time.Minute
	pool, err := newBackendPool([]string{"slow.test:80"}, opts, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_, err = pool.lookupIPs(context.Background(), "slow.test")
	elapsed := time.Since(start)
	if err == nil {
		t.Fatal("expected DNS timeout error")
	}
	if elapsed > 300*time.Millisecond {
		t.Fatalf("DNS timeout took too long: %s", elapsed)
	}
}

func TestConnectTimeoutBlackholeFailover(t *testing.T) {
	// 启动真实备节点监听
	lnBackup, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnBackup.Close()
	go func() {
		for {
			c, err := lnBackup.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	// 用本地延迟 DNS 模拟首个候选发生长时间卡顿/黑洞(1.5s), 第二个候选为真实本地监听
	slowDNS := startBackendMockDNS(t, map[string][]netip.Addr{
		"blackhole.test": {netip.MustParseAddr("127.0.0.1")},
		"slow-last.test": {netip.MustParseAddr("127.0.0.1")},
	})
	slowDNS.setDelay(1500 * time.Millisecond)

	_, backupPort, _ := net.SplitHostPort(lnBackup.Addr().String())
	opts := defaultBackendOpts
	opts.CheckInterval = 0
	opts.ConnectTimeout = 100 * time.Millisecond
	opts.DNS = slowDNS.addr()
	opts.DNSTimeout = 3 * time.Second
	opts.DNSTTL = 0

	// 1. 主节点卡顿(黑洞)应在 ConnectTimeout(100ms) 后迅速切到备节点, 而非耗尽 2s 总超时
	pool, err := newBackendPool([]string{"blackhole.test:1", lnBackup.Addr().String()}, opts, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	ch := &Chain{
		Timeout: 2 * time.Second,
		Sock:    defaultSockOpts,
	}
	pb, err := ch.bindOpts().resolve()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), ch.Timeout)
	defer cancel()
	start := time.Now()
	conn, err := ch.dialHopPool(ctx, pb, pool)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("expected failover to backup within ConnectTimeout, got err: %v (elapsed %s)", err, elapsed)
	}
	_ = conn.Close()
	if elapsed > 600*time.Millisecond {
		t.Fatalf("blackhole failover took too long: %s (want ~100ms, well below 2s total timeout)", elapsed)
	}

	// 2. 末尾候选不额外截断, 应使用剩余全部总超时(250ms 延迟 > 100ms ConnectTimeout 仍能成功)
	closedLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedAddr := closedLn.Addr().String()
	_ = closedLn.Close()

	slowDNS.setDelay(250 * time.Millisecond)
	poolLast, err := newBackendPool([]string{closedAddr, "slow-last.test:" + backupPort}, opts, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel2()
	conn2, err := ch.dialHopPool(ctx2, pb, poolLast)
	if err != nil {
		t.Fatalf("expected last candidate to use remaining total timeout (>ConnectTimeout), got err: %v", err)
	}
	_ = conn2.Close()

	// 3. 负数 connect-timeout 校验失败, 0 合法(禁用子超时)
	bad := defaultBackendOpts
	bad.ConnectTimeout = -time.Second
	if err := bad.validate(); err == nil {
		t.Fatal("expected validate error for negative connect-timeout")
	}
	zero := defaultBackendOpts
	zero.ConnectTimeout = 0
	if err := zero.validate(); err != nil {
		t.Fatalf("connect-timeout=0 should be valid, got: %v", err)
	}
	if _, err := NewChain([]string{"socks5://127.0.0.1:1080?connect-timeout=-1s"}, 0); err == nil {
		t.Fatal("expected error for negative connect-timeout in URL")
	}
	if _, err := NewChain([]string{"socks5://127.0.0.1:1080?connect-timeout=1500ms"}, 0); err != nil {
		t.Fatalf("expected valid connect-timeout in URL, got: %v", err)
	}
}

func TestBgProbedMultiIPForegroundRetryAndFallback(t *testing.T) {
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, _ := net.SplitHostPort(ln1.Addr().String())
	ln2, err := net.Listen("tcp", "127.0.0.2:"+portStr)
	if err != nil {
		ln1.Close()
		t.Skipf("cannot listen on 127.0.0.2:%s: %v", portStr, err)
	}
	defer ln2.Close()

	serveTag := func(ln net.Listener, tag string) {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.WriteString(c, tag)
			}(c)
		}
	}
	go serveTag(ln1, "IP1")
	go serveTag(ln2, "IP2")

	dnsSrv := startBackendMockDNS(t, map[string][]netip.Addr{
		"multi.test": {netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")},
	})

	opts := defaultBackendOpts
	opts.CheckInterval = 10 * time.Second // 拉长后台周期, 验证前台在两次探活之间即刻切到备选 IP
	opts.CheckTimeout = 200 * time.Millisecond
	opts.ConnectTimeout = 150 * time.Millisecond
	opts.DNS = dnsSrv.addr()
	opts.DNSTimeout = 500 * time.Millisecond
	opts.DNSTTL = 10 * time.Minute

	pool, err := newBackendPool([]string{"multi.test:" + portStr}, opts, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	pool.Start()
	defer pool.Stop()

	// 1. 等待后台并发探活把两个可用 IP 都发布到 node.resolved
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if rt := pool.nodes[0].resolved.Load(); rt != nil && len(rt.ips) == 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	rt := pool.nodes[0].resolved.Load()
	if rt == nil || len(rt.ips) != 2 {
		t.Fatalf("expected 2 probed UP IPs in node.resolved, got %+v", rt)
	}

	// 2. 关掉主 IP (127.0.0.1), 前台应在同一条连接内自动重试 127.0.0.2 成功
	_ = ln1.Close()
	ch := &Chain{Timeout: 2 * time.Second, Sock: defaultSockOpts}
	pb, err := ch.bindOpts().resolve()
	if err != nil {
		t.Fatal(err)
	}
	ctx1, cancel1 := context.WithTimeout(context.Background(), ch.Timeout)
	c1, err := ch.dialHopPool(ctx1, pb, pool)
	cancel1()
	if err != nil {
		t.Fatalf("expected foreground retry to 127.0.0.2, got: %v", err)
	}
	got1, _ := io.ReadAll(c1)
	_ = c1.Close()
	if string(got1) != "IP2" {
		t.Fatalf("got %q, want IP2", string(got1))
	}

	// 3. 当后台无可用列表(node.resolved == nil)时, 前台直接回落 Go 原生 Dialer 与 DNS 拨号成功
	pool.nodes[0].resolved.Store(nil)
	ctx2, cancel2 := context.WithTimeout(context.Background(), ch.Timeout)
	c2, err := ch.dialHopPool(ctx2, pb, pool)
	cancel2()
	if err != nil {
		t.Fatalf("expected fallback to Go native dialer when resolved==nil, got: %v", err)
	}
	got2, _ := io.ReadAll(c2)
	_ = c2.Close()
	if string(got2) != "IP2" {
		t.Fatalf("fallback got %q, want IP2", string(got2))
	}
}

func TestTCPForwardExemptsBlacklist(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				_, _ = io.WriteString(c, "TCP_OK")
			}(c)
		}
	}()

	blPath := writeTempBlacklist(t, "deny_loopback.txt", "deny 127.0.0.0/8\ndeny ::/0\n")
	globalBL, err := LoadIPBlacklist(blPath)
	if err != nil {
		t.Fatal(err)
	}
	baseWithBL := &Chain{
		Timeout:   2 * time.Second,
		Sock:      defaultSockOpts,
		Backend:   defaultBackendOpts,
		Blacklist: globalBL,
	}

	// 1. -L tcp:// 显式配置 ?blacklist= (无论有值、无效路径还是空值)一律启动报错
	for _, rawTCP := range []string{
		"tcp://127.0.0.1:0/127.0.0.1:" + portStr + "?blacklist=" + blPath,
		"tcp://127.0.0.1:0/127.0.0.1:" + portStr + "?blacklist=/nonexistent/bl.txt",
		"tcp://127.0.0.1:0/127.0.0.1:" + portStr + "?blacklist=",
	} {
		n, err := ParseNode(rawTCP)
		if err != nil {
			t.Fatalf("ParseNode(%q) unexpected err: %v", rawTCP, err)
		}
		if _, err := NewService(n, baseWithBL, RelayOpts{}, defaultSockOpts); err == nil {
			t.Fatalf("NewService(%q) expected error rejecting ?blacklist= on tcp forward", rawTCP)
		}
	}

	// 2. -L tcp:// (字面量 IP) 自动豁免全局/路由级 blacklist, 即使黑名单封了 127.0.0.0/8 也能正常转发
	nLit, err := ParseNode("tcp://127.0.0.1:0/127.0.0.1:" + portStr)
	if err != nil {
		t.Fatal(err)
	}
	svcLit, err := NewService(nLit, baseWithBL, RelayOpts{Splice: false}, defaultSockOpts)
	if err != nil {
		t.Fatal(err)
	}
	if !svcLit.handler.(*tcpForwardHandler).chain.Blacklist.Empty() {
		t.Fatal("expected tcpForwardHandler chain.Blacklist to be nil (exempt from global/route blacklist)")
	}
	if err := svcLit.Listen(); err != nil {
		t.Fatal(err)
	}
	defer svcLit.Close()
	go func() { _ = svcLit.Run() }()

	c1, err := net.DialTimeout("tcp", svcLit.ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	got1, _ := io.ReadAll(c1)
	_ = c1.Close()
	if string(got1) != "TCP_OK" {
		t.Fatalf("tcp literal forward under global deny 127.0.0.0/8 got %q, want TCP_OK", string(got1))
	}

	// 3. -L tcp:// (域名目标, check-interval > 0 与 check-interval = 0) 同样豁免全局/路由级 blacklist
	dnsSrv := startBackendMockDNS(t, map[string][]netip.Addr{
		"internal.test": {netip.MustParseAddr("127.0.0.1")},
	})
	for _, query := range []string{
		"?dns=" + dnsSrv.addr() + "&check-interval=40ms&check-timeout=100ms",
		"?dns=" + dnsSrv.addr() + "&check-interval=0",
	} {
		nDom, err := ParseNode("tcp://127.0.0.1:0/internal.test:" + portStr + query)
		if err != nil {
			t.Fatal(err)
		}
		svcDom, err := NewService(nDom, baseWithBL, RelayOpts{Splice: false}, defaultSockOpts)
		if err != nil {
			t.Fatal(err)
		}
		if err := svcDom.Listen(); err != nil {
			t.Fatal(err)
		}
		go func(s *Service) { _ = s.Run() }(svcDom)

		c, err := net.DialTimeout("tcp", svcDom.ln.Addr().String(), time.Second)
		if err != nil {
			svcDom.Close()
			t.Fatalf("tcp domain forward (%s) dial failed: %v", query, err)
		}
		got, _ := io.ReadAll(c)
		_ = c.Close()
		svcDom.Close()
		if string(got) != "TCP_OK" {
			t.Fatalf("tcp domain forward (%s) got %q, want TCP_OK", query, string(got))
		}
	}

	// 4. 同一条 baseWithBL 路由上的动态代理节点 (-L socks5://) 仍正常继承 blacklist
	nSocks, err := ParseNode("socks5://127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	svcSocks, err := NewService(nSocks, baseWithBL, RelayOpts{}, defaultSockOpts)
	if err != nil {
		t.Fatal(err)
	}
	if !svcSocks.handler.(*socks5Handler).chain.Blacklist.Contains(netip.MustParseAddr("127.0.0.1")) {
		t.Fatal("dynamic socks5 listener on same route should still inherit global blacklist")
	}
}

func TestSinglePortRangeAndLeadingZeroNormalized(t *testing.T) {
	cases := []struct {
		in   string
		want string
		port uint16
	}{
		{"1.2.3.4:443-443", "1.2.3.4:443", 443},
		{"1.2.3.4:0443", "1.2.3.4:443", 443},
		{"[2001:db8::1]:443-443", "[2001:db8::1]:443", 443},
		{"[2001:db8::1]:0443", "[2001:db8::1]:443", 443},
		{"example.com:443-443", "example.com:443", 443},
		{"example.com:0443", "example.com:443", 443},
		{"[2001:db8::/64]:443-443", "[2001:db8::/64]:443", 443},
	}
	for _, tc := range cases {
		ts, err := parseTargetSpec(tc.in)
		if err != nil {
			t.Fatalf("parseTargetSpec(%q) err: %v", tc.in, err)
		}
		if ts.raw != tc.want || ts.portLo != tc.port || ts.portHi != tc.port {
			t.Fatalf("parseTargetSpec(%q) = %+v, want raw=%q port=%d", tc.in, ts, tc.want, tc.port)
		}
		if !ts.isIPv6CIDR {
			opts := defaultBackendOpts
			opts.CheckInterval = 0
			pool, err := newBackendPool([]string{tc.in}, opts, nil, false, nil)
			if err != nil {
				t.Fatalf("newBackendPool(%q) err: %v", tc.in, err)
			}
			gotAddr, gotPort := pool.dialTarget(pool.nodes[0])
			if gotAddr != tc.want || gotPort != tc.port {
				t.Fatalf("dialTarget(%q) = (%q, %d), want (%q, %d)", tc.in, gotAddr, gotPort, tc.want, tc.port)
			}
		}
	}
	for _, dup := range []string{
		"1.2.3.4:443,1.2.3.4:443-443",
		"1.2.3.4:443,1.2.3.4:0443",
		"[2001:db8::1]:443,[2001:db8::1]:443-443",
	} {
		if _, err := parseAddrList(dup); err == nil {
			t.Fatalf("parseAddrList(%q) expected duplicate error", dup)
		}
	}
	c, err := NewChain([]string{"socks5://127.0.0.1:0443", "socks5://127.0.0.1:1080-1080"}, 0)
	if err != nil {
		t.Fatalf("NewChain normalized port err: %v", err)
	}
	if c.Hops[0].Addr != "127.0.0.1:443" || c.Hops[1].Addr != "127.0.0.1:1080" {
		t.Fatalf("NewChain did not normalize hop addrs: %q, %q", c.Hops[0].Addr, c.Hops[1].Addr)
	}
}

func TestIPPreferModesOrderingAndNetwork(t *testing.T) {
	validModes := map[string]ipPreferMode{
		"":         ipPreferAuto,
		"auto":     ipPreferAuto,
		"v4":       ipPreferV4,
		"ipv4":     ipPreferV4,
		"v6":       ipPreferV6,
		"ipv6":     ipPreferV6,
		"v4only":   ipPreferV4Only,
		"ipv4only": ipPreferV4Only,
		"v6only":   ipPreferV6Only,
		"ipv6only": ipPreferV6Only,
	}
	for raw, want := range validModes {
		got, err := parseIPPrefer(raw)
		if err != nil || got != want {
			t.Fatalf("parseIPPrefer(%q) = (%v, %v), want (%v, nil)", raw, got, err, want)
		}
	}
	if _, err := parseIPPrefer("invalid"); err == nil {
		t.Fatal("expected error for invalid ip-prefer")
	}

	v4a := netip.MustParseAddr("1.1.1.1")
	v4b := netip.MustParseAddr("1.1.1.2")
	v6a := netip.MustParseAddr("2001:db8::1")
	v6b := netip.MustParseAddr("2001:db8::2")

	// v4 优先: v6 在前时自动把 v4 排前面
	o1 := orderResolvedIPs([]netip.Addr{v6a, v4a, v6b}, ipPreferV4, netip.Addr{})
	if len(o1) != 3 || o1[0] != v4a || o1[1] != v6a || o1[2] != v6b {
		t.Fatalf("v4 prefer order = %v, want [%v %v %v]", o1, v4a, v6a, v6b)
	}
	// v4 从故障恢复时立即抢占旧主 v6a
	o2 := orderResolvedIPs([]netip.Addr{v6a, v4a}, ipPreferV4, v6a)
	if len(o2) != 2 || o2[0] != v4a || o2[1] != v6a {
		t.Fatalf("v4 recovery should preempt v6 prevPrimary: got %v", o2)
	}
	// 同为 v4 梯队时保持 prevPrimary 粘性
	o3 := orderResolvedIPs([]netip.Addr{v4b, v4a, v6a}, ipPreferV4, v4a)
	if len(o3) != 3 || o3[0] != v4a || o3[1] != v4b || o3[2] != v6a {
		t.Fatalf("v4 same-tier sticky failed: got %v", o3)
	}
	// v6 优先: v6 在前, v4 在后
	o4 := orderResolvedIPs([]netip.Addr{v4a, v6a, v4b}, ipPreferV6, v4a)
	if len(o4) != 3 || o4[0] != v6a || o4[1] != v4a || o4[2] != v4b {
		t.Fatalf("v6 prefer order = %v, want [%v %v %v]", o4, v6a, v4a, v4b)
	}

	// selectProbeIPs: 超限时保留双栈名额, v4only/v6only 严格过滤
	many := []netip.Addr{
		netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::2"),
		netip.MustParseAddr("2001:db8::3"), netip.MustParseAddr("2001:db8::4"),
		netip.MustParseAddr("2001:db8::5"), netip.MustParseAddr("2001:db8::6"),
		netip.MustParseAddr("2001:db8::7"), netip.MustParseAddr("2001:db8::8"),
		netip.MustParseAddr("2001:db8::9"), v4a, v4b,
	}
	selAuto := selectProbeIPs(many, ipPreferAuto, 8)
	hasV4, hasV6 := false, false
	for _, ip := range selAuto {
		if ip.Is4() {
			hasV4 = true
		} else {
			hasV6 = true
		}
	}
	if len(selAuto) != 8 || !hasV4 || !hasV6 {
		t.Fatalf("selectProbeIPs(auto, 8) should preserve both families, got %v", selAuto)
	}
	selV4Only := selectProbeIPs(many, ipPreferV4Only, 8)
	if len(selV4Only) != 2 || !selV4Only[0].Is4() || !selV4Only[1].Is4() {
		t.Fatalf("selectProbeIPs(v4only) = %v, want only 2 IPv4s", selV4Only)
	}
	selV6Only := selectProbeIPs(many, ipPreferV6Only, 8)
	if len(selV6Only) != 8 {
		t.Fatalf("selectProbeIPs(v6only) len = %d, want 8", len(selV6Only))
	}
	for _, ip := range selV6Only {
		if !ip.Is6() {
			t.Fatalf("selectProbeIPs(v6only) returned non-v6 %v", ip)
		}
	}

	// v4only / v6only 在前台无缓存回落时强制传入 tcp4 / tcp6, 且 lookupIPs 严格过滤协议族
	dnsSrv := startBackendMockDNS(t, map[string][]netip.Addr{
		"dual.test": {v4a, v6a},
	})
	for _, tc := range []struct {
		prefer  string
		wantNet string
		wantIP  netip.Addr
	}{
		{"v4only", "tcp4", v4a},
		{"v6only", "tcp6", v6a},
		{"v4", "", netip.Addr{}},
		{"v6", "", netip.Addr{}},
	} {
		opts := defaultBackendOpts
		opts.CheckInterval = 0
		opts.DNS = dnsSrv.addr()
		opts.IPPrefer = tc.prefer
		pool, err := newBackendPool([]string{"dual.test:443"}, opts, nil, true, nil)
		if err != nil {
			t.Fatalf("newBackendPool(%s) err: %v", tc.prefer, err)
		}
		if tc.wantIP.IsValid() {
			ips, err := pool.lookupIPs(context.Background(), "dual.test")
			if err != nil || len(ips) != 1 || ips[0] != tc.wantIP {
				t.Fatalf("lookupIPs(%s) = (%v, %v), want [%v]", tc.prefer, ips, err, tc.wantIP)
			}
		}
		var gotNet string
		_, _, _, _ = pool.dialCandidate(context.Background(), pool.nodes[0], func(_ context.Context, forceNet, _ string, _ *net.Resolver) (net.Conn, error) {
			gotNet = forceNet
			return nil, context.Canceled
		})
		if gotNet != tc.wantNet {
			t.Fatalf("dialCandidate fallback forceNet(%s) = %q, want %q", tc.prefer, gotNet, tc.wantNet)
		}
	}
}

func TestTCPForwardParamsDoNotLeakToForwardHops(t *testing.T) {
	reg := newBackendPoolRegistry()
	base, err := NewChain([]string{"socks5://127.0.0.1:1080,127.0.0.2:1080"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	base.Timeout = time.Second
	base.Backend = defaultBackendOpts
	base.poolReg = reg

	nSocks, err := ParseNode("socks5://127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	svcSocks, err := NewService(nSocks, base, RelayOpts{}, defaultSockOpts)
	if err != nil {
		t.Fatal(err)
	}

	nTCP, err := ParseNode("tcp://127.0.0.1:0/10.0.0.1:80,10.0.0.2:80?lb=rr&check-interval=0")
	if err != nil {
		t.Fatal(err)
	}
	svcTCP, err := NewService(nTCP, base, RelayOpts{}, defaultSockOpts)
	if err != nil {
		t.Fatal(err)
	}

	th := svcTCP.handler.(*tcpForwardHandler)
	sh := svcSocks.handler.(*socks5Handler)
	if th.pool.lb != LBRoundRobin {
		t.Fatalf("expected tcp target pool lb=rr, got %s", th.pool.lb)
	}
	if len(th.chain.hopPools) != 1 || th.chain.hopPools[0] == nil {
		t.Fatalf("expected 1 hop pool on tcp chain, got %d", len(th.chain.hopPools))
	}
	hopPool := th.chain.hopPools[0]
	if hopPool.lb != LBFailover || !hopPool.bgCheck {
		t.Fatalf("expected -F hop pool to stay lb=failover with bgCheck=true, got lb=%s bgCheck=%v", hopPool.lb, hopPool.bgCheck)
	}
	if hopPool != sh.chain.hopPools[0] {
		t.Fatal("expected -L tcp:// and -L socks5:// on same route to share the same -F hop0 backendPool")
	}
}

func TestCheckIntervalZeroFallbackAndMultiDNSCursor(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	deadDNS := startBackendMockDNS(t, map[string][]netip.Addr{
		"cursor.test": {netip.MustParseAddr("127.0.0.1")},
	})
	deadDNS.setDelay(2 * time.Second)
	goodDNS := startBackendMockDNS(t, map[string][]netip.Addr{
		"cursor.test": {netip.MustParseAddr("127.0.0.1")},
	})

	opts := defaultBackendOpts
	opts.CheckInterval = 0
	opts.DNS = deadDNS.addr() + "," + goodDNS.addr()
	opts.DNSMode = "fastest"
	opts.DNSTimeout = 80 * time.Millisecond

	pool, err := newBackendPool([]string{"cursor.test:" + portStr}, opts, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if pool.bgCheck {
		t.Fatal("expected bgCheck=false when check-interval=0")
	}

	// 多自定义 DNS 游标切换: 首次查询主 DNS 超时后切到备 DNS 并记住游标, 第二次查询毫秒级直连备 DNS
	ips1, err := pool.lookupIPs(context.Background(), "cursor.test")
	if err != nil || len(ips1) != 1 || ips1[0] != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("first lookupIPs failed: ips=%v err=%v", ips1, err)
	}
	start := time.Now()
	ips2, err := pool.lookupIPs(context.Background(), "cursor.test")
	elapsed := time.Since(start)
	if err != nil || len(ips2) != 1 || ips2[0] != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("second lookupIPs failed: ips=%v err=%v", ips2, err)
	}
	if elapsed >= 60*time.Millisecond {
		t.Fatalf("expected second lookup to skip dead primary DNS via cursor, elapsed=%v", elapsed)
	}

	// check-interval=0 前台直连通过 fallbackResolver(已切到 goodDNS)成功且不写入 node.resolved
	ch := &Chain{Timeout: time.Second, Sock: defaultSockOpts}
	pb, err := ch.bindOpts().resolve()
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	conn, err := ch.dialHopPool(ctx, pb, pool)
	cancel()
	if err != nil {
		t.Fatalf("dialHopPool fallback failed: %v", err)
	}
	_ = conn.Close()
	if cur := pool.nodes[0].resolved.Load(); cur != nil {
		t.Fatalf("expected node.resolved to stay nil when check-interval=0, got %+v", cur)
	}
}

func TestProbeDomainFallbackToCachedIPsWhenDNSFails(t *testing.T) {
	lnA, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, _ := net.SplitHostPort(lnA.Addr().String())
	lnB, err := net.Listen("tcp", "127.0.0.2:"+portStr)
	if err != nil {
		lnA.Close()
		t.Skipf("cannot listen on 127.0.0.2:%s: %v", portStr, err)
	}
	defer lnB.Close()

	drainAccept := func(ln net.Listener) {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}
	go drainAccept(lnA)
	go drainAccept(lnB)

	dnsSrv := startBackendMockDNS(t, map[string][]netip.Addr{
		"cached-fb.test": {netip.MustParseAddr("127.0.0.1"), netip.MustParseAddr("127.0.0.2")},
	})

	opts := BackendOpts{
		LB:            "failover",
		CheckInterval: 40 * time.Millisecond,
		CheckTimeout:  100 * time.Millisecond,
		CheckFall:     3,
		CheckRise:     1,
		DNS:           dnsSrv.addr(),
		DNSTimeout:    120 * time.Millisecond,
		DNSTTL:        10 * time.Minute,
	}

	pool, err := newBackendPool([]string{"cached-fb.test:" + portStr}, opts, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	pool.Start()
	defer pool.Stop()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if rt := pool.nodes[0].resolved.Load(); rt != nil && len(rt.addrs) > 0 && rt.addrs[0] == "127.0.0.1:"+portStr {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if rt := pool.nodes[0].resolved.Load(); rt == nil || len(rt.addrs) == 0 || rt.addrs[0] != "127.0.0.1:"+portStr {
		t.Fatalf("initial resolved = %+v, want 127.0.0.1:%s", rt, portStr)
	}

	// 同时关闭主 IP 监听与模拟 DNS 服务器，验证探活在 DNS 重解析失败时仍能切到已缓存的 127.0.0.2
	_ = lnA.Close()
	_ = dnsSrv.pc.Close()

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if rt := pool.nodes[0].resolved.Load(); rt != nil && len(rt.addrs) > 0 && rt.addrs[0] == "127.0.0.2:"+portStr {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if rt := pool.nodes[0].resolved.Load(); rt == nil || len(rt.addrs) == 0 || rt.addrs[0] != "127.0.0.2:"+portStr {
		t.Fatalf("expected fallback to cached 127.0.0.2:%s when DNS fails, got %+v", portStr, rt)
	}
	if !pool.nodes[0].up.Load() {
		t.Fatal("expected node to stay UP after falling back to healthy cached IP")
	}
}

func TestConnectSocks5UserPassOffersOnlyMethod2(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	gotGreeting := make(chan []byte, 1)
	srvErr := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			srvErr <- err
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))

		var hdr [2]byte
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			srvErr <- err
			return
		}
		methods := make([]byte, hdr[1])
		if _, err := io.ReadFull(c, methods); err != nil {
			srvErr <- err
			return
		}
		greet := append([]byte{hdr[0], hdr[1]}, methods...)
		gotGreeting <- greet

		if _, err := c.Write([]byte{5, 2}); err != nil {
			srvErr <- err
			return
		}
		// RFC 1929 user:pass ("alice":"secret")
		var authHdr [2]byte
		if _, err := io.ReadFull(c, authHdr[:]); err != nil {
			srvErr <- err
			return
		}
		u := make([]byte, authHdr[1])
		if _, err := io.ReadFull(c, u); err != nil {
			srvErr <- err
			return
		}
		var plen [1]byte
		if _, err := io.ReadFull(c, plen[:]); err != nil {
			srvErr <- err
			return
		}
		p := make([]byte, plen[0])
		if _, err := io.ReadFull(c, p); err != nil {
			srvErr <- err
			return
		}
		if _, err := c.Write([]byte{1, 0}); err != nil {
			srvErr <- err
			return
		}
		// CONNECT request (127.0.0.1:80 -> 4 + 4 + 2 = 10 bytes)
		var req [10]byte
		if _, err := io.ReadFull(c, req[:]); err != nil {
			srvErr <- err
			return
		}
		_, err = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		srvErr <- err
	}()

	n, err := ParseNode("socks5://alice:secret@" + ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	rawConn, err := net.DialTimeout("tcp", ln.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	_ = rawConn.SetDeadline(time.Now().Add(2 * time.Second))

	if _, err := n.connectSocks5(rawConn, "127.0.0.1:80"); err != nil {
		t.Fatalf("connectSocks5 err: %v", err)
	}
	if err := <-srvErr; err != nil {
		t.Fatalf("mock socks5 server err: %v", err)
	}
	greet := <-gotGreeting
	if len(greet) != 3 || greet[0] != 5 || greet[1] != 1 || greet[2] != 2 {
		t.Fatalf("unexpected SOCKS5 auth greeting %v, want [5 1 2]", greet)
	}
}

func TestCheckModeValidationAndConfig(t *testing.T) {
	if defaultBackendOpts.CheckMode != "tcp" {
		t.Fatalf("expected default check-mode=tcp, got %q", defaultBackendOpts.CheckMode)
	}
	for _, tc := range []struct {
		raw  string
		want checkMode
	}{
		{"", checkModeTCP},
		{"tcp", checkModeTCP},
		{"TCP", checkModeTCP},
		{"icmp", checkModeICMP},
		{"ICMP", checkModeICMP},
	} {
		got, err := parseCheckMode(tc.raw)
		if err != nil || got != tc.want {
			t.Fatalf("parseCheckMode(%q) = (%v, %v), want (%v, nil)", tc.raw, got, err, tc.want)
		}
	}
	for _, bad := range []string{"udp", "http", "ping"} {
		if _, err := parseCheckMode(bad); err == nil {
			t.Fatalf("parseCheckMode(%q) expected error", bad)
		}
	}

	if _, err := NewChain([]string{"socks5://127.0.0.1:1080?check-mode=icmp"}, 0); err != nil {
		t.Fatalf("NewChain valid check-mode=icmp err: %v", err)
	}
	if _, err := NewChain([]string{"socks5://127.0.0.1:1080?check-mode=udp"}, 0); err == nil {
		t.Fatal("NewChain expected error for invalid check-mode=udp")
	}

	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	cfgData := `{"check-mode": "icmp", "Routes": [{"ServeNodes": ["socks5://:0"], "ChainNodes": ["socks5://127.0.0.1:1080,127.0.0.2:1080"]}]}`
	if err := os.WriteFile(cfgPath, []byte(cfgData), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig err: %v", err)
	}
	rd := cfg.apply(RouteDefaults{Backend: defaultBackendOpts}, nil)
	if rd.Backend.CheckMode != "icmp" {
		t.Fatalf("expected JSON check-mode=icmp, got %q", rd.Backend.CheckMode)
	}

	optsTCP := defaultBackendOpts
	optsTCP.CheckMode = "tcp"
	optsICMP := defaultBackendOpts
	optsICMP.CheckMode = "icmp"
	pTCP, err := newBackendPool([]string{"127.0.0.1:1080", "127.0.0.2:1080"}, optsTCP, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	pICMP, err := newBackendPool([]string{"127.0.0.1:1080", "127.0.0.2:1080"}, optsICMP, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if pTCP.key() == pICMP.key() {
		t.Fatal("expected distinct pool keys for check-mode=tcp vs check-mode=icmp")
	}
}

func isICMPPermErr(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, os.ErrPermission) {
		return true
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "operation not permitted") ||
		strings.Contains(s, "permission denied") ||
		strings.Contains(s, "access is denied")
}

func TestICMPChecksumAndProbeLoopback(t *testing.T) {
	// RFC 1071 校验和验证: 写入校验和后整体再次求校验和应为 0
	var pkt [16]byte
	pkt[0] = 8
	binary.BigEndian.PutUint16(pkt[4:6], 0x1234)
	binary.BigEndian.PutUint16(pkt[6:8], 1)
	binary.BigEndian.PutUint64(pkt[8:16], 0x0102030405060708)
	ck := icmpChecksum(pkt[:])
	binary.BigEndian.PutUint16(pkt[2:4], ck)
	if verify := icmpChecksum(pkt[:]); verify != 0 {
		t.Fatalf("icmpChecksum verification failed: got %#x, want 0", verify)
	}

	// 获取一个确定关闭的本地 TCP 端口: TCP 探活必失败, ICMP 探活应通过
	tmpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, closedPort, _ := net.SplitHostPort(tmpLn.Addr().String())
	_ = tmpLn.Close()

	opts := defaultBackendOpts
	opts.CheckMode = "icmp"
	opts.CheckInterval = 40 * time.Millisecond
	opts.CheckTimeout = 500 * time.Millisecond
	opts.CheckFall = 2
	opts.CheckRise = 1

	poolProbe, err := newBackendPool([]string{"127.0.0.1:" + closedPort, "127.0.0.2:" + closedPort}, opts, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := poolProbe.probeICMP(context.Background(), netip.MustParseAddr("127.0.0.1")); err != nil {
		if isICMPPermErr(err) {
			t.Skipf("ICMP probe not permitted in this test environment: %v", err)
		}
		t.Fatalf("probeICMP(127.0.0.1) failed: %v", err)
	}

	// 域名节点在 check-mode=icmp 下，即使目标 TCP 端口未监听，也应通过 ICMP 探活并发布可用 IP
	dnsSrv := startBackendMockDNS(t, map[string][]netip.Addr{
		"icmp-domain.test": {netip.MustParseAddr("127.0.0.1")},
	})
	opts.DNS = dnsSrv.addr()
	opts.DNSTimeout = 500 * time.Millisecond
	opts.DNSTTL = 10 * time.Minute

	domPool, err := newBackendPool([]string{"icmp-domain.test:" + closedPort}, opts, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if domPool.checkMode != checkModeICMP || !domPool.bgCheck {
		t.Fatalf("expected checkMode=icmp and bgCheck=true, got mode=%s bgCheck=%v", domPool.checkMode, domPool.bgCheck)
	}
	domPool.Start()
	defer domPool.Stop()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if rt := domPool.nodes[0].resolved.Load(); rt != nil && len(rt.addrs) == 1 && rt.addrs[0] == "127.0.0.1:"+closedPort {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	rt := domPool.nodes[0].resolved.Load()
	if rt == nil || len(rt.addrs) != 1 || rt.addrs[0] != "127.0.0.1:"+closedPort {
		t.Fatalf("expected ICMP domain probe to publish 127.0.0.1:%s despite closed TCP port, got %+v", closedPort, rt)
	}
	if !domPool.nodes[0].up.Load() {
		t.Fatal("expected domain node UP under ICMP check mode")
	}
}

func TestLookupIPsParallelMultiDNSRace(t *testing.T) {
	// 1. 慢/故障主 DNS + 快备 DNS: 首次并行解析即在毫秒级返回，不串行等待主 DNS 超时
	slowDNS := startBackendMockDNS(t, map[string][]netip.Addr{
		"parallel.test": {netip.MustParseAddr("127.0.0.1")},
	})
	slowDNS.setDelay(2 * time.Second)
	fastDNS := startBackendMockDNS(t, map[string][]netip.Addr{
		"parallel.test": {netip.MustParseAddr("127.0.0.2")},
	})

	opts := defaultBackendOpts
	opts.CheckInterval = 0
	opts.DNS = slowDNS.addr() + "," + fastDNS.addr()
	opts.DNSMode = "fastest"
	opts.DNSTimeout = 500 * time.Millisecond

	pool, err := newBackendPool([]string{"parallel.test:8388"}, opts, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	ips, err := pool.lookupIPs(context.Background(), "parallel.test")
	elapsed := time.Since(start)
	if err != nil || len(ips) != 1 || ips[0] != netip.MustParseAddr("127.0.0.2") {
		t.Fatalf("parallel lookupIPs = (%v, %v), want [127.0.0.2]", ips, err)
	}
	if elapsed >= 200*time.Millisecond {
		t.Fatalf("expected parallel DNS race to finish fast without waiting for slowDNS, elapsed=%v", elapsed)
	}
	if idx := pool.dnsIdx.Load(); idx != 1 {
		t.Fatalf("expected dnsIdx updated to fastDNS (1), got %d", idx)
	}

	// 2. 一个 DNS 快速返回空记录(错误) + 另一个 DNS 稍慢返回有效 IP: 不因快错误提前失败
	emptyDNS := startBackendMockDNS(t, map[string][]netip.Addr{})
	okDNS := startBackendMockDNS(t, map[string][]netip.Addr{
		"partial-err.test": {netip.MustParseAddr("127.0.0.3")},
	})
	okDNS.setDelay(25 * time.Millisecond)

	opts2 := defaultBackendOpts
	opts2.CheckInterval = 0
	opts2.DNS = emptyDNS.addr() + "," + okDNS.addr()
	opts2.DNSMode = "fastest"
	opts2.DNSTimeout = 500 * time.Millisecond

	pool2, err := newBackendPool([]string{"partial-err.test:8388"}, opts2, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	ips2, err := pool2.lookupIPs(context.Background(), "partial-err.test")
	if err != nil || len(ips2) != 1 || ips2[0] != netip.MustParseAddr("127.0.0.3") {
		t.Fatalf("parallel lookupIPs with fast error = (%v, %v), want [127.0.0.3]", ips2, err)
	}
}

func TestProbeDomainKeepsReachableOldIPWhenNewIPUnreachable(t *testing.T) {
	lnOld, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer lnOld.Close()
	_, portStr, _ := net.SplitHostPort(lnOld.Addr().String())

	// 预先测试 127.0.0.2 绑定能力并立即关闭，确保新 IP 初始不可达
	lnProbeNew, err := net.Listen("tcp", "127.0.0.2:"+portStr)
	if err != nil {
		t.Skipf("cannot listen on 127.0.0.2:%s: %v", portStr, err)
	}
	_ = lnProbeNew.Close()

	drainAccept := func(ln net.Listener) {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}
	go drainAccept(lnOld)

	dnsSrv := startBackendMockDNS(t, map[string][]netip.Addr{
		"keep-old.test": {netip.MustParseAddr("127.0.0.1")},
	})

	opts := BackendOpts{
		LB:            "failover",
		CheckMode:     "tcp",
		CheckInterval: 40 * time.Millisecond,
		CheckTimeout:  100 * time.Millisecond,
		CheckFall:     2,
		CheckRise:     1,
		DNS:           dnsSrv.addr(),
		DNSTimeout:    300 * time.Millisecond,
		DNSTTL:        80 * time.Millisecond,
	}

	pool, err := newBackendPool([]string{"keep-old.test:" + portStr}, opts, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	pool.Start()
	defer pool.Stop()

	// 1. 首次探活确认选中旧 IP 127.0.0.1
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if rt := pool.nodes[0].resolved.Load(); rt != nil && len(rt.addrs) == 1 && rt.addrs[0] == "127.0.0.1:"+portStr {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if rt := pool.nodes[0].resolved.Load(); rt == nil || len(rt.addrs) != 1 || rt.addrs[0] != "127.0.0.1:"+portStr {
		t.Fatalf("initial resolved = %+v, want 127.0.0.1:%s", rt, portStr)
	}

	// 2. DNS 切换到不通的新 IP 127.0.0.2，等待超过 TTL 触发刷新后仍应复测并保底旧 IP 127.0.0.1
	qBefore := dnsSrv.queries.Load()
	dnsSrv.setRecord("keep-old.test", []netip.Addr{netip.MustParseAddr("127.0.0.2")})
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if dnsSrv.queries.Load() >= qBefore+2 {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if dnsSrv.queries.Load() <= qBefore {
		t.Fatal("expected DNS refresh after TTL expiry")
	}
	if rt := pool.nodes[0].resolved.Load(); rt == nil || len(rt.addrs) != 1 || rt.addrs[0] != "127.0.0.1:"+portStr {
		t.Fatalf("expected unreachable new IP to keep reachable old IP 127.0.0.1:%s, got %+v", portStr, rt)
	}
	if !pool.nodes[0].up.Load() {
		t.Fatal("expected node to stay UP while previous IP remains reachable")
	}

	// 3. 新 IP 127.0.0.2 恢复监听后，下一轮探活应自动切到新 IP
	lnNew, err := net.Listen("tcp", "127.0.0.2:"+portStr)
	if err != nil {
		t.Fatalf("failed to start listener on new IP 127.0.0.2:%s: %v", portStr, err)
	}
	defer lnNew.Close()
	go drainAccept(lnNew)

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if rt := pool.nodes[0].resolved.Load(); rt != nil && len(rt.addrs) == 1 && rt.addrs[0] == "127.0.0.2:"+portStr {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if rt := pool.nodes[0].resolved.Load(); rt == nil || len(rt.addrs) != 1 || rt.addrs[0] != "127.0.0.2:"+portStr {
		t.Fatalf("expected switch to recovered new IP 127.0.0.2:%s, got %+v", portStr, rt)
	}

	// 4. 新旧 IP 全部断开后，应按 check-fall 标为 DOWN 并清空 resolved
	_ = lnNew.Close()
	_ = lnOld.Close()
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !pool.nodes[0].up.Load() && pool.nodes[0].resolved.Load() == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if pool.nodes[0].up.Load() || pool.nodes[0].resolved.Load() != nil {
		t.Fatalf("expected node DOWN and resolved=nil when all IPs fail, up=%v resolved=%+v", pool.nodes[0].up.Load(), pool.nodes[0].resolved.Load())
	}
}

func TestDNSModeValidationAndMergeDedup(t *testing.T) {
	if defaultBackendOpts.DNSMode != "merge" {
		t.Fatalf("expected default dns-mode=merge, got %q", defaultBackendOpts.DNSMode)
	}
	for _, tc := range []struct {
		raw  string
		want dnsMode
	}{
		{"", dnsModeMerge},
		{"merge", dnsModeMerge},
		{"MERGE", dnsModeMerge},
		{"fastest", dnsModeFastest},
		{"FASTEST", dnsModeFastest},
	} {
		got, err := parseDNSMode(tc.raw)
		if err != nil || got != tc.want {
			t.Fatalf("parseDNSMode(%q) = (%v, %v), want (%v, nil)", tc.raw, got, err, tc.want)
		}
	}
	for _, bad := range []string{"first", "all", "serial"} {
		if _, err := parseDNSMode(bad); err == nil {
			t.Fatalf("parseDNSMode(%q) expected error", bad)
		}
	}

	if _, err := NewChain([]string{"socks5://127.0.0.1:1080?dns-mode=fastest"}, 0); err != nil {
		t.Fatalf("NewChain valid dns-mode=fastest err: %v", err)
	}
	if _, err := NewChain([]string{"socks5://127.0.0.1:1080?dns-mode=invalid"}, 0); err == nil {
		t.Fatal("NewChain expected error for invalid dns-mode")
	}

	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	cfgData := `{"dns-mode": "fastest", "Routes": [{"ServeNodes": ["socks5://:0"], "ChainNodes": ["socks5://example.com:1080"]}]}`
	if err := os.WriteFile(cfgPath, []byte(cfgData), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig err: %v", err)
	}
	rd := cfg.apply(RouteDefaults{Backend: defaultBackendOpts}, nil)
	if rd.Backend.DNSMode != "fastest" {
		t.Fatalf("expected JSON dns-mode=fastest, got %q", rd.Backend.DNSMode)
	}

	optsMerge := defaultBackendOpts
	optsMerge.DNSMode = "merge"
	optsFast := defaultBackendOpts
	optsFast.DNSMode = "fastest"
	pM, err := newBackendPool([]string{"example.com:1080"}, optsMerge, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	pF, err := newBackendPool([]string{"example.com:1080"}, optsFast, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if pM.key() == pF.key() {
		t.Fatal("expected distinct pool keys for dns-mode=merge vs dns-mode=fastest")
	}

	// 1. 默认 merge 模式: 等待全部 DNS 返回并合并去重
	ip1 := netip.MustParseAddr("127.0.0.1")
	ip2 := netip.MustParseAddr("127.0.0.2")
	ip3 := netip.MustParseAddr("127.0.0.3")
	dnsA := startBackendMockDNS(t, map[string][]netip.Addr{
		"merge.test": {ip1, ip2},
	})
	dnsB := startBackendMockDNS(t, map[string][]netip.Addr{
		"merge.test": {ip2, ip3},
	})
	dnsB.setDelay(30 * time.Millisecond)

	opts1 := defaultBackendOpts
	opts1.CheckInterval = 0
	opts1.DNS = dnsA.addr() + "," + dnsB.addr()
	opts1.DNSTimeout = 500 * time.Millisecond

	pool1, err := newBackendPool([]string{"merge.test:8388"}, opts1, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if pool1.dnsMode != dnsModeMerge {
		t.Fatalf("expected default dnsMode=merge, got %s", pool1.dnsMode)
	}
	start := time.Now()
	ips1, err := pool1.lookupIPs(context.Background(), "merge.test")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("merge lookupIPs err: %v", err)
	}
	if len(ips1) != 3 {
		t.Fatalf("expected 3 deduplicated merged IPs, got %v", ips1)
	}
	seen := make(map[netip.Addr]bool, 3)
	for _, ip := range ips1 {
		seen[ip] = true
	}
	if !seen[ip1] || !seen[ip2] || !seen[ip3] {
		t.Fatalf("merged IPs missing expected addresses: got %v", ips1)
	}
	if elapsed >= 300*time.Millisecond {
		t.Fatalf("merge mode should finish as soon as all DNS reply without waiting full DNSTimeout, elapsed=%v", elapsed)
	}

	// 2. merge 模式下部分 DNS 超时时，超时点仍返回已从健康 DNS 收到的有效 IP
	deadDNS := startBackendMockDNS(t, map[string][]netip.Addr{
		"partial-timeout.test": {ip1},
	})
	deadDNS.setDelay(2 * time.Second)
	liveDNS := startBackendMockDNS(t, map[string][]netip.Addr{
		"partial-timeout.test": {ip3},
	})

	opts2 := defaultBackendOpts
	opts2.CheckInterval = 0
	opts2.DNS = deadDNS.addr() + "," + liveDNS.addr()
	opts2.DNSTimeout = 80 * time.Millisecond

	pool2, err := newBackendPool([]string{"partial-timeout.test:8388"}, opts2, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	ips2, err := pool2.lookupIPs(context.Background(), "partial-timeout.test")
	if err != nil || len(ips2) != 1 || ips2[0] != ip3 {
		t.Fatalf("merge mode with partial DNS timeout = (%v, %v), want [%v]", ips2, err, ip3)
	}
	if idx := pool2.dnsIdx.Load(); idx != 1 {
		t.Fatalf("expected dnsIdx updated to liveDNS (1), got %d", idx)
	}
}

func TestProbeDomainKeepsResolvedUntilCheckFallAndClearsOnDown(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	dnsSrv := startBackendMockDNS(t, map[string][]netip.Addr{
		"fall-cache.test": {netip.MustParseAddr("127.0.0.1")},
	})

	opts := BackendOpts{
		LB:            "failover",
		CheckMode:     "tcp",
		CheckInterval: 100 * time.Millisecond,
		CheckTimeout:  60 * time.Millisecond,
		CheckFall:     3,
		CheckRise:     2,
		DNS:           dnsSrv.addr(),
		DNSTimeout:    200 * time.Millisecond,
		DNSTTL:        10 * time.Minute,
	}

	pool, err := newBackendPool([]string{"fall-cache.test:" + portStr}, opts, nil, true, nil)
	if err != nil {
		ln.Close()
		t.Fatal(err)
	}
	pool.Start()
	defer pool.Stop()

	// 1. 首次探活确认 UP 且发布 127.0.0.1
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if rt := pool.nodes[0].resolved.Load(); rt != nil && len(rt.addrs) == 1 && rt.addrs[0] == "127.0.0.1:"+portStr {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if rt := pool.nodes[0].resolved.Load(); rt == nil || len(rt.addrs) != 1 || rt.addrs[0] != "127.0.0.1:"+portStr {
		ln.Close()
		t.Fatalf("initial resolved = %+v, want 127.0.0.1:%s", rt, portStr)
	}

	// 2. 断开监听: 第 1 次失败会触发步骤 3 重解析 DNS (queries 递增), 但未达 check-fall=3 前应保留旧 resolved
	qBefore := dnsSrv.queries.Load()
	_ = ln.Close()

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if dnsSrv.queries.Load() > qBefore {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if dnsSrv.queries.Load() <= qBefore {
		t.Fatal("expected DNS re-resolve on first probe failure")
	}
	// 等极短时间让第 1 轮失败收尾, 此时仍远未到第 3 轮失败
	time.Sleep(15 * time.Millisecond)
	if !pool.nodes[0].up.Load() {
		t.Fatal("expected node to stay UP after only 1 failure (check-fall=3)")
	}
	if rt := pool.nodes[0].resolved.Load(); rt == nil || len(rt.addrs) != 1 || rt.addrs[0] != "127.0.0.1:"+portStr {
		t.Fatalf("expected resolved cache preserved before reaching check-fall, got %+v", rt)
	}

	// 3. 等待连续失败满 check-fall=3 后, 节点应标 DOWN 且清空 resolved
	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !pool.nodes[0].up.Load() {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if pool.nodes[0].up.Load() {
		t.Fatal("expected node DOWN after check-fall consecutive failures")
	}
	if rt := pool.nodes[0].resolved.Load(); rt != nil {
		t.Fatalf("expected resolved=nil after marking DOWN, got %+v", rt)
	}

	// 4. DOWN 状态下测试半恢复(check-rise=2): 仅放行 1 次探活连接后立即关闭监听,
	//    第 1 轮写入 resolved 但仍为 DOWN, 第 2 轮失败后应立即清空 resolved 不残留失效 IP
	lnOnce, err := net.Listen("tcp", "127.0.0.1:"+portStr)
	if err != nil {
		t.Skipf("cannot re-bind 127.0.0.1:%s for half-recovery check: %v", portStr, err)
	}
	accepted := make(chan struct{})
	go func() {
		defer close(accepted)
		c, err := lnOnce.Accept()
		if err == nil {
			_ = c.Close()
		}
		_ = lnOnce.Close()
	}()

	select {
	case <-accepted:
	case <-time.After(2 * time.Second):
		_ = lnOnce.Close()
		t.Fatal("timed out waiting for single half-recovery probe")
	}

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !pool.nodes[0].up.Load() && pool.nodes[0].resolved.Load() == nil {
			// 确认至少走过下一轮失败清理(等待略超 1 个 CheckInterval 后再核对稳定状态)
			time.Sleep(120 * time.Millisecond)
			if !pool.nodes[0].up.Load() && pool.nodes[0].resolved.Load() == nil {
				return
			}
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatalf("expected DOWN node to clear resolved after failed half-recovery, up=%v resolved=%+v", pool.nodes[0].up.Load(), pool.nodes[0].resolved.Load())
}

func TestBackendPoolConcurrentStartStop(t *testing.T) {
	opts := defaultBackendOpts
	opts.CheckInterval = 20 * time.Millisecond
	opts.CheckTimeout = 50 * time.Millisecond
	pool, err := newBackendPool([]string{"127.0.0.1:1", "127.0.0.2:1"}, opts, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for g := 0; g < 6; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 15; i++ {
				pool.Start()
				time.Sleep(time.Millisecond)
				pool.Stop()
			}
		}()
	}
	wg.Wait()
	pool.Stop()
}
