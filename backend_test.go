package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"strconv"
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
		addr, port, err := pPort.dialTarget(context.Background(), pPort.nodes[0])
		if err != nil {
			t.Fatal(err)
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
	firstAddr, firstPort, err := pOnce.dialTarget(context.Background(), pOnce.nodes[0])
	if err != nil || firstPort != 8388 {
		t.Fatalf("dialTarget ipv6-rand=1 failed: %q %d %v", firstAddr, firstPort, err)
	}
	firstHost, _, _ := net.SplitHostPort(firstAddr)
	firstIP := netip.MustParseAddr(firstHost)
	if !prefix.Contains(firstIP) {
		t.Fatalf("generated IP %s not in prefix %s", firstIP, prefix)
	}
	for i := 0; i < 20; i++ {
		a, _, err := pOnce.dialTarget(context.Background(), pOnce.nodes[0])
		if err != nil {
			t.Fatal(err)
		}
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
		addr, port, err := pPool.dialTarget(context.Background(), pPool.nodes[0])
		if err != nil || port != 8388 {
			t.Fatalf("dialTarget ipv6-rand=4 failed: %q %d %v", addr, port, err)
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
		addr, port, err := pConn.dialTarget(context.Background(), pConn.nodes[0])
		if err != nil {
			t.Fatal(err)
		}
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
		if rt := pool.nodes[0].resolved.Load(); rt != nil && rt.addr == "127.0.0.1:"+portStr {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if got, _, err := pool.dialTarget(context.Background(), pool.nodes[0]); err != nil || got != "127.0.0.1:"+portStr {
		t.Fatalf("initial resolved addr = %q (err=%v), want 127.0.0.1:%s", got, err, portStr)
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
		if rt := pool.nodes[0].resolved.Load(); rt != nil && rt.addr == "127.0.0.2:"+portStr {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got, _, err := pool.dialTarget(context.Background(), pool.nodes[0]); err != nil || got != "127.0.0.2:"+portStr {
		t.Fatalf("expected immediate re-resolve to 127.0.0.2:%s, got %q (err=%v)", portStr, got, err)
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

func TestCheckIntervalZeroMultiIPDomainFallback(t *testing.T) {
	ln1, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, portStr, _ := net.SplitHostPort(ln1.Addr().String())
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
	defer ln1.Close()

	// 127.0.0.2:portStr 未监听(首 IP 不可达), 127.0.0.1:portStr 正常监听(备选 IP 可达)
	dnsSrv := startBackendMockDNS(t, map[string][]netip.Addr{
		"multi.test": {netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.1")},
	})

	opts := defaultBackendOpts
	opts.CheckInterval = 0
	opts.ConnectTimeout = 150 * time.Millisecond
	opts.DNS = dnsSrv.addr()
	opts.DNSTimeout = 500 * time.Millisecond
	opts.DNSTTL = 10 * time.Minute

	pool, err := newBackendPool([]string{"multi.test:" + portStr}, opts, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	if pool.bgCheck {
		t.Fatal("expected bgCheck=false when check-interval=0")
	}

	ch := &Chain{Timeout: 2 * time.Second, Sock: defaultSockOpts}
	pb, err := ch.bindOpts().resolve()
	if err != nil {
		t.Fatal(err)
	}

	// 1. 首条连接: 跳过不可达的 127.0.0.2 自动回退到 127.0.0.1 并成功建连, 且提升为缓存首选 IP
	ctx1, cancel1 := context.WithTimeout(context.Background(), ch.Timeout)
	c1, err := ch.dialHopPool(ctx1, pb, pool)
	cancel1()
	if err != nil {
		t.Fatalf("conn1 expected fallback to 127.0.0.1, got: %v", err)
	}
	got1, _ := io.ReadAll(c1)
	_ = c1.Close()
	if string(got1) != "IP1" {
		t.Fatalf("conn1 got %q, want IP1", string(got1))
	}
	if rt := pool.nodes[0].resolved.Load(); rt == nil || rt.ip != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("expected 127.0.0.1 promoted to cached preferred IP, got %+v", rt)
	}

	// 2. 第二条连接: 直接复用已提升的 127.0.0.1 缓存, 不新增 DNS 查询
	qBefore := dnsSrv.queries.Load()
	ctx2, cancel2 := context.WithTimeout(context.Background(), ch.Timeout)
	c2, err := ch.dialHopPool(ctx2, pb, pool)
	cancel2()
	if err != nil {
		t.Fatalf("conn2 failed: %v", err)
	}
	got2, _ := io.ReadAll(c2)
	_ = c2.Close()
	if string(got2) != "IP1" {
		t.Fatalf("conn2 got %q, want IP1", string(got2))
	}
	if qAfter := dnsSrv.queries.Load(); qAfter != qBefore {
		t.Fatalf("expected zero extra DNS queries during TTL, grew %d -> %d", qBefore, qAfter)
	}

	// 3. 模拟 DDNS 切换: 若环境允许绑定 127.0.0.2, 关掉 127.0.0.1 并将 DNS 切到 127.0.0.3 -> 127.0.0.2,
	//    验证缓存中全部 IP 失效后会在同一条连接内立即重解析并切到新 IP
	ln2, err2 := net.Listen("tcp", "127.0.0.2:"+portStr)
	if err2 != nil {
		return
	}
	defer ln2.Close()
	go serveTag(ln2, "IP2")

	// 关掉 ln1 并将 DNS 更新为 127.0.0.3(未监听) + 127.0.0.2(已监听); 同时预置缓存为仅含 127.0.0.1 触发全失败重解析
	_ = ln1.Close()
	pool.nodes[0].resolved.Store(&resolvedTarget{
		ip:       netip.MustParseAddr("127.0.0.1"),
		addr:     "127.0.0.1:" + portStr,
		ips:      []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		expireAt: time.Now().Add(10 * time.Minute).UnixNano(),
	})
	dnsSrv.setRecord("multi.test", []netip.Addr{netip.MustParseAddr("127.0.0.3"), netip.MustParseAddr("127.0.0.2")})

	ctx3, cancel3 := context.WithTimeout(context.Background(), ch.Timeout)
	c3, err := ch.dialHopPool(ctx3, pb, pool)
	cancel3()
	if err != nil {
		t.Fatalf("conn3 expected cache invalidation + re-resolve fallback to 127.0.0.2, got: %v", err)
	}
	got3, _ := io.ReadAll(c3)
	_ = c3.Close()
	if string(got3) != "IP2" {
		t.Fatalf("conn3 got %q, want IP2", string(got3))
	}
	if rt := pool.nodes[0].resolved.Load(); rt == nil || rt.ip != netip.MustParseAddr("127.0.0.2") {
		t.Fatalf("expected 127.0.0.2 promoted after re-resolve, got %+v", rt)
	}
}

func TestCheckIntervalZeroSingleCachedIPBlackholeReresolve(t *testing.T) {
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
				_, _ = io.WriteString(c, "NEW_DDNS_IP")
			}(c)
		}
	}()

	// DNS 已切换到新 IP (127.0.0.1), 但本地缓存仍保留单个旧黑洞 IP (198.51.100.1)
	dnsSrv := startBackendMockDNS(t, map[string][]netip.Addr{
		"ddns.test": {netip.MustParseAddr("127.0.0.1")},
	})

	opts := defaultBackendOpts
	opts.CheckInterval = 0
	opts.ConnectTimeout = 120 * time.Millisecond
	opts.DNS = dnsSrv.addr()
	opts.DNSTimeout = 500 * time.Millisecond
	opts.DNSTTL = 10 * time.Minute

	pool, err := newBackendPool([]string{"ddns.test:" + portStr}, opts, nil, true, nil)
	if err != nil {
		t.Fatal(err)
	}
	staleIP := netip.MustParseAddr("198.51.100.1")
	staleAddr := net.JoinHostPort(staleIP.String(), portStr)
	pool.nodes[0].resolved.Store(&resolvedTarget{
		ip:       staleIP,
		addr:     staleAddr,
		ips:      []netip.Addr{staleIP},
		expireAt: time.Now().Add(10 * time.Minute).UnixNano(),
	})

	// 模拟旧缓存 IP 丢包黑洞: 一直阻塞直到 ipCtx 超时; 新 IP 正常建连。
	// 若首轮单缓存 IP 未套用 ConnectTimeout, 此处会卡满整个 1.5s 总超时而无法进入 pass==1 重解析。
	var triedStale, triedFresh atomic.Int32
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()

	start := time.Now()
	conn, dialed, _, err := pool.dialCandidate(ctx, pool.nodes[0], func(ipCtx context.Context, addr string, _ uint16) (net.Conn, error) {
		if addr == staleAddr {
			triedStale.Add(1)
			<-ipCtx.Done()
			return nil, ipCtx.Err()
		}
		triedFresh.Add(1)
		return (&net.Dialer{}).DialContext(ipCtx, "tcp", addr)
	})
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("expected single cached blackhole IP to time out at ConnectTimeout and re-resolve to 127.0.0.1, got: %v (elapsed=%s)", err, elapsed)
	}
	got, _ := io.ReadAll(conn)
	_ = conn.Close()

	if string(got) != "NEW_DDNS_IP" {
		t.Fatalf("got %q, want NEW_DDNS_IP", string(got))
	}
	if dialed != "127.0.0.1:"+portStr {
		t.Fatalf("dialed %q, want 127.0.0.1:%s", dialed, portStr)
	}
	if triedStale.Load() != 1 || triedFresh.Load() != 1 {
		t.Fatalf("tried stale=%d fresh=%d, want 1 and 1", triedStale.Load(), triedFresh.Load())
	}
	if elapsed > 900*time.Millisecond {
		t.Fatalf("single cached IP blackhole fallback took %s, expected near ConnectTimeout (120ms)", elapsed)
	}
	if rt := pool.nodes[0].resolved.Load(); rt == nil || rt.ip != netip.MustParseAddr("127.0.0.1") {
		t.Fatalf("expected cache updated to 127.0.0.1, got %+v", rt)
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
