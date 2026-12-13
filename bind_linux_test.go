//go:build linux

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestBindOptsMarkLinuxControl(t *testing.T) {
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

	d := &net.Dialer{}
	const wantMark = 0x123
	netw, err := (BindOpts{Mark: wantMark}).configureDialer(d, ln.Addr().String())
	if err != nil {
		t.Fatalf("BindOpts.configureDialer failed: %v", err)
	}
	if d.Control == nil {
		t.Fatal("expected non-nil Dialer.Control when Mark != 0")
	}

	conn, err := d.Dial(netw, ln.Addr().String())
	if err != nil {
		// 非特权用户无 CAP_NET_ADMIN 时内核会返回 EPERM, 同样证明 SO_MARK 已触发
		if errors.Is(err, syscall.EPERM) {
			t.Logf("SO_MARK returned EPERM without CAP_NET_ADMIN (expected in unprivileged env)")
			return
		}
		t.Fatalf("dial with SO_MARK failed unexpectedly: %v", err)
	}
	defer conn.Close()

	tc := conn.(*net.TCPConn)
	rc, err := tc.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var (
		gotMark int
		getErr  error
	)
	if err := rc.Control(func(fd uintptr) {
		gotMark, getErr = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_MARK)
	}); err != nil {
		t.Fatal(err)
	}
	if getErr != nil {
		t.Fatalf("GetsockoptInt(SO_MARK) failed: %v", getErr)
	}
	if gotMark != wantMark {
		t.Fatalf("socket SO_MARK = %#x, want %#x", gotMark, wantMark)
	}
}

func TestSingleStackLAddrFallbackToDefaultAndBlacklistDenyV6(t *testing.T) {
	ln4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln4.Close()
	go func() {
		for {
			c, err := ln4.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, port4, _ := net.SplitHostPort(ln4.Addr().String())

	ln6, err6 := net.Listen("tcp6", "[::1]:0")
	var port6 string
	if err6 == nil {
		defer ln6.Close()
		go func() {
			for {
				c, err := ln6.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
		_, port6, _ = net.SplitHostPort(ln6.Addr().String())
	}

	records := map[string][]netip.Addr{
		"v4.example":   {netip.MustParseAddr("127.0.0.1")},
		"v6.example":   {netip.MustParseAddr("::1")},
		"dual.example": {netip.MustParseAddr("::1"), netip.MustParseAddr("127.0.0.1")},
	}
	res, _ := startMockDNS(t, records)

	// 1. 仅指定 IPv4 laddr 且无黑名单: v4 走 127.0.0.1, v6 走系统默认 IPv6 正常连通
	chDefaultV6 := &Chain{
		Timeout:  2 * time.Second,
		Sock:     defaultSockOpts,
		Bind:     BindOpts{LAddr: "127.0.0.1"},
		resolver: res,
	}
	c4, err := chDefaultV6.Dial(context.Background(), "v4.example:"+port4)
	if err != nil {
		t.Fatalf("v4.example with v4 laddr failed: %v", err)
	}
	lhost4, _, _ := net.SplitHostPort(c4.LocalAddr().String())
	c4.Close()
	if lhost4 != "127.0.0.1" {
		t.Fatalf("v4.example local = %s, want 127.0.0.1", lhost4)
	}
	if ln6 != nil {
		// 纯 IPv6 字面量与纯 IPv6 域名均走系统默认 IPv6 成功连接
		for _, target := range []string{ln6.Addr().String(), "v6.example:" + port6} {
			c6, err := chDefaultV6.Dial(context.Background(), target)
			if err != nil {
				t.Fatalf("%s with v4-only laddr should fall back to default IPv6, got: %v", target, err)
			}
			c6.Close()
		}
	}

	// 2. 不想走默认 IPv6 时用 blacklist 写 deny ::/0:
	//    纯 IPv6 字面量与纯 IPv6 域名返回 errBlacklisted; 双栈域名自动跳过 IPv6 并绑定 127.0.0.1 连 IPv4
	blPath := writeTempBlacklist(t, "deny_v6.txt", "deny ::/0\n")
	bl, err := LoadIPBlacklist(blPath)
	if err != nil {
		t.Fatal(err)
	}
	chDenyV6 := &Chain{
		Timeout:   2 * time.Second,
		Retries:   2,
		Sock:      defaultSockOpts,
		Bind:      BindOpts{LAddr: "127.0.0.1"},
		Blacklist: bl,
		resolver:  res,
	}
	if _, err := chDenyV6.Dial(context.Background(), "[::1]:443"); !errors.Is(err, errBlacklisted) {
		t.Fatalf("v6 literal with deny ::/0: got %v, want errBlacklisted", err)
	}
	if ln6 != nil {
		if _, err := chDenyV6.Dial(context.Background(), "v6.example:443"); !errors.Is(err, errBlacklisted) {
			t.Fatalf("v6 domain with deny ::/0: got %v, want errBlacklisted", err)
		}
	}
	cDual, err := chDenyV6.Dial(context.Background(), "dual.example:"+port4)
	if err != nil {
		t.Fatalf("dual.example with v4 laddr + deny ::/0 failed: %v", err)
	}
	lhostDual, _, _ := net.SplitHostPort(cDual.LocalAddr().String())
	cDual.Close()
	if lhostDual != "127.0.0.1" {
		t.Fatalf("dual.example local = %s, want 127.0.0.1", lhostDual)
	}
}

func TestDualStackLAddrLinuxBindAndBlacklistOrder(t *testing.T) {
	ln4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln4.Close()
	go func() {
		for {
			c, err := ln4.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, port4, _ := net.SplitHostPort(ln4.Addr().String())

	blPath := writeTempBlacklist(t, "bl.txt", "deny 10.0.0.0/8\ndeny fc00::/7\n")
	bl, err := LoadIPBlacklist(blPath)
	if err != nil {
		t.Fatal(err)
	}

	records := map[string][]netip.Addr{
		"blocked-all.example": {netip.MustParseAddr("10.1.2.3"), netip.MustParseAddr("fc00::1")},
		"mixed-v4.example":    {netip.MustParseAddr("fc00::1"), netip.MustParseAddr("127.0.0.1")},
	}

	// 若当前环境支持 IPv6 loopback, 同时验证双栈 Control 绑定到 ::1
	ln6, err6 := net.Listen("tcp6", "[::1]:0")
	var port6 string
	if err6 == nil {
		defer ln6.Close()
		go func() {
			for {
				c, err := ln6.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
		_, port6, _ = net.SplitHostPort(ln6.Addr().String())
		records["mixed-v6.example"] = []netip.Addr{netip.MustParseAddr("10.1.2.3"), netip.MustParseAddr("::1")}
	}

	res, _ := startMockDNS(t, records)
	ch := &Chain{
		Timeout:   2 * time.Second,
		Sock:      defaultSockOpts,
		Bind:      BindOpts{LAddr: "127.0.0.1,::1"},
		Blacklist: bl,
		resolver:  res,
	}

	// 1. 黑名单校验在双栈 Bind 之前执行: 全黑名单域名返回 errBlacklisted
	if _, err := ch.Dial(context.Background(), "blocked-all.example:443"); !errors.Is(err, errBlacklisted) {
		t.Fatalf("blocked-all.example: got %v, want errBlacklisted", err)
	}

	// 2. 双栈域名(IPv6 命中黑名单, IPv4 允许): 过滤 fc00::1 后经 Control Bind(127.0.0.1) 成功连接
	c4, err := ch.Dial(context.Background(), "mixed-v4.example:"+port4)
	if err != nil {
		t.Fatalf("mixed-v4.example dial failed: %v", err)
	}
	lhost4, _, _ := net.SplitHostPort(c4.LocalAddr().String())
	c4.Close()
	if lhost4 != "127.0.0.1" {
		t.Fatalf("v4 local bind = %s, want 127.0.0.1", lhost4)
	}

	// 3. 双栈域名(IPv4 命中黑名单, IPv6 允许): 过滤 10.1.2.3 后经 Control Bind(::1) 成功连接
	if ln6 != nil {
		c6, err := ch.Dial(context.Background(), "mixed-v6.example:"+port6)
		if err != nil {
			t.Fatalf("mixed-v6.example dial failed: %v", err)
		}
		lhost6, _, _ := net.SplitHostPort(c6.LocalAddr().String())
		c6.Close()
		if lhost6 != "::1" {
			t.Fatalf("v6 local bind = %s, want ::1", lhost6)
		}
	}
}

func TestDualStackLAddrConcurrentRace(t *testing.T) {
	ln4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln4.Close()
	go func() {
		for {
			c, err := ln4.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()
	_, port4, _ := net.SplitHostPort(ln4.Addr().String())

	res, _ := startMockDNS(t, map[string][]netip.Addr{
		"concurrent.example": {netip.MustParseAddr("127.0.0.1")},
	})

	ch := &Chain{
		Timeout:  2 * time.Second,
		Sock:     defaultSockOpts,
		Bind:     BindOpts{LAddr: "127.0.0.1,::1"},
		resolver: res,
	}
	if err := ch.prepareBind(); err != nil {
		t.Fatalf("prepareBind failed: %v", err)
	}
	if ch.bindCache == nil {
		t.Fatal("expected non-nil bindCache after prepareBind")
	}

	const workers = 16
	errCh := make(chan error, workers)
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := ch.Dial(context.Background(), "concurrent.example:"+port4)
			if err != nil {
				errCh <- err
				return
			}
			c.Close()
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent dual-stack dial failed: %v", err)
	}
}

func TestBindAddressNoPortLinux(t *testing.T) {
	checkSockOpt := func(t *testing.T, conn net.Conn, want int) {
		t.Helper()
		rc, err := conn.(*net.TCPConn).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var (
			got    int
			getErr error
		)
		if err := rc.Control(func(fd uintptr) {
			got, getErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, ipBindAddressNoPort)
		}); err != nil {
			t.Fatal(err)
		}
		if errors.Is(getErr, syscall.ENOPROTOOPT) || errors.Is(getErr, syscall.EOPNOTSUPP) {
			t.Skip("kernel does not support IP_BIND_ADDRESS_NO_PORT")
		}
		if getErr != nil {
			t.Fatalf("GetsockoptInt(IP_BIND_ADDRESS_NO_PORT) failed: %v", getErr)
		}
		if got != want {
			t.Fatalf("IP_BIND_ADDRESS_NO_PORT = %d, want %d", got, want)
		}
	}

	ln4, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln4.Close()
	go func() {
		for {
			c, err := ln4.Accept()
			if err != nil {
				return
			}
			c.Close()
		}
	}()

	d := &net.Dialer{}
	netw, err := (BindOpts{LAddr: "127.0.0.1"}).configureDialer(d, ln4.Addr().String())
	if err != nil {
		t.Fatalf("configureDialer(v4) failed: %v", err)
	}
	c4, err := d.Dial(netw, ln4.Addr().String())
	if err != nil {
		t.Fatalf("dial v4 with laddr failed: %v", err)
	}
	defer c4.Close()
	checkSockOpt(t, c4, 1)

	if ln6, err6 := net.Listen("tcp6", "[::1]:0"); err6 == nil {
		defer ln6.Close()
		go func() {
			for {
				c, err := ln6.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
		d6 := &net.Dialer{}
		netw6, err := (BindOpts{LAddr: "::1"}).configureDialer(d6, ln6.Addr().String())
		if err != nil {
			t.Fatalf("configureDialer(v6) failed: %v", err)
		}
		c6, err := d6.Dial(netw6, ln6.Addr().String())
		if err != nil {
			t.Fatalf("dial v6 with laddr failed: %v", err)
		}
		defer c6.Close()
		checkSockOpt(t, c6, 1)
	}
}
