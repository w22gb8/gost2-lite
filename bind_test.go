package main

import (
	"net"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestParseMarkAndJSON(t *testing.T) {
	cases := []struct {
		in   string
		want SockMark
	}{
		{"", 0},
		{"0", 0},
		{"255", 255},
		{"0xff", 0xff},
		{"0xFF", 0xff},
		{"0x100", 0x100},
		{"0xffffffff", 0xffffffff},
	}
	for _, tc := range cases {
		got, err := parseMark(tc.in)
		if err != nil {
			t.Fatalf("parseMark(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("parseMark(%q) = %#x, want %#x", tc.in, got, tc.want)
		}
		var m SockMark
		if err := m.Set(tc.in); err != nil || m != tc.want {
			t.Fatalf("SockMark.Set(%q) = (%#x, %v), want (%#x, nil)", tc.in, m, err, tc.want)
		}
	}

	for _, bad := range []string{"-1", "0x100000000", "4294967296", "abc", "0xzz"} {
		if _, err := parseMark(bad); err == nil {
			t.Errorf("parseMark(%q) expected error, got nil", bad)
		}
	}

	cfgPath := filepath.Join(t.TempDir(), "cfg.json")
	cfgJSON := `{
		"mark": "0xff",
		"laddr": "127.0.0.1,::1",
		"Routes": [
			{"ServeNodes": ["socks5://:1080"]},
			{"ServeNodes": ["socks5://:1081"], "mark": 100, "laddr": "127.0.0.1"},
			{"ServeNodes": ["socks5://:1082"], "mark": 0, "laddr": ""}
		]
	}`
	if err := os.WriteFile(cfgPath, []byte(cfgJSON), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(cfgPath)
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	base := cfg.apply(RouteDefaults{}, nil)
	if base.Bind.Mark != 0xff || base.Bind.LAddr != "127.0.0.1,::1" {
		t.Fatalf("base.Bind = %+v, want mark=0xff laddr=127.0.0.1,::1", base.Bind)
	}
	// skip["mark"] 避免顶层 JSON 覆盖命令行显式 -mark
	cliBase := cfg.apply(RouteDefaults{Bind: BindOpts{Mark: 0x42}}, map[string]bool{"mark": true})
	if cliBase.Bind.Mark != 0x42 {
		t.Fatalf("cliBase.Bind.Mark = %#x, want 0x42", cliBase.Bind.Mark)
	}
	routes := cfg.AllRoutes()
	if got := routes[0].apply(base, nil).Bind; got.Mark != 0xff || got.LAddr != "127.0.0.1,::1" {
		t.Fatalf("route 0 bind = %+v", got)
	}
	if got := routes[1].apply(base, nil).Bind; got.Mark != 100 || got.LAddr != "127.0.0.1" {
		t.Fatalf("route 1 bind = %+v", got)
	}
	if got := routes[2].apply(base, nil).Bind; got.Mark != 0 || got.LAddr != "" {
		t.Fatalf("route 2 bind = %+v", got)
	}

	badCfgPath := filepath.Join(t.TempDir(), "bad.json")
	for _, body := range []string{`{"mark": -5}`, `{"mark": 1.5}`, `{"mark": "not-a-mark"}`, `{"mark": 4294967296}`} {
		if err := os.WriteFile(badCfgPath, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if _, err := LoadConfig(badCfgPath); err == nil {
			t.Errorf("LoadConfig(%s) expected error, got nil", body)
		}
	}
}

func TestParseLAddrsAndConfigureDialer(t *testing.T) {
	// 1. 解析合法单栈与双栈 laddr (仅纯 IP)
	v4, v6, err := parseLAddrs("")
	if err != nil || v4.IsValid() || v6.IsValid() {
		t.Fatalf("empty laddr = (%v, %v, %v)", v4, v6, err)
	}
	v4, v6, err = parseLAddrs("127.0.0.1")
	if err != nil || !v4.IsValid() || v6.IsValid() || v4.String() != "127.0.0.1" {
		t.Fatalf("single v4 = (%v, %v, %v)", v4, v6, err)
	}
	v4, v6, err = parseLAddrs("[2001:db8::1]")
	if err != nil || v4.IsValid() || !v6.IsValid() || v6.String() != "2001:db8::1" {
		t.Fatalf("single v6 bracketed = (%v, %v, %v)", v4, v6, err)
	}
	v4, v6, err = parseLAddrs("::ffff:192.0.2.1")
	if err != nil || !v4.IsValid() || v6.IsValid() || v4.String() != "192.0.2.1" {
		t.Fatalf("4in6 laddr = (%v, %v, %v)", v4, v6, err)
	}
	v4, v6, err = parseLAddrs("2001:db8::1, 192.0.2.1")
	if err != nil || !v4.IsValid() || !v6.IsValid() || v4.String() != "192.0.2.1" || v6.String() != "2001:db8::1" {
		t.Fatalf("dual stack = (%v, %v, %v)", v4, v6, err)
	}

	// 2. 非法 laddr 拦截(含带端口与不支持的 IPv6 zone)
	for _, bad := range []string{",", "not-an-ip", "fe80::1%eth0", "1.2.3.4:0", "1.2.3.4:12345", "[2001:db8::1]:0", "[2001:db8::1]:12345", "1.2.3.4,5.6.7.8", "::1,::2"} {
		if _, _, err := parseLAddrs(bad); err == nil {
			t.Errorf("parseLAddrs(%q) expected error, got nil", bad)
		}
	}

	// 3. 未配置 laddr / interface / mark -> 走原生路径
	d := &net.Dialer{}
	netw, err := (BindOpts{}).configureDialer(d, "1.1.1.1:80")
	if err != nil || netw != "tcp" || d.LocalAddr != nil || d.Control != nil {
		t.Fatalf("empty BindOpts: netw=%q local=%v control=%v err=%v", netw, d.LocalAddr, d.Control != nil, err)
	}

	checkBound := func(label string, d *net.Dialer) {
		t.Helper()
		if runtime.GOOS == "linux" {
			if d.LocalAddr != nil || d.Control == nil {
				t.Fatalf("%s (linux): local=%v control=%v, want nil local + non-nil control", label, d.LocalAddr, d.Control != nil)
			}
		} else {
			if d.LocalAddr == nil || d.Control != nil {
				t.Fatalf("%s (!linux): local=%v control=%v, want non-nil local + nil control", label, d.LocalAddr, d.Control != nil)
			}
		}
	}

	// 4. 仅配置 IPv4 laddr:
	//    - 纯 IPv4 目标: Linux 经 Control 绑定 v4 (tcp4), 非 Linux 设 LocalAddr
	//    - 纯 IPv6 目标: 不拒绝, 走系统默认 IPv6 (tcp6, 无 Control/LocalAddr)
	//    - 域名目标: 保持 tcp 双栈(Linux 下在 Control 中仅对 tcp4 Bind, tcp6 走系统默认)
	bV4 := BindOpts{LAddr: "127.0.0.1"}
	d = &net.Dialer{}
	if netw, err = bV4.configureDialer(d, "1.1.1.1:443"); err != nil || netw != "tcp4" {
		t.Fatalf("v4 laddr + v4 literal: netw=%q err=%v", netw, err)
	}
	checkBound("v4 laddr + v4 literal", d)
	d = &net.Dialer{}
	if netw, err = bV4.configureDialer(d, "[2001:db8::1]:443"); err != nil || netw != "tcp6" || d.LocalAddr != nil || d.Control != nil {
		t.Fatalf("v4 laddr + v6 literal: netw=%q local=%v control=%v err=%v", netw, d.LocalAddr, d.Control != nil, err)
	}
	d = &net.Dialer{}
	if netw, err = bV4.configureDialer(d, "example.com:443"); err != nil || netw != "tcp" {
		t.Fatalf("v4 laddr + domain: netw=%q err=%v", netw, err)
	}
	checkBound("v4 laddr + domain", d)

	// 5. 仅配置 IPv6 laddr (对称行为):
	//    - 纯 IPv6 目标: 绑定 v6 (tcp6)
	//    - 纯 IPv4 及 IPv4-mapped IPv6 目标: 不拒绝, 走系统默认 IPv4 (tcp4)
	//    - 域名目标: 保持 tcp 双栈
	bV6 := BindOpts{LAddr: "::1"}
	d = &net.Dialer{}
	if netw, err = bV6.configureDialer(d, "[2001:db8::1]:443"); err != nil || netw != "tcp6" {
		t.Fatalf("v6 laddr + v6 literal: netw=%q err=%v", netw, err)
	}
	checkBound("v6 laddr + v6 literal", d)
	for _, target := range []string{"1.1.1.1:443", "[::ffff:1.1.1.1]:443"} {
		d = &net.Dialer{}
		if netw, err = bV6.configureDialer(d, target); err != nil || netw != "tcp4" || d.LocalAddr != nil || d.Control != nil {
			t.Fatalf("v6 laddr + %s: netw=%q local=%v control=%v err=%v", target, netw, d.LocalAddr, d.Control != nil, err)
		}
	}
	d = &net.Dialer{}
	if netw, err = bV6.configureDialer(d, "example.com:443"); err != nil || netw != "tcp" {
		t.Fatalf("v6 laddr + domain: netw=%q err=%v", netw, err)
	}
	checkBound("v6 laddr + domain", d)

	// 6. 双栈 laddr: Linux 纯 IP 与域名统一走 Control 按族绑定; 非 Linux 纯 IP 走 LocalAddr, 双栈域名报错
	bDual := BindOpts{LAddr: "127.0.0.1,::1"}
	d = &net.Dialer{}
	if netw, err = bDual.configureDialer(d, "1.1.1.1:443"); err != nil || netw != "tcp4" {
		t.Fatalf("dual laddr + v4 literal: netw=%q err=%v", netw, err)
	}
	checkBound("dual laddr + v4 literal", d)
	d = &net.Dialer{}
	if netw, err = bDual.configureDialer(d, "[2001:db8::1]:443"); err != nil || netw != "tcp6" {
		t.Fatalf("dual laddr + v6 literal: netw=%q err=%v", netw, err)
	}
	checkBound("dual laddr + v6 literal", d)
	if runtime.GOOS == "linux" {
		d = &net.Dialer{}
		if netw, err = bDual.configureDialer(d, "example.com:443"); err != nil || netw != "tcp" {
			t.Fatalf("dual laddr + domain: netw=%q err=%v", netw, err)
		}
		checkBound("dual laddr + domain", d)
	} else {
		if err := bDual.validate(); err == nil {
			t.Fatal("expected non-Linux BindOpts.validate() error for dual-stack laddr")
		}
	}
}

func TestMarkNodePrecedenceAndValidation(t *testing.T) {
	// 非 Linux 平台 validate() 应拒绝非零 mark, 跳过后续节点成功路径断言
	if runtime.GOOS != "linux" {
		if err := (&BindOpts{Mark: 0xff}).validate(); err == nil {
			t.Fatal("expected non-Linux BindOpts.validate() error for non-zero mark")
		}
		return
	}

	// 1. 非法 ?mark= 与 ?laddr= 在 -F 与 -L 启动解析阶段均立即报错
	if _, err := NewChain([]string{"socks5://127.0.0.1:1080?mark=xyz"}, 0); err == nil {
		t.Fatal("NewChain expected error for invalid -F ?mark=xyz")
	}
	if _, err := NewChain([]string{"socks5://127.0.0.1:1080?laddr=1.2.3.4,5.6.7.8"}, 0); err == nil {
		t.Fatal("NewChain expected error for duplicate v4 -F ?laddr=")
	}
	badL, err := ParseNode("socks5://:0?mark=xyz")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewService(badL, &Chain{Timeout: time.Second, Sock: defaultSockOpts}, RelayOpts{}, defaultSockOpts); err == nil {
		t.Fatal("NewService expected error for invalid -L ?mark=xyz")
	}

	// 2. 优先级: 第一跳 -F ?mark=/?laddr= > -L ?mark=/?laddr= > 路由/全局默认
	baseChain, err := NewChain([]string{"socks5://127.0.0.1:1080?mark=0x30&laddr=127.0.0.1&laddr=::1", "socks5://127.0.0.1:1081?mark=0x40"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	baseChain.Timeout = time.Second
	baseChain.Bind.Mark = 0x10

	nodeL, err := ParseNode("socks5://:0?mark=0x20&laddr=127.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	svc, err := NewService(nodeL, baseChain, RelayOpts{}, defaultSockOpts)
	if err != nil {
		t.Fatal(err)
	}
	sh := svc.handler.(*socks5Handler)
	if sh.chain.Bind.Mark != 0x20 || sh.chain.Bind.LAddr != "127.0.0.1" {
		t.Fatalf("-L Bind = %+v, want mark=0x20 laddr=127.0.0.1", sh.chain.Bind)
	}
	if got := sh.chain.bindOpts(); got.Mark != 0x30 || got.LAddr != "127.0.0.1,::1" {
		t.Fatalf("first hop bindOpts() = %+v, want mark=0x30 laddr=127.0.0.1,::1", got)
	}
	if sh.chain.bindCache == nil || sh.chain.bindCache.mark != 0x30 ||
		!sh.chain.bindCache.v4.IsValid() || sh.chain.bindCache.v4.String() != "127.0.0.1" ||
		!sh.chain.bindCache.v6.IsValid() || sh.chain.bindCache.v6.String() != "::1" {
		t.Fatalf("NewService did not cache effective bindOpts: %+v", sh.chain.bindCache)
	}

	// 3. -L ?mark=0 / ?mark= / ?laddr= 清除路由/全局默认
	directBase := &Chain{Timeout: time.Second, Sock: defaultSockOpts, Bind: BindOpts{Mark: 0x10, LAddr: "127.0.0.1"}}
	for _, raw := range []string{"socks5://:0?mark=0&laddr=", "socks5://:0?mark=&laddr="} {
		n, err := ParseNode(raw)
		if err != nil {
			t.Fatal(err)
		}
		s, err := NewService(n, directBase, RelayOpts{}, defaultSockOpts)
		if err != nil {
			t.Fatal(err)
		}
		got := s.handler.(*socks5Handler).chain.bindOpts()
		if got.Mark != 0 || got.LAddr != "" {
			t.Fatalf("%s: got %+v, want zero Mark and empty LAddr", raw, got)
		}
	}

	// 4. 第一跳 -F ?mark=0 清除 -L/全局默认 mark
	clearHop, err := NewChain([]string{"socks5://127.0.0.1:1080?mark=0"}, 0)
	if err != nil {
		t.Fatal(err)
	}
	clearHop.Timeout = time.Second
	clearHop.Bind.Mark = 0x10
	if got := clearHop.bindOpts().Mark; got != 0 {
		t.Fatalf("first hop ?mark=0 got %#x, want 0", got)
	}
}

func TestBindOptsValidateCacheAndInvalidation(t *testing.T) {
	b := BindOpts{LAddr: "127.0.0.1"}
	if err := b.validate(); err != nil {
		t.Fatalf("validate() failed: %v", err)
	}
	if b.cached == nil || !b.cached.v4.IsValid() || b.cached.v4.String() != "127.0.0.1" {
		t.Fatalf("validate() did not populate cache: %+v", b.cached)
	}
	first := b.cached

	// 字段未变时 resolve() 直接命中同一缓存指针
	got, err := b.resolve()
	if err != nil {
		t.Fatalf("resolve() failed: %v", err)
	}
	if got != first {
		t.Fatal("resolve() did not reuse cached parsedBind")
	}

	// 字段被修改后 resolve() 自动失效缓存并重新解析
	b.LAddr = "::1"
	got2, err := b.resolve()
	if err != nil {
		t.Fatalf("resolve() after mutation failed: %v", err)
	}
	if got2 == first || got2.v4.IsValid() || !got2.v6.IsValid() || got2.v6.String() != "::1" {
		t.Fatalf("resolve() after mutation returned stale cache: %+v", got2)
	}
}
