package main

import (
	"bytes"
	"io"
	"net"
	"sync"
	"testing"
	"time"
)

func TestSockOptsKeepAliveAndUserTimeout(t *testing.T) {
	// 1. 默认配置: KeepAlive 30s/30s/6, UserTimeout=0 自动计算 30s + 30s*6 = 210s
	defKA := defaultSockOpts.keepAliveConfig()
	if !defKA.Enable || defKA.Idle != 30*time.Second || defKA.Interval != 30*time.Second || defKA.Count != 6 {
		t.Fatalf("default keepAliveConfig = %+v, want 30s/30s/6", defKA)
	}
	if got := defaultSockOpts.effectiveUserTimeout(); got != 210*time.Second {
		t.Fatalf("default effectiveUserTimeout = %v, want 210s", got)
	}

	// 2. UserTimeout=0 自动跟随 KeepAlive 参数计算 (含下限截断与回退)
	custom := SockOpts{
		KeepAliveIdle: 120 * time.Second,
		KeepAliveTime: 30 * time.Second,
		KeepAliveCnt:  6,
	}
	if got := custom.effectiveUserTimeout(); got != 300*time.Second {
		t.Fatalf("auto effectiveUserTimeout(120s/30s/6) = %v, want 300s", got)
	}
	clamped := SockOpts{
		KeepAliveIdle: 5 * time.Second,        // < 15s -> 15s
		KeepAliveTime: 500 * time.Millisecond, // < 1s -> 1s
		KeepAliveCnt:  0,                      // <= 0 -> 6
	}
	ka := clamped.keepAliveConfig()
	if !ka.Enable || ka.Idle != minKeepAliveIdle || ka.Interval != minKeepAliveTime || ka.Count != defaultSockOpts.KeepAliveCnt {
		t.Fatalf("unexpected clamped keepalive: %+v", ka)
	}
	if got := clamped.effectiveUserTimeout(); got != 15*time.Second+6*time.Second {
		t.Fatalf("clamped effectiveUserTimeout = %v, want 21s", got)
	}

	// 3. KeepAliveIdle <= 0 走 Go 默认并强制 UserTimeout = 0 (无论 UserTimeout 为 0 或正值)
	for _, zeroOrNeg := range []SockOpts{
		{KeepAliveIdle: 0, KeepAliveTime: 10 * time.Second, KeepAliveCnt: 3, UserTimeout: 0},
		{KeepAliveIdle: 0, KeepAliveTime: 10 * time.Second, KeepAliveCnt: 3, UserTimeout: 210 * time.Second},
		{KeepAliveIdle: -5 * time.Second, KeepAliveTime: -1, KeepAliveCnt: -1, UserTimeout: 90 * time.Second},
	} {
		if gotKA := zeroOrNeg.keepAliveConfig(); gotKA != (net.KeepAliveConfig{}) {
			t.Fatalf("keepAliveConfig(%+v) = %+v, want zero (Go default)", zeroOrNeg, gotKA)
		}
		if gotUT := zeroOrNeg.effectiveUserTimeout(); gotUT != 0 {
			t.Fatalf("effectiveUserTimeout(%+v) = %v, want 0 (Go/kernel default)", zeroOrNeg, gotUT)
		}
	}

	// 4. KeepAliveIdle > 0 时: UserTimeout < 0 走内核默认, 正值显式指定(最低 1ms)
	disabled := SockOpts{KeepAliveIdle: 30 * time.Second, UserTimeout: -1 * time.Second}
	if got := disabled.effectiveUserTimeout(); got != 0 {
		t.Fatalf("disabled effectiveUserTimeout = %v, want 0", got)
	}
	subMs := SockOpts{KeepAliveIdle: 30 * time.Second, UserTimeout: 100 * time.Microsecond}
	if got := subMs.effectiveUserTimeout(); got != time.Millisecond {
		t.Fatalf("sub-ms effectiveUserTimeout = %v, want 1ms", got)
	}
	explicit := SockOpts{KeepAliveIdle: 30 * time.Second, UserTimeout: 90 * time.Second}
	if got := explicit.effectiveUserTimeout(); got != 90*time.Second {
		t.Fatalf("explicit effectiveUserTimeout = %v, want 90s", got)
	}
}

func tcpLoopbackPair(t *testing.T) (*net.TCPConn, *net.TCPConn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	accCh := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		accCh <- c
	}()
	cli, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	srv := <-accCh
	if srv == nil {
		cli.Close()
		t.Fatal("accept failed")
	}
	return cli.(*net.TCPConn), srv.(*net.TCPConn)
}

func TestRelayDirectionalHalfClose(t *testing.T) {
	// 下行(远程 c2)先正常关闭时应走短超时 CloseUpTimeout(100ms), 而非长超时 CloseDownTimeout(2s)
	c1, s1 := tcpLoopbackPair(t)
	c2, s2 := tcpLoopbackPair(t)
	defer c1.Close()
	defer c2.Close()

	done := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(done)
		relay(s1, s2, RelayOpts{
			IdleTimeout:      5 * time.Second,
			CloseUpTimeout:   100 * time.Millisecond,
			CloseDownTimeout: 2 * time.Second,
			Splice:           false,
		}, "test", 0)
	}()

	if err := c2.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("downstream-first half-close took %v, expected ~100ms (CloseUpTimeout)", elapsed)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("relay did not exit on CloseUpTimeout after downstream closed first")
	}
}

func TestRelayErrorImmediateClose(t *testing.T) {
	// 任一方向遇到非 EOF 错误(如 RST)时应立即关闭两侧, 不等待 CloseUpTimeout / CloseDownTimeout
	c1, s1 := tcpLoopbackPair(t)
	c2, s2 := tcpLoopbackPair(t)
	defer c1.Close()
	defer c2.Close()

	done := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(done)
		relay(s1, s2, RelayOpts{
			IdleTimeout:      5 * time.Second,
			CloseUpTimeout:   2 * time.Second,
			CloseDownTimeout: 2 * time.Second,
			Splice:           false,
		}, "test", 0)
	}()

	_ = c2.SetLinger(0)
	_ = c2.Close()

	select {
	case <-done:
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("relay took %v on peer RST, expected immediate close", elapsed)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("relay did not immediately close both sides on peer RST")
	}
}

func TestRelaySpliceHalfCloseReadTimeout(t *testing.T) {
	c1, s1 := tcpLoopbackPair(t)
	c2, s2 := tcpLoopbackPair(t)
	defer c1.Close()
	defer c2.Close()

	closeAll := sync.OnceFunc(func() {
		s1.Close()
		s2.Close()
	})
	done := make(chan struct{})
	start := time.Now()
	go func() {
		defer close(done)
		defer closeAll()
		// 上行(c1)先半关闭 -> 走 closeDown(120ms), closeUp 设为较大值确认区分方向
		relaySplice(s1, s2, 2*time.Second, 120*time.Millisecond, false, closeAll)
	}()

	if err := c1.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-done:
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("relaySplice upstream-first took %v, expected ~120ms", elapsed)
		}
	case <-time.After(1500 * time.Millisecond):
		t.Fatal("relaySplice hung when half-closed peer stayed idle")
	}
}

func TestRelaySpliceHalfCloseActiveTransfer(t *testing.T) {
	c1, s1 := tcpLoopbackPair(t)
	c2, s2 := tcpLoopbackPair(t)
	defer c1.Close()
	defer c2.Close()

	closeAll := sync.OnceFunc(func() {
		s1.Close()
		s2.Close()
	})
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer closeAll()
		relaySplice(s1, s2, 120*time.Millisecond, 120*time.Millisecond, false, closeAll)
	}()

	// c1 半关闭后, c2 先慢速滴流跨越多个 halfClose 窗口, 再突发大块数据并正常关闭
	if err := c1.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var want bytes.Buffer
	errCh := make(chan error, 1)
	go func() {
		small := bytes.Repeat([]byte("A"), 2048)
		for i := 0; i < 6; i++ {
			time.Sleep(45 * time.Millisecond)
			if _, err := c2.Write(small); err != nil {
				errCh <- err
				return
			}
			want.Write(small)
		}
		big := make([]byte, 400<<10)
		for i := range big {
			big[i] = byte(i*17 + 3)
		}
		if _, err := c2.Write(big); err != nil {
			errCh <- err
			return
		}
		want.Write(big)
		errCh <- c2.CloseWrite()
	}()

	got, err := io.ReadAll(c1)
	if err != nil {
		t.Fatalf("read c1 failed: %v", err)
	}
	if werr := <-errCh; werr != nil {
		t.Fatalf("write c2 failed: %v", werr)
	}
	if !bytes.Equal(got, want.Bytes()) {
		t.Fatalf("data mismatch: got %d bytes, want %d bytes", len(got), want.Len())
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("relaySplice did not exit after both sides closed")
	}
}

func TestRelayHalfCloseActiveTransfer(t *testing.T) {
	// 上行(c1)半关闭后, 下行(c2)以 50ms 间隔持续滴流超过 CloseDownTimeout(250ms),
	// 验证 100ms 节流的 touchLast 能正常续期并完整收尾
	c1, s1 := tcpLoopbackPair(t)
	c2, s2 := tcpLoopbackPair(t)
	defer c1.Close()
	defer c2.Close()

	done := make(chan struct{})
	go func() {
		defer close(done)
		relay(s1, s2, RelayOpts{
			IdleTimeout:      5 * time.Second,
			CloseUpTimeout:   250 * time.Millisecond,
			CloseDownTimeout: 250 * time.Millisecond,
			Splice:           false,
		}, "test", 0)
	}()

	if err := c1.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	var want bytes.Buffer
	errCh := make(chan error, 1)
	go func() {
		chunk := bytes.Repeat([]byte("B"), 1024)
		for i := 0; i < 8; i++ {
			time.Sleep(50 * time.Millisecond)
			if _, err := c2.Write(chunk); err != nil {
				errCh <- err
				return
			}
			want.Write(chunk)
		}
		errCh <- c2.CloseWrite()
	}()

	got, err := io.ReadAll(c1)
	if err != nil {
		t.Fatalf("read c1 failed: %v", err)
	}
	if werr := <-errCh; werr != nil {
		t.Fatalf("write c2 failed: %v", werr)
	}
	if !bytes.Equal(got, want.Bytes()) {
		t.Fatalf("data mismatch: got %d bytes, want %d bytes", len(got), want.Len())
	}
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("relay did not exit after both sides closed")
	}
}

func TestParseNodeStrictScheme(t *testing.T) {
	// 1. 显式指定合法 scheme:// 的节点正常解析
	validNodes := []struct {
		raw    string
		scheme string
		addr   string
	}{
		{"socks5://:1080", "socks5", ":1080"},
		{"socks://127.0.0.1:1080", "socks5", "127.0.0.1:1080"},
		{"http://[::1]:8080", "http", "[::1]:8080"},
		{"tcp://:8080/127.0.0.1:80", "tcp", ":8080"},
		{"ss://aes-256-gcm:p://w@:8388", "ss", ":8388"},
	}
	for _, tc := range validNodes {
		n, err := ParseNode(tc.raw)
		if err != nil {
			t.Fatalf("ParseNode(%q) unexpected error: %v", tc.raw, err)
		}
		if n.Scheme != tc.scheme || n.Addr != tc.addr {
			t.Fatalf("ParseNode(%q) = (%s, %s), want (%s, %s)", tc.raw, n.Scheme, n.Addr, tc.scheme, tc.addr)
		}
	}

	// 2. 缺少 scheme:// 或未知协议一律报错,不做默认兜底
	invalidNodes := []string{
		":1080",
		"127.0.0.1:1080",
		"[::1]:1080",
		"s:/aes-256-gcm",
		"s:/aes-256-gcm:pass@:8388",
		"ss:/aes-256-gcm:pass@:8388",
		"ss:aes-256-gcm:pass@:8388",
		"ss//aes-256-gcm:pass@:8388",
		"aes-256-gcm:pass@:8388",
		"s://aes-256-gcm:pass@:8388",
		"http:/127.0.0.1:8080",
		"http:8080",
		"s:/aes-256-gcm:p://w@:8388",
	}
	for _, raw := range invalidNodes {
		if n, err := ParseNode(raw); err == nil {
			t.Fatalf("ParseNode(%q) unexpectedly succeeded as %s://%s", raw, n.Scheme, n.Addr)
		}
	}
}

func TestParseSSPadConfigDefaults(t *testing.T) {
	const base = "ss://2022-blake3-aes-256-gcm:AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=@:8388"

	cases := []struct {
		query     string
		want      ssPadConfig
		wantError bool
	}{
		{query: "", want: ssPadConfig{}},
		{query: "?ext_pad", want: ssPadConfig{Enabled: true, PadChunks: 8, MinPad: 64, MaxPad: 900}},
		{query: "?ext_pad=true", want: ssPadConfig{Enabled: true, PadChunks: 8, MinPad: 64, MaxPad: 900}},
		{query: "?ext_pad=1&max_pad=512", want: ssPadConfig{Enabled: true, PadChunks: 8, MinPad: 64, MaxPad: 512}},
		{query: "?ext_pad=true&max_pad=32", want: ssPadConfig{Enabled: true, PadChunks: 8, MinPad: 32, MaxPad: 32}},
		{query: "?ext_pad=true&pad_chunks=4", want: ssPadConfig{Enabled: true, PadChunks: 4, MinPad: 64, MaxPad: 900}},
		{query: "?ext_pad=true&pad_chunks=0", want: ssPadConfig{Enabled: true, PadChunks: 0, MinPad: 0, MaxPad: 0}},
		{query: "?pad_chunks=5", want: ssPadConfig{Enabled: true, PadChunks: 5, MinPad: 64, MaxPad: 900}},
		{query: "?ext_pad=false", want: ssPadConfig{}},
		{query: "?ext_pad=false&pad_chunks=4", wantError: true},
		{query: "?ext_pad=false&max_pad=200", wantError: true},
		{query: "?ext_pad=true&pad_chunks=0&min_pad=64", wantError: true},
		{query: "?ext_pad=true&max_pad=0", wantError: true},
		{query: "?ext_pad=true&pad_chunks=8&max_pad=0", wantError: true},
		{query: "?pad_chunks=4&max_pad=0", wantError: true},
		{query: "?min_pad=64", wantError: true},
	}

	for _, tc := range cases {
		n, err := ParseNode(base+tc.query)
		if tc.wantError {
			if err == nil {
				t.Fatalf("ParseNode(%q) expected error, got %+v", tc.query, n.Pad)
			}
			continue
		}
		if err != nil {
			t.Fatalf("ParseNode(%q) unexpected error: %v", tc.query, err)
		}
		if n.Pad != tc.want {
			t.Fatalf("ParseNode(%q) Pad = %+v, want %+v", tc.query, n.Pad, tc.want)
		}
	}
}

func TestNewServiceInvalidQueryParams(t *testing.T) {
	base, err := NewChain(nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	base.Timeout = defaultTimeout

	invalidURLs := []string{
		"socks5://:1080?retries=abc",
		"socks5://:1080?retries=",
		"socks5://:1080?timeout=10x",
		"socks5://:1080?timeout=",
		"socks5://:1080?idle=bad",
		"socks5://:1080?close_up_timeout=bad",
		"socks5://:1080?close_down_timeout=bad",
		"socks5://:1080?first_write_wait=bad",
		"socks5://:1080?keepalive_idle=bad",
		"socks5://:1080?keepalive_time=bad",
		"socks5://:1080?keepalive_cnt=abc",
		"socks5://:1080?user_timeout=bad",
	}
	for _, raw := range invalidURLs {
		n, err := ParseNode(raw)
		if err != nil {
			t.Fatalf("ParseNode(%q) unexpected error: %v", raw, err)
		}
		if _, err := NewService(n, base, RelayOpts{}, defaultSockOpts); err == nil {
			t.Errorf("NewService(%q) expected error for invalid query param, got nil", raw)
		}
	}

	validRaw := "socks5://:1080?retries=2&timeout=8s&idle=2m&close_up_timeout=3s&close_down_timeout=30s&first_write_wait=100ms&keepalive_idle=20s&keepalive_time=10s&keepalive_cnt=4&user_timeout=60s"
	n, err := ParseNode(validRaw)
	if err != nil {
		t.Fatalf("ParseNode(valid) unexpected error: %v", err)
	}
	if _, err := NewService(n, base, RelayOpts{}, defaultSockOpts); err != nil {
		t.Fatalf("NewService(valid) unexpected error: %v", err)
	}
}

func TestRelaySpliceDownstreamRSTPolicy(t *testing.T) {
	t.Run("after_data_graceful_fin", func(t *testing.T) {
		c1, s1 := tcpLoopbackPair(t)
		c2, s2 := tcpLoopbackPair(t)
		defer c1.Close()
		defer c2.Close()

		closeAll := sync.OnceFunc(func() {
			s1.Close()
			s2.Close()
		})
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer closeAll()
			relaySplice(s1, s2, 2*time.Second, 2*time.Second, false, closeAll)
		}()

		want := bytes.Repeat([]byte("R"), 16<<10)
		if _, err := c2.Write(want); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(want))
		if _, err := io.ReadFull(c1, got); err != nil {
			t.Fatalf("read initial response: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("response mismatch")
		}

		// 远端在发出响应后发 RST: relaySplice 应对客户端发 FIN(EOF) 而非立即强关。
		_ = c2.SetLinger(0)
		_ = c2.Close()

		_ = c1.SetReadDeadline(time.Now().Add(time.Second))
		var tail [1]byte
		n, err := c1.Read(tail[:])
		if n != 0 || err != io.EOF {
			t.Fatalf("client Read after target RST = (%d, %v), want (0, io.EOF)", n, err)
		}
		_ = c1.CloseWrite()

		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatal("relaySplice did not exit promptly after client CloseWrite")
		}
	})

	t.Run("zero_bytes_immediate_close", func(t *testing.T) {
		c1, s1 := tcpLoopbackPair(t)
		c2, s2 := tcpLoopbackPair(t)
		defer c1.Close()
		defer c2.Close()

		closeAll := sync.OnceFunc(func() {
			s1.Close()
			s2.Close()
		})
		done := make(chan struct{})
		start := time.Now()
		go func() {
			defer close(done)
			defer closeAll()
			relaySplice(s1, s2, 2*time.Second, 2*time.Second, false, closeAll)
		}()

		_ = c2.SetLinger(0)
		_ = c2.Close()

		select {
		case <-done:
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("zero-byte RST waited %v, want immediate close", elapsed)
			}
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("relaySplice did not immediately close on zero-byte target RST")
		}
	})

	t.Run("error_close_true_immediate_close", func(t *testing.T) {
		c1, s1 := tcpLoopbackPair(t)
		c2, s2 := tcpLoopbackPair(t)
		defer c1.Close()
		defer c2.Close()

		closeAll := sync.OnceFunc(func() {
			s1.Close()
			s2.Close()
		})
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer closeAll()
			relaySplice(s1, s2, 2*time.Second, 2*time.Second, true, closeAll)
		}()

		want := []byte("partial")
		if _, err := c2.Write(want); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, len(want))
		if _, err := io.ReadFull(c1, got); err != nil {
			t.Fatalf("read initial response: %v", err)
		}

		start := time.Now()
		_ = c2.SetLinger(0)
		_ = c2.Close()

		select {
		case <-done:
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("errorClose=true waited %v, want immediate close", elapsed)
			}
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("relaySplice(errorClose=true) did not immediately close on target RST")
		}
	})
}

func TestRelaySpliceUpstreamRSTPolicy(t *testing.T) {
	t.Run("client_rst_immediate_close", func(t *testing.T) {
		c1, s1 := tcpLoopbackPair(t)
		c2, s2 := tcpLoopbackPair(t)
		defer c1.Close()
		defer c2.Close()

		closeAll := sync.OnceFunc(func() {
			s1.Close()
			s2.Close()
		})
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer closeAll()
			relaySplice(s1, s2, 2*time.Second, 2*time.Second, false, closeAll)
		}()

		// 先收发一次确保链路处于活跃态, 随后客户端直接发 RST 而目标保持存活。
		if _, err := c1.Write([]byte("ping")); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 4)
		if _, err := io.ReadFull(c2, buf); err != nil {
			t.Fatalf("read initial ping: %v", err)
		}

		start := time.Now()
		_ = c1.SetLinger(0)
		_ = c1.Close()

		select {
		case <-done:
			if elapsed := time.Since(start); elapsed > time.Second {
				t.Fatalf("client RST waited %v, want immediate close (not closeUp)", elapsed)
			}
		case <-time.After(1500 * time.Millisecond):
			t.Fatal("relaySplice did not immediately close on client RST")
		}
	})

	t.Run("target_rst_during_upload_preserves_response", func(t *testing.T) {
		c1, s1 := tcpLoopbackPair(t)
		c2, s2 := tcpLoopbackPair(t)
		defer c1.Close()
		defer c2.Close()

		closeAll := sync.OnceFunc(func() {
			s1.Close()
			s2.Close()
		})
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer closeAll()
			relaySplice(s1, s2, 2*time.Second, 2*time.Second, false, closeAll)
		}()

		// c1 写入 2 字节, c2 只读 1 字节, 故意在 c2 接收缓冲留下 1 字节未读数据;
		// 随后 c2 写出提前响应并 Close(), 内核会因未读数据在响应后发送 RST。
		if _, err := c1.Write([]byte("HI")); err != nil {
			t.Fatal(err)
		}
		var one [1]byte
		if _, err := io.ReadFull(c2, one[:]); err != nil {
			t.Fatalf("read 1 byte on target: %v", err)
		}

		want := bytes.Repeat([]byte("E"), 64<<10)
		if _, err := c2.Write(want); err != nil {
			t.Fatalf("target write early response: %v", err)
		}
		_ = c2.Close()

		// 触发上行向已 RST 的目标写入(ECONNRESET/EPIPE), 然后客户端半关闭并读取完整提前响应。
		_, _ = c1.Write(bytes.Repeat([]byte("U"), 4096))
		_ = c1.CloseWrite()

		_ = c1.SetReadDeadline(time.Now().Add(2 * time.Second))
		got := make([]byte, len(want))
		if _, err := io.ReadFull(c1, got); err != nil {
			t.Fatalf("client read early response after target RST: %v", err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("early response content mismatch")
		}

		select {
		case <-done:
		case <-time.After(2 * time.Second):
			t.Fatal("relaySplice did not exit after early response delivered")
		}
	})
}
