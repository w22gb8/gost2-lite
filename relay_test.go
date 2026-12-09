package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/go-gost/go-shadowsocks2/core"
	"github.com/go-gost/go-shadowsocks2/socks"
	"github.com/go-gost/go-shadowsocks2/utils"
)

// recordWriteConn captures each Write call's slice length and full payload for copyActive assertions.
type recordWriteConn struct {
	net.Conn
	mu     sync.Mutex
	cond   *sync.Cond
	done   bool
	writes []int
	data   bytes.Buffer
}

func newRecordWriteConn() *recordWriteConn {
	w := &recordWriteConn{}
	w.cond = sync.NewCond(&w.mu)
	return w
}

func (w *recordWriteConn) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.writes = append(w.writes, len(p))
	w.data.Write(p)
	w.cond.Broadcast()
	w.mu.Unlock()
	return len(p), nil
}

func (w *recordWriteConn) waitTotal(want int) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	for w.data.Len() < want && !w.done {
		w.cond.Wait()
	}
	return w.data.Len() >= want
}

func (w *recordWriteConn) finish() {
	w.mu.Lock()
	w.done = true
	w.cond.Broadcast()
	w.mu.Unlock()
}

// observeReadLenConn records the buffer length passed by copyActive on each Read call
// while preserving the largeReadBufer interface.
type observeReadLenConn struct {
	net.Conn
	readBufLens []int
}

func (c *observeReadLenConn) Read(b []byte) (int, error) {
	c.readBufLens = append(c.readBufLens, len(b))
	return c.Conn.Read(b)
}

func (c *observeReadLenConn) LargeReadBuf() bool {
	if lr, ok := c.Conn.(largeReadBufer); ok {
		return lr.LargeReadBuf()
	}
	return false
}

// buildSIP022ClientFrames constructs a valid SIP022 client handshake and individual encrypted chunk frames
// with arbitrary chunk sizes (e.g., 16K, 32K, 64K, or 200B) to simulate shadowsocks-rust / third-party peers.
func buildSIP022ClientFrames(t *testing.T, ciph core.ShadowCipher, target string, payloads [][]byte) (handshake []byte, frames [][]byte) {
	t.Helper()
	salt := make([]byte, ciph.SaltSize())
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		t.Fatal(err)
	}
	aead, err := ciph.Encrypter(ciph.Key(), salt)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, aead.NonceSize())

	addr := socks.ParseAddr(target)
	const padLen = 8
	varPlain := make([]byte, len(addr)+2+padLen)
	copy(varPlain, addr)
	binary.BigEndian.PutUint16(varPlain[len(addr):], padLen)

	var fixedPlain [1 + 8 + 2]byte
	fixedPlain[0] = 0 // HeaderTypeClientStream
	binary.BigEndian.PutUint64(fixedPlain[1:], uint64(time.Now().Unix()))
	binary.BigEndian.PutUint16(fixedPlain[9:], uint16(len(varPlain)))

	var hs bytes.Buffer
	hs.Write(salt)
	hs.Write(aead.Seal(nil, nonce, fixedPlain[:], nil))
	core.Increment(nonce)
	hs.Write(aead.Seal(nil, nonce, varPlain, nil))
	core.Increment(nonce)
	handshake = hs.Bytes()

	frames = make([][]byte, len(payloads))
	var lenBuf [2]byte
	for i, p := range payloads {
		var f bytes.Buffer
		binary.BigEndian.PutUint16(lenBuf[:], uint16(len(p)))
		f.Write(aead.Seal(nil, nonce, lenBuf[:], nil))
		core.Increment(nonce)
		f.Write(aead.Seal(nil, nonce, p, nil))
		core.Increment(nonce)
		frames[i] = f.Bytes()
	}
	return handshake, frames
}

func runSS2022CopyActiveCase(t *testing.T, payloads [][]byte, paced bool) (writes []int, readBufLens []int, got []byte, finalLarge bool) {
	t.Helper()
	var rawKey [32]byte
	if _, err := io.ReadFull(rand.Reader, rawKey[:]); err != nil {
		t.Fatal(err)
	}
	pass := base64.StdEncoding.EncodeToString(rawKey[:])
	cfg, err := utils.NewServerConfig("2022-blake3-aes-256-gcm", pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	hs, frames := buildSIP022ClientFrames(t, cfg.Cipher, "example.com:443", payloads)

	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	dst := newRecordWriteConn()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		defer cRaw.Close()
		if !paced {
			var wire bytes.Buffer
			wire.Write(hs)
			for _, f := range frames {
				wire.Write(f)
			}
			_, _ = cRaw.Write(wire.Bytes())
			return
		}
		if _, err := cRaw.Write(hs); err != nil {
			return
		}
		sentPlain := 0
		for i, f := range frames {
			if _, err := cRaw.Write(f); err != nil {
				return
			}
			sentPlain += len(payloads[i])
			if !dst.waitTotal(sentPlain) {
				return
			}
		}
	}()

	srv := core.NewTCPServer(cfg)
	sc, err := srv.WrapConn(sRaw)
	if err != nil {
		dst.finish()
		wg.Wait()
		t.Fatal(err)
	}
	defer releaseRead(sc)

	tc := sc.(interface{ Target() socks.Addr })
	if gotTarget := tc.Target(); gotTarget == nil || gotTarget.String() != "example.com:443" {
		dst.finish()
		wg.Wait()
		t.Fatalf("Target() = %v, want example.com:443", gotTarget)
	}

	obsSrc := &observeReadLenConn{Conn: layer(sRaw, sc)}
	var last atomic.Int64
	copyErr := copyActive(dst, obsSrc, &last)
	dst.finish()
	wg.Wait()
	if copyErr != nil {
		t.Fatalf("copyActive err: %v", copyErr)
	}
	return dst.writes, obsSrc.readBufLens, dst.data.Bytes(), obsSrc.LargeReadBuf()
}

func TestCopyActiveLargeChunk72KAndDowngrade(t *testing.T) {
	// 1. 64K (65535 B) SS-2022 stream: upgrades copyActive to 72K after 1st chunk,
	// delivering subsequent 64K chunks in single 65535B writes (zero 3B fragments).
	t.Run("64K_single_write_zero_fragment", func(t *testing.T) {
		payloads := [][]byte{
			bytes.Repeat([]byte{0x11}, 65535),
			bytes.Repeat([]byte{0x22}, 65535),
			bytes.Repeat([]byte{0x33}, 65535),
		}
		writes, _, got, finalLarge := runSS2022CopyActiveCase(t, payloads, false)

		var want bytes.Buffer
		for _, p := range payloads {
			want.Write(p)
		}
		if !bytes.Equal(got, want.Bytes()) {
			t.Fatalf("got %d bytes, want %d bytes", len(got), want.Len())
		}
		if !finalLarge {
			t.Fatal("expected LargeReadBuf() == true at end of 64K stream")
		}
		full64KWrites := 0
		for _, n := range writes {
			if n == 65535 {
				full64KWrites++
			}
			if n == 3 {
				t.Fatalf("unexpected 3B fragment write in 64K stream: writes=%v", writes)
			}
		}
		if full64KWrites != 2 {
			t.Fatalf("expected 2 full 65535B writes after upgrade, got %d (writes=%v)", full64KWrites, writes)
		}
	})

	// 2. 32K (32768 B) SS-2022 stream: upgrades copyActive to 72K and delivers subsequent 32K chunks
	// in single 32768B writes (zero 2B fragments).
	t.Run("32K_single_write_zero_fragment", func(t *testing.T) {
		payloads := [][]byte{
			bytes.Repeat([]byte{0x41}, 32768),
			bytes.Repeat([]byte{0x42}, 32768),
			bytes.Repeat([]byte{0x43}, 32768),
		}
		writes, _, got, finalLarge := runSS2022CopyActiveCase(t, payloads, false)

		var want bytes.Buffer
		for _, p := range payloads {
			want.Write(p)
		}
		if !bytes.Equal(got, want.Bytes()) {
			t.Fatalf("got %d bytes, want %d bytes", len(got), want.Len())
		}
		if !finalLarge {
			t.Fatal("expected LargeReadBuf() == true at end of 32K stream")
		}
		full32KWrites := 0
		for _, n := range writes {
			if n == 32768 {
				full32KWrites++
			}
			if n == 2 {
				t.Fatalf("unexpected 2B fragment write in 32K stream: writes=%v", writes)
			}
		}
		if full32KWrites != 2 {
			t.Fatalf("expected 2 full 32768B writes after upgrade, got %d (writes=%v)", full32KWrites, writes)
		}
	})

	// 3. 16K (16383 B) SS-2022 stream: never upgrades to 72K; all writes stay <= 32766 B.
	t.Run("16K_stays_within_32K", func(t *testing.T) {
		payloads := [][]byte{
			bytes.Repeat([]byte{0x51}, 16383),
			bytes.Repeat([]byte{0x52}, 16383),
			bytes.Repeat([]byte{0x53}, 16383),
			bytes.Repeat([]byte{0x54}, 16383),
		}
		writes, readLens, got, finalLarge := runSS2022CopyActiveCase(t, payloads, false)

		var want bytes.Buffer
		for _, p := range payloads {
			want.Write(p)
		}
		if !bytes.Equal(got, want.Bytes()) {
			t.Fatalf("got %d bytes, want %d bytes", len(got), want.Len())
		}
		if finalLarge {
			t.Fatal("16K stream should never set LargeReadBuf()")
		}
		for _, n := range writes {
			if n > core.Buf32KSize {
				t.Fatalf("16K stream write %d exceeded Buf32KSize (%d): writes=%v", n, core.Buf32KSize, writes)
			}
		}
		for _, rl := range readLens {
			if rl > core.Buf32KSize {
				t.Fatalf("16K stream unexpectedly upgraded Read buf to %d: readLens=%v", rl, readLens)
			}
		}
	})

	// 4. 64K -> 9 paced small chunks -> 64K: upgrades to 72K, downgrades back to 4K after 8 small reads,
	// stays in 4K on the 9th small read, and cleanly re-upgrades to 72K on the next 64K burst.
	t.Run("64K_downgrades_to_4K_after_8_small_and_reupgrades", func(t *testing.T) {
		payloads := [][]byte{
			bytes.Repeat([]byte{0x61}, 65535),
			bytes.Repeat([]byte{0x62}, 65535),
		}
		for i := 0; i < 9; i++ {
			payloads = append(payloads, bytes.Repeat([]byte{byte(0x70 + i)}, 200))
		}
		payloads = append(payloads,
			bytes.Repeat([]byte{0x81}, 65535),
			bytes.Repeat([]byte{0x82}, 65535),
		)

		writes, readLens, got, finalLarge := runSS2022CopyActiveCase(t, payloads, true)

		var want bytes.Buffer
		for _, p := range payloads {
			want.Write(p)
		}
		if !bytes.Equal(got, want.Bytes()) {
			t.Fatalf("got %d bytes, want %d bytes", len(got), want.Len())
		}
		if !finalLarge {
			t.Fatal("expected LargeReadBuf() == true after final 64K burst")
		}

		// Verify tier trajectory: 4K -> 72K -> (after 8 small reads) 4K -> 72K.
		stage := 0
		for _, rl := range readLens {
			switch stage {
			case 0:
				if rl == core.RecBufLarge {
					stage = 1
				}
			case 1:
				if rl == core.Buf4KSize {
					stage = 2
				}
			case 2:
				if rl == core.RecBufLarge {
					stage = 3
				}
			}
		}
		if stage != 3 {
			t.Fatalf("expected 4K -> 72K -> 4K -> 72K trajectory (reached stage %d), readLens=%v, writes=%v", stage, readLens, writes)
		}
		// Ensure both 2nd chunks of each 64K burst arrived as single 65535B writes.
		full64KWrites := 0
		for _, n := range writes {
			if n == 65535 {
				full64KWrites++
			}
		}
		if full64KWrites != 2 {
			t.Fatalf("expected 2 full 65535B writes across both bursts, got %d (writes=%v)", full64KWrites, writes)
		}
	})
}

func TestSocksPrefixConnForwardsLargeReadBuf(t *testing.T) {
	var rawKey [32]byte
	if _, err := io.ReadFull(rand.Reader, rawKey[:]); err != nil {
		t.Fatal(err)
	}
	pass := base64.StdEncoding.EncodeToString(rawKey[:])
	cfg, err := utils.NewServerConfig("2022-blake3-aes-256-gcm", pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	payloads := [][]byte{
		bytes.Repeat([]byte{0x31}, 65535),
		bytes.Repeat([]byte{0x32}, 65535),
		bytes.Repeat([]byte{0x33}, 65535),
	}
	hs, frames := buildSIP022ClientFrames(t, cfg.Cipher, "example.com:443", payloads)

	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	go func() {
		defer cRaw.Close()
		var wire bytes.Buffer
		wire.Write(hs)
		for _, f := range frames {
			wire.Write(f)
		}
		_, _ = cRaw.Write(wire.Bytes())
	}()

	srv := core.NewTCPServer(cfg)
	sc, err := srv.WrapConn(sRaw)
	if err != nil {
		t.Fatal(err)
	}
	defer releaseRead(sc)

	tc := sc.(interface{ Target() socks.Addr })
	if gotTarget := tc.Target(); gotTarget == nil || gotTarget.String() != "example.com:443" {
		t.Fatalf("Target() = %v, want example.com:443", gotTarget)
	}

	prefix := []byte("SSH-2.0-test\r\n")
	prefixed := &socksPrefixConn{Conn: layer(sRaw, sc), buf: append([]byte(nil), prefix...)}
	obsSrc := &observeReadLenConn{Conn: prefixed}
	dst := newRecordWriteConn()
	var last atomic.Int64
	if err := copyActive(dst, obsSrc, &last); err != nil {
		t.Fatalf("copyActive err: %v", err)
	}

	var want bytes.Buffer
	want.Write(prefix)
	for _, p := range payloads {
		want.Write(p)
	}
	if !bytes.Equal(dst.data.Bytes(), want.Bytes()) {
		t.Fatalf("got %d bytes, want %d bytes", dst.data.Len(), want.Len())
	}
	upgraded72K := false
	for _, rl := range obsSrc.readBufLens {
		if rl == core.RecBufLarge {
			upgraded72K = true
			break
		}
	}
	if !upgraded72K {
		t.Fatalf("socksPrefixConn did not forward LargeReadBuf to copyActive: readLens=%v", obsSrc.readBufLens)
	}
	full64K := 0
	for _, n := range dst.writes {
		if n == 65535 {
			full64K++
		}
	}
	if full64K != 2 {
		t.Fatalf("expected 2 full 65535B writes through socksPrefixConn, got %d (writes=%v)", full64K, dst.writes)
	}
}

// scriptedConn is a minimal net.Conn test double (without CloseWrite) for relay error-policy tests.
type scriptedConn struct {
	readFn    func([]byte) (int, error)
	writeFn   func([]byte) (int, error)
	closed    chan struct{}
	closeOnce sync.Once
}

func newScriptedConn(readFn func([]byte) (int, error), writeFn func([]byte) (int, error)) *scriptedConn {
	return &scriptedConn{
		readFn:  readFn,
		writeFn: writeFn,
		closed:  make(chan struct{}),
	}
}

func (c *scriptedConn) Read(p []byte) (int, error) {
	if c.readFn != nil {
		return c.readFn(p)
	}
	<-c.closed
	return 0, net.ErrClosed
}

func (c *scriptedConn) Write(p []byte) (int, error) {
	if c.writeFn != nil {
		return c.writeFn(p)
	}
	return len(p), nil
}

func (c *scriptedConn) Close() error {
	c.closeOnce.Do(func() { close(c.closed) })
	return nil
}

func (c *scriptedConn) LocalAddr() net.Addr                { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10001} }
func (c *scriptedConn) RemoteAddr() net.Addr               { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 10002} }
func (c *scriptedConn) SetDeadline(time.Time) error      { return nil }
func (c *scriptedConn) SetReadDeadline(time.Time) error  { return nil }
func (c *scriptedConn) SetWriteDeadline(time.Time) error { return nil }

// scriptedHalfConn adds CloseWrite tracking on top of scriptedConn.
type scriptedHalfConn struct {
	*scriptedConn
	cwCh           chan struct{}
	cwOnce         sync.Once
	cwCount        atomic.Int32
	closedBeforeCW atomic.Bool
}

func newScriptedHalfConn(readFn func([]byte) (int, error), writeFn func([]byte) (int, error)) *scriptedHalfConn {
	return &scriptedHalfConn{
		scriptedConn: newScriptedConn(readFn, writeFn),
		cwCh:         make(chan struct{}),
	}
}

func (c *scriptedHalfConn) CloseWrite() error {
	select {
	case <-c.closed:
		c.closedBeforeCW.Store(true)
	default:
	}
	c.cwCount.Add(1)
	c.cwOnce.Do(func() { close(c.cwCh) })
	return nil
}

func TestRelayErrorPolicyEarlyResponse(t *testing.T) {
	want := bytes.Repeat([]byte("R"), 20<<10)
	upWriteErrHit := make(chan struct{})
	var upOnce sync.Once

	var gotMu sync.Mutex
	var got bytes.Buffer

	var client *scriptedHalfConn
	client = newScriptedHalfConn(
		func(p []byte) (int, error) {
			select {
			case <-client.cwCh:
				return 0, io.EOF
			case <-client.closed:
				return 0, net.ErrClosed
			default:
			}
			for i := range p {
				p[i] = 'U'
			}
			return len(p), nil
		},
		func(p []byte) (int, error) {
			gotMu.Lock()
			got.Write(p)
			gotMu.Unlock()
			return len(p), nil
		},
	)

	respReader := bytes.NewReader(want)
	var target *scriptedHalfConn
	target = newScriptedHalfConn(
		func(p []byte) (int, error) {
			// Wait until upstream write has definitely failed first, proving relay keeps downstream alive.
			select {
			case <-upWriteErrHit:
			case <-target.closed:
				return 0, net.ErrClosed
			}
			if respReader.Len() == len(want) {
				time.Sleep(20 * time.Millisecond)
			}
			return respReader.Read(p)
		},
		func(p []byte) (int, error) {
			upOnce.Do(func() { close(upWriteErrHit) })
			return 0, errors.New("write: broken pipe")
		},
	)

	start := time.Now()
	relay(client, target, RelayOpts{
		IdleTimeout:      5 * time.Second,
		CloseUpTimeout:   2 * time.Second,
		CloseDownTimeout: 5 * time.Second,
	}, "early.example:80", 80)

	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("relay took too long (%v) after early response finished", elapsed)
	}
	gotMu.Lock()
	defer gotMu.Unlock()
	if !bytes.Equal(got.Bytes(), want) {
		t.Fatalf("client received %d bytes, want %d bytes", got.Len(), len(want))
	}
	if client.cwCount.Load() != 1 {
		t.Fatalf("client CloseWrite count = %d, want 1", client.cwCount.Load())
	}
}

func TestRelayErrorPolicyDownstreamReadErrHalfClose(t *testing.T) {
	want := bytes.Repeat([]byte("D"), 16<<10)
	respReader := bytes.NewReader(want)

	var gotMu sync.Mutex
	var got bytes.Buffer

	var client *scriptedHalfConn
	client = newScriptedHalfConn(
		func(p []byte) (int, error) {
			select {
			case <-client.cwCh:
				return 0, io.EOF
			case <-client.closed:
				return 0, net.ErrClosed
			}
		},
		func(p []byte) (int, error) {
			gotMu.Lock()
			got.Write(p)
			gotMu.Unlock()
			return len(p), nil
		},
	)

	target := newScriptedHalfConn(
		func(p []byte) (int, error) {
			if respReader.Len() > 0 {
				return respReader.Read(p)
			}
			return 0, syscall.ECONNRESET
		},
		nil,
	)

	start := time.Now()
	relay(client, target, RelayOpts{
		IdleTimeout:      5 * time.Second,
		CloseUpTimeout:   2 * time.Second,
		CloseDownTimeout: 5 * time.Second,
	}, "rst.example:443", 443)

	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("relay waited too long (%v), expected prompt exit after client observed CloseWrite", elapsed)
	}
	if client.cwCount.Load() != 1 {
		t.Fatalf("client CloseWrite count = %d, want 1", client.cwCount.Load())
	}
	if client.closedBeforeCW.Load() {
		t.Fatalf("client was Close()d before CloseWrite()")
	}
	gotMu.Lock()
	defer gotMu.Unlock()
	if !bytes.Equal(got.Bytes(), want) {
		t.Fatalf("client received %d bytes, want %d bytes", got.Len(), len(want))
	}
}

func TestRelayErrorPolicyDownstreamReadErrNoHalfClose(t *testing.T) {
	client := newScriptedConn(nil, nil)
	respReader := bytes.NewReader([]byte("early response"))
	target := newScriptedHalfConn(
		func(p []byte) (int, error) {
			if respReader.Len() > 0 {
				return respReader.Read(p)
			}
			return 0, syscall.ECONNRESET
		},
		nil,
	)

	start := time.Now()
	relay(client, target, RelayOpts{
		IdleTimeout:      5 * time.Second,
		CloseUpTimeout:   2 * time.Second,
		CloseDownTimeout: 5 * time.Second,
	}, "nohc.example:443", 443)

	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("relay without CloseWrite waited %v, want immediate force close", elapsed)
	}
}

func TestRelayErrorPolicyClientReadErrClosesTargetImmediately(t *testing.T) {
	client := newScriptedHalfConn(
		func(p []byte) (int, error) {
			return 0, errors.New("read: connection reset by peer")
		},
		nil,
	)
	target := newScriptedHalfConn(nil, nil)

	start := time.Now()
	relay(client, target, RelayOpts{
		IdleTimeout:      5 * time.Second,
		CloseUpTimeout:   2 * time.Second,
		CloseDownTimeout: 5 * time.Second,
	}, "clientrst.example:443", 443)

	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("client read error waited %v, want immediate target close (not CloseDownTimeout)", elapsed)
	}
	if target.cwCount.Load() != 0 {
		t.Fatalf("target CloseWrite count = %d, want 0 on client read error", target.cwCount.Load())
	}
}

func TestRelayErrorPolicyClientWriteErrClosesTargetImmediately(t *testing.T) {
	client := newScriptedHalfConn(
		nil,
		func(p []byte) (int, error) {
			return 0, errors.New("write: broken pipe")
		},
	)
	var target *scriptedHalfConn
	target = newScriptedHalfConn(
		func(p []byte) (int, error) {
			select {
			case <-target.closed:
				return 0, net.ErrClosed
			default:
				p[0] = 'X'
				return 1, nil
			}
		},
		nil,
	)

	start := time.Now()
	relay(client, target, RelayOpts{
		IdleTimeout:      5 * time.Second,
		CloseUpTimeout:   2 * time.Second,
		CloseDownTimeout: 5 * time.Second,
	}, "clientwerr.example:443", 443)

	if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
		t.Fatalf("client write error waited %v, want immediate target close", elapsed)
	}
	if client.cwCount.Load() != 0 {
		t.Fatalf("client CloseWrite count = %d, want 0 on client write error", client.cwCount.Load())
	}
}

func TestRelayErrorCloseTrueForcesImmediateClose(t *testing.T) {
	t.Run("upstream_write_err", func(t *testing.T) {
		client := newScriptedHalfConn(
			func(p []byte) (int, error) {
				p[0] = 'U'
				return 1, nil
			},
			nil,
		)
		target := newScriptedHalfConn(
			nil,
			func(p []byte) (int, error) {
				return 0, errors.New("write: broken pipe")
			},
		)
		start := time.Now()
		relay(client, target, RelayOpts{
			IdleTimeout:      5 * time.Second,
			CloseUpTimeout:   2 * time.Second,
			CloseDownTimeout: 5 * time.Second,
			ErrorClose:       true,
		}, "ec-up.example:80", 80)
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("ErrorClose=true upstream write err waited %v, want immediate close", elapsed)
		}
		if client.cwCount.Load() != 0 {
			t.Fatalf("client CloseWrite count = %d, want 0 when ErrorClose=true", client.cwCount.Load())
		}
	})

	t.Run("downstream_read_err", func(t *testing.T) {
		client := newScriptedHalfConn(nil, nil)
		respReader := bytes.NewReader([]byte("early response"))
		target := newScriptedHalfConn(
			func(p []byte) (int, error) {
				if respReader.Len() > 0 {
					return respReader.Read(p)
				}
				return 0, syscall.ECONNRESET
			},
			nil,
		)
		start := time.Now()
		relay(client, target, RelayOpts{
			IdleTimeout:      5 * time.Second,
			CloseUpTimeout:   2 * time.Second,
			CloseDownTimeout: 5 * time.Second,
			ErrorClose:       true,
		}, "ec-down.example:443", 443)
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("ErrorClose=true downstream read err waited %v, want immediate close", elapsed)
		}
		if client.cwCount.Load() != 0 {
			t.Fatalf("client CloseWrite count = %d, want 0 when ErrorClose=true", client.cwCount.Load())
		}
	})
}

func TestRelayDownstreamReadErrWhitelist(t *testing.T) {
	t.Run("zero_bytes_written_rst", func(t *testing.T) {
		client := newScriptedHalfConn(nil, nil)
		target := newScriptedHalfConn(
			func(p []byte) (int, error) {
				return 0, syscall.ECONNRESET
			},
			nil,
		)
		start := time.Now()
		relay(client, target, RelayOpts{
			IdleTimeout:      5 * time.Second,
			CloseUpTimeout:   2 * time.Second,
			CloseDownTimeout: 5 * time.Second,
		}, "zero-rst.example:443", 443)
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("zero-byte RST waited %v, want immediate close", elapsed)
		}
		if client.cwCount.Load() != 0 {
			t.Fatalf("client CloseWrite count = %d, want 0 on zero-byte RST", client.cwCount.Load())
		}
	})

	t.Run("non_rst_error_after_data", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			err  error
		}{
			{"aead_auth_failed", errors.New("aes: payload auth failed")},
			{"unexpected_eof", io.ErrUnexpectedEOF},
		} {
			t.Run(tc.name, func(t *testing.T) {
				client := newScriptedHalfConn(nil, nil)
				respReader := bytes.NewReader([]byte("partial payload"))
				target := newScriptedHalfConn(
					func(p []byte) (int, error) {
						if respReader.Len() > 0 {
							return respReader.Read(p)
						}
						return 0, tc.err
					},
					nil,
				)
				start := time.Now()
				relay(client, target, RelayOpts{
					IdleTimeout:      5 * time.Second,
					CloseUpTimeout:   2 * time.Second,
					CloseDownTimeout: 5 * time.Second,
				}, "auth-err.example:443", 443)
				if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
					t.Fatalf("%s waited %v, want immediate close", tc.name, elapsed)
				}
				if client.cwCount.Load() != 0 {
					t.Fatalf("client CloseWrite count = %d, want 0 on %s", client.cwCount.Load(), tc.name)
				}
			})
		}
	})

	t.Run("tunnel_conn_rst_after_data", func(t *testing.T) {
		client := newScriptedHalfConn(nil, nil)
		respReader := bytes.NewReader([]byte("partial tunnel payload"))
		rawTarget := newScriptedHalfConn(
			func(p []byte) (int, error) {
				if respReader.Len() > 0 {
					return respReader.Read(p)
				}
				return 0, syscall.ECONNRESET
			},
			nil,
		)
		tunnelTarget := layer(rawTarget, rawTarget)
		start := time.Now()
		relay(client, tunnelTarget, RelayOpts{
			IdleTimeout:      5 * time.Second,
			CloseUpTimeout:   2 * time.Second,
			CloseDownTimeout: 5 * time.Second,
		}, "tunnel-rst.example:443", 443)
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("tunnel RST waited %v, want immediate close", elapsed)
		}
		if client.cwCount.Load() != 0 {
			t.Fatalf("client CloseWrite count = %d, want 0 on tunnel RST", client.cwCount.Load())
		}
	})

	t.Run("close_up_timeout_zero_skips_close_write", func(t *testing.T) {
		client := newScriptedHalfConn(nil, nil)
		respReader := bytes.NewReader([]byte("early response"))
		target := newScriptedHalfConn(
			func(p []byte) (int, error) {
				if respReader.Len() > 0 {
					return respReader.Read(p)
				}
				return 0, syscall.ECONNRESET
			},
			nil,
		)
		start := time.Now()
		relay(client, target, RelayOpts{
			IdleTimeout:      5 * time.Second,
			CloseUpTimeout:   0,
			CloseDownTimeout: 5 * time.Second,
		}, "zero-timeout.example:443", 443)
		if elapsed := time.Since(start); elapsed > 500*time.Millisecond {
			t.Fatalf("CloseUpTimeout=0 waited %v, want immediate close", elapsed)
		}
		if client.cwCount.Load() != 0 {
			t.Fatalf("client CloseWrite count = %d, want 0 when CloseUpTimeout <= 0", client.cwCount.Load())
		}
	})
}

func TestConfigErrorCloseJSONKeys(t *testing.T) {
	for _, tc := range []struct {
		name string
		json string
		want bool
	}{
		{"underscore_true", `{"error_close": true, "ServeNodes": ["socks5://:1080"]}`, true},
		{"hyphen_true", `{"error-close": true, "ServeNodes": ["socks5://:1080"]}`, true},
		{"underscore_overrides_hyphen", `{"error_close": false, "error-close": true, "ServeNodes": ["socks5://:1080"]}`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "cfg.json")
			if err := os.WriteFile(p, []byte(tc.json), 0o600); err != nil {
				t.Fatal(err)
			}
			cfg, err := LoadConfig(p)
			if err != nil {
				t.Fatal(err)
			}
			got := cfg.apply(RouteDefaults{}, nil).ErrorClose
			if got != tc.want {
				t.Fatalf("ErrorClose = %v, want %v", got, tc.want)
			}
			// CLI -error-close flag takes precedence over both JSON keys.
			gotSkipped := cfg.apply(RouteDefaults{ErrorClose: !tc.want}, map[string]bool{"error-close": true}).ErrorClose
			if gotSkipped != !tc.want {
				t.Fatalf("skipped ErrorClose = %v, want %v", gotSkipped, !tc.want)
			}
		})
	}
}
