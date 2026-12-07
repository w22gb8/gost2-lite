package shadowaead2022

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"io"
	"net"
	"sync"
	"testing"

	"github.com/go-gost/go-shadowsocks2/core"
	"github.com/go-gost/go-shadowsocks2/socks"
)

func testCipher(t *testing.T, pad PadConfig) core.ShadowCipher {
	t.Helper()
	var key [32]byte
	if _, err := io.ReadFull(rand.Reader, key[:]); err != nil {
		t.Fatal(err)
	}
	return testCipherWithKey(t, key[:], pad)
}

func testCipherWithKey(t *testing.T, key []byte, pad PadConfig) core.ShadowCipher {
	t.Helper()
	meta := core.MetaCipher{
		Name:      "2022-blake3-aes-256-gcm",
		KeySize:   32,
		SaltSize:  32,
		NonceSize: 12,
		TagSize:   16,
	}
	ciph, err := AESGCM(meta, base64.StdEncoding.EncodeToString(key))
	if err != nil {
		t.Fatal(err)
	}
	p := ciph.(*cp)
	if err := p.SetPadConfig(pad.Enabled, pad.PadChunks, pad.MinPad, pad.MaxPad); err != nil {
		t.Fatal(err)
	}
	return ciph
}

func runRoundTrip(t *testing.T, cliPad, srvPad PadConfig, clientFirstEmpty bool, chunks [][]byte) {
	t.Helper()
	var key [32]byte
	if _, err := io.ReadFull(rand.Reader, key[:]); err != nil {
		t.Fatal(err)
	}
	cliCiph := testCipherWithKey(t, key[:], cliPad)
	srvCiph := testCipherWithKey(t, key[:], srvPad)

	cRaw, sRaw := net.Pipe()
	defer cRaw.Close()
	defer sRaw.Close()

	cli := cliCiph.TCPConn(cRaw, nil, core.ROLE_CLIENT)
	srv := srvCiph.TCPConn(sRaw, nil, core.ROLE_SERVER)

	target := socks.ParseAddr("example.com:443")
	if err := cli.InitClient(target); err != nil {
		t.Fatal(err)
	}

	var want bytes.Buffer
	for _, ch := range chunks {
		want.Write(ch)
	}
	wantBytes := want.Bytes()

	var wg sync.WaitGroup
	errCh := make(chan error, 2)

	// Server goroutine: InitServer, echo everything back
	wg.Add(1)
	go func() {
		defer wg.Done()
		if err := srv.InitServer(); err != nil {
			errCh <- err
			return
		}
		if srv.Target().String() != "example.com:443" {
			errCh <- io.ErrUnexpectedEOF
			return
		}
		got := make([]byte, len(wantBytes))
		if _, err := io.ReadFull(srv, got); err != nil {
			errCh <- err
			return
		}
		if !bytes.Equal(got, wantBytes) {
			errCh <- io.ErrShortWrite
			return
		}
		// Echo back in varied chunk sizes (small + large) to exercise server padding & steady state
		for _, ch := range chunks {
			if _, err := srv.Write(ch); err != nil {
				errCh <- err
				return
			}
		}
	}()

	// Client write
	wg.Add(1)
	go func() {
		defer wg.Done()
		if clientFirstEmpty {
			if err := cli.ClientFirstWrite(); err != nil {
				errCh <- err
				return
			}
		}
		for _, ch := range chunks {
			if _, err := cli.Write(ch); err != nil {
				errCh <- err
				return
			}
		}
		// Read echo back using both 4K and 32K buffers to test small-read, fast-path, and more()
		var got bytes.Buffer
		small := make([]byte, 4096)
		big := make([]byte, core.Buf32KSize)
		useBig := false
		for got.Len() < len(wantBytes) {
			buf := small
			if useBig {
				buf = big
			}
			n, err := cli.Read(buf)
			if n > 0 {
				got.Write(buf[:n])
				if !useBig && n == len(small) {
					useBig = true
				}
			}
			if err != nil {
				errCh <- err
				return
			}
		}
		if !bytes.Equal(got.Bytes(), wantBytes) {
			errCh <- io.ErrShortWrite
			return
		}
	}()

	wg.Wait()
	close(errCh)
	for err := range errCh {
		if err != nil {
			t.Fatalf("roundtrip failed: %v", err)
		}
	}
}

func TestExtPadModes(t *testing.T) {
	bulk := make([]byte, 64*1024+123)
	for i := range bulk {
		bulk[i] = byte(i*31 + 7)
	}
	chunks := [][]byte{
		[]byte("hi"),
		[]byte("second small interactive message"),
		bytes.Repeat([]byte("A"), 500),
		bytes.Repeat([]byte("B"), 17000), // > writeChunkSize
		bulk,                              // > 4 chunks, crosses from padded to unpadded steady state
		[]byte("tail small packet after steady state"),
	}

	// 1. Standard <-> Standard (0 params, 100% original SIP022)
	t.Run("standard", func(t *testing.T) {
		runRoundTrip(t, PadConfig{}, PadConfig{}, false, chunks)
		runRoundTrip(t, PadConfig{}, PadConfig{}, true, chunks)
	})

	// 2. Both sides ext_pad with defaults (chunks=8, pad=64..900)
	t.Run("both_default_extpad", func(t *testing.T) {
		cfg := PadConfig{Enabled: true, PadChunks: 8, MinPad: 64, MaxPad: 900}
		runRoundTrip(t, cfg, cfg, false, chunks)
		runRoundTrip(t, cfg, cfg, true, chunks)
	})

	// 3. Both sides ext_pad with large padding (pad=256..2048)
	t.Run("both_large_pad", func(t *testing.T) {
		cfg := PadConfig{Enabled: true, PadChunks: 8, MinPad: 256, MaxPad: 2048}
		runRoundTrip(t, cfg, cfg, false, chunks)
		runRoundTrip(t, cfg, cfg, true, chunks)
	})

	// 4. Asymmetric: Client pads, Server only accepts ext_pad (pad_chunks=0)
	t.Run("asymmetric_client_pad_only", func(t *testing.T) {
		cli := PadConfig{Enabled: true, PadChunks: 6, MinPad: 0, MaxPad: 900}
		srv := PadConfig{Enabled: true, PadChunks: 0}
		runRoundTrip(t, cli, srv, false, chunks)
	})

	// 5. Backward compat: Standard Client -> ext_pad-enabled Server (pad_chunks=0)
	t.Run("standard_client_to_extpad_server", func(t *testing.T) {
		cli := PadConfig{}
		srv := PadConfig{Enabled: true, PadChunks: 0}
		runRoundTrip(t, cli, srv, false, chunks)
	})
}

func TestSetPadConfigValidation(t *testing.T) {
	ciph := testCipher(t, PadConfig{}).(*cp)
	if err := ciph.SetPadConfig(false, 4, 64, 900); err == nil {
		t.Fatal("expected error when enabled=false and padChunks>0")
	}
	if err := ciph.SetPadConfig(true, 4, 500, 100); err == nil {
		t.Fatal("expected error when minPad>maxPad")
	}
	if err := ciph.SetPadConfig(true, 4, 64, MaxExtPadLength+1); err == nil {
		t.Fatal("expected error when maxPad>MaxExtPadLength")
	}
	if err := ciph.SetPadConfig(true, 4, 0, 0); err == nil {
		t.Fatal("expected error when padChunks>0 and maxPad==0")
	}
	if err := ciph.SetPadConfig(true, 0, 0, 0); err != nil {
		t.Fatalf("unexpected error for receive-only ext_pad (padChunks=0, maxPad=0): %v", err)
	}
	if err := ciph.SetPadConfig(true, 4, 64, MaxExtPadLength); err != nil {
		t.Fatalf("unexpected error at MaxExtPadLength: %v", err)
	}
}

func TestExtPadRejectsInvalidLength(t *testing.T) {
	var key [32]byte
	block, err := aes.NewCipher(key[:])
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	for _, size := range []int{0, 1, 2, writeChunkSize + 1, extPadLenMask} {
		r := newReader(bytes.NewReader(nil), aead, 32)
		r.extPad = true
		r.nextSize = (size | extPadFlag) + 1
		if _, _, err := r.readPayloadChunkInto(make([]byte, 4096)); err != ErrInvalidHeader {
			t.Errorf("extPad size=%d: got err=%v, want ErrInvalidHeader", size, err)
		}
		if r.bufp != nil {
			t.Errorf("extPad size=%d: unexpectedly borrowed pooled buffer before rejecting header", size)
		}
	}
}

type discardWriterConn struct {
	net.Conn
	w io.Writer
}

func (c *discardWriterConn) Write(p []byte) (int, error) {
	return c.w.Write(p)
}

func TestExtPadChunkQuotaAccounting(t *testing.T) {
	// 1. writer.Write: only decrements paddedChunksLeft when padLen > 0 (an actual 0x8000 padded chunk is sent).
	t.Run("data_chunks_only_count_when_padded", func(t *testing.T) {
		var key [32]byte
		block, err := aes.NewCipher(key[:])
		if err != nil {
			t.Fatal(err)
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			t.Fatal(err)
		}
		oh := aead.Overhead()

		const wantQuota = 4
		for trial := 0; trial < 8; trial++ {
			var wire bytes.Buffer
			w := newWriter(&wire, aead)
			w.padCfg = PadConfig{Enabled: true, PadChunks: wantQuota, MinPad: 0, MaxPad: 1}
			w.paddedChunksLeft = wantQuota

			for i := 0; i < 200 && w.paddedChunksLeft > 0; i++ {
				if _, err := w.Write([]byte("hello")); err != nil {
					t.Fatal(err)
				}
			}
			if w.paddedChunksLeft != 0 {
				t.Fatalf("trial %d: paddedChunksLeft = %d, want 0", trial, w.paddedChunksLeft)
			}
			// Subsequent writes after quota exhaustion must never emit 0x8000 chunks.
			for i := 0; i < 3; i++ {
				if _, err := w.Write([]byte("steady")); err != nil {
					t.Fatal(err)
				}
			}

			rnonce := make([]byte, aead.NonceSize())
			raw := wire.Bytes()
			extPadCount := 0
			for len(raw) > 0 {
				hdr, err := aead.Open(nil, rnonce, raw[:2+oh], nil)
				if err != nil {
					t.Fatalf("trial %d: decrypt len failed: %v", trial, err)
				}
				core.Increment(rnonce)
				raw = raw[2+oh:]

				rawLen := int(binary.BigEndian.Uint16(hdr))
				var size int
				if (rawLen & extPadFlag) != 0 {
					extPadCount++
					size = rawLen & extPadLenMask
				} else {
					size = rawLen & payloadSizeMask
				}
				if _, err := aead.Open(nil, rnonce, raw[:size+oh], nil); err != nil {
					t.Fatalf("trial %d: decrypt payload failed: %v", trial, err)
				}
				core.Increment(rnonce)
				raw = raw[size+oh:]
			}
			if extPadCount != wantQuota {
				t.Fatalf("trial %d: emitted %d extended padded chunks, want exact quota %d", trial, extPadCount, wantQuota)
			}
		}
	})

	// 2. sendServerHeader: only decrements paddedChunksLeft when usePaddedChunk is true.
	t.Run("server_header_quota_matches_usePaddedChunk", func(t *testing.T) {
		cfg := PadConfig{Enabled: true, PadChunks: 4, MinPad: 64, MaxPad: 256}
		ciph := testCipher(t, cfg)
		addr := bytes.Repeat([]byte{0x11}, 32)

		// Case A: initialPayload fills writeChunkSize -> maxPadLimit <= 0 -> usePaddedChunk == false -> quota untouched.
		var wireA bytes.Buffer
		scA := ciph.TCPConn(&discardWriterConn{w: &wireA}, nil, core.ROLE_SERVER).(*streamConn)
		scA.receivedSalt = addr
		if err := scA.initWriter(); err != nil {
			t.Fatal(err)
		}
		fullPayload := bytes.Repeat([]byte("X"), writeChunkSize)
		if err := scA.sendServerHeader(fullPayload); err != nil {
			t.Fatal(err)
		}
		if scA.w.paddedChunksLeft != cfg.PadChunks {
			t.Fatalf("server header without padded chunk consumed quota: left=%d, want %d", scA.w.paddedChunksLeft, cfg.PadChunks)
		}

		// Case B: small initialPayload -> usePaddedChunk == true -> quota decremented by 1.
		var wireB bytes.Buffer
		scB := ciph.TCPConn(&discardWriterConn{w: &wireB}, nil, core.ROLE_SERVER).(*streamConn)
		scB.receivedSalt = addr
		if err := scB.initWriter(); err != nil {
			t.Fatal(err)
		}
		if err := scB.sendServerHeader([]byte("ok")); err != nil {
			t.Fatal(err)
		}
		if scB.w.paddedChunksLeft != cfg.PadChunks-1 {
			t.Fatalf("server header with padded chunk left=%d, want %d", scB.w.paddedChunksLeft, cfg.PadChunks-1)
		}
	})

	// 3. sendClientHeaders: only decrements paddedChunksLeft when padLen > 0.
	t.Run("client_header_quota_matches_padLen", func(t *testing.T) {
		cfg := PadConfig{Enabled: true, PadChunks: 4, MinPad: 64, MaxPad: 256}
		ciph := testCipher(t, cfg)
		target := socks.ParseAddr("example.com:443")

		// Case A: initialPayload leaves 0 room for padding -> padLen == 0 -> quota untouched.
		var wireA bytes.Buffer
		scA := ciph.TCPConn(&discardWriterConn{w: &wireA}, nil, core.ROLE_CLIENT).(*streamConn)
		if err := scA.InitClient(target); err != nil {
			t.Fatal(err)
		}
		if err := scA.initWriter(); err != nil {
			t.Fatal(err)
		}
		exactPayload := bytes.Repeat([]byte("Y"), writeChunkSize-len(target)-2)
		if err := scA.sendClientHeaders(exactPayload); err != nil {
			t.Fatal(err)
		}
		if scA.variableHeader.PaddingLength != 0 {
			t.Fatalf("expected PaddingLength=0, got %d", scA.variableHeader.PaddingLength)
		}
		if scA.w.paddedChunksLeft != cfg.PadChunks {
			t.Fatalf("client header with padLen=0 consumed quota: left=%d, want %d", scA.w.paddedChunksLeft, cfg.PadChunks)
		}

		// Case B: small initialPayload -> padLen > 0 -> quota decremented by 1.
		var wireB bytes.Buffer
		scB := ciph.TCPConn(&discardWriterConn{w: &wireB}, nil, core.ROLE_CLIENT).(*streamConn)
		if err := scB.InitClient(target); err != nil {
			t.Fatal(err)
		}
		if err := scB.initWriter(); err != nil {
			t.Fatal(err)
		}
		if err := scB.sendClientHeaders([]byte("hi")); err != nil {
			t.Fatal(err)
		}
		if scB.variableHeader.PaddingLength == 0 {
			t.Fatal("expected PaddingLength > 0 for small initialPayload")
		}
		if scB.w.paddedChunksLeft != cfg.PadChunks-1 {
			t.Fatalf("client header with padLen>0 left=%d, want %d", scB.w.paddedChunksLeft, cfg.PadChunks-1)
		}
	})
}
