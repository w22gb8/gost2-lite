package shadowaead

import (
	"bytes"
	"net"
	"sync"
	"testing"

	"github.com/go-gost/go-shadowsocks2/core"
	"github.com/go-gost/go-shadowsocks2/socks"
)

func TestStreamConnLockFreeReleaseRead(t *testing.T) {
	ciph, err := AESGCM(core.MetaCipher{
		Name:      "aes-256-gcm",
		KeySize:   32,
		SaltSize:  32,
		NonceSize: 12,
		TagSize:   16,
	}, "test-password")
	if err != nil {
		t.Fatal(err)
	}

	// 1. Concurrent raw Close while Read loop runs, then lock-free ReleaseRead after Read loop exits
	for iter := 0; iter < 16; iter++ {
		cRaw, sRaw := net.Pipe()
		cli := NewConn(cRaw, ciph).(*streamConn)
		srv := NewConn(sRaw, ciph).(*streamConn)
		if err := cli.InitClient(socks.ParseAddr("example.com:443")); err != nil {
			t.Fatal(err)
		}

		payload := bytes.Repeat([]byte{byte(iter + 1)}, 40<<10)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			defer cli.ReleaseRead()
			_, _ = cli.Write(payload)
			buf := make([]byte, 4096)
			for {
				if _, err := cli.Read(buf); err != nil {
					return
				}
			}
		}()
		go func() {
			defer wg.Done()
			defer srv.ReleaseRead()
			if err := srv.InitServer(); err != nil {
				return
			}
			buf := make([]byte, 32766)
			for {
				n, err := srv.Read(buf)
				if n > 0 {
					_, _ = srv.Write(buf[:n])
				}
				if err != nil {
					return
				}
			}
		}()

		_ = cRaw.Close()
		_ = sRaw.Close()
		wg.Wait()
	}

	// 2. Bad handshake in InitServer immediately releases pooled BufReader buffer
	cRaw, sRaw := net.Pipe()
	srv := NewConn(sRaw, ciph).(*streamConn)
	go func() {
		_, _ = cRaw.Write(bytes.Repeat([]byte{0xAB}, 64))
		_ = cRaw.Close()
	}()
	if err := srv.InitServer(); err == nil {
		t.Fatal("expected InitServer error for garbage handshake")
	}
	if srv.r != nil {
		if br, ok := srv.r.Reader.(*core.BufReader); ok && br.Buffered() != 0 {
			t.Fatalf("expected released BufReader after InitServer error, buffered=%d", br.Buffered())
		}
		if srv.r.bufp != nil {
			t.Fatal("expected nil r.bufp after InitServer error")
		}
	}
	srv.ReleaseRead()
	_ = sRaw.Close()
	_ = cRaw.Close()
}
