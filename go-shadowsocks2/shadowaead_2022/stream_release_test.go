package shadowaead2022

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net"
	"sync"
	"testing"

	"github.com/go-gost/go-shadowsocks2/core"
	"github.com/go-gost/go-shadowsocks2/socks"
)

func TestStreamConn2022LockFreeReleaseRead(t *testing.T) {
	var rawKey [32]byte
	if _, err := io.ReadFull(rand.Reader, rawKey[:]); err != nil {
		t.Fatal(err)
	}
	ciph, err := AESGCM(core.MetaCipher{
		Name:      "2022-blake3-aes-256-gcm",
		KeySize:   32,
		SaltSize:  32,
		NonceSize: 12,
		TagSize:   16,
	}, base64.StdEncoding.EncodeToString(rawKey[:]))
	if err != nil {
		t.Fatal(err)
	}

	// 1. Concurrent raw Close while Read loop runs, then lock-free ReleaseRead after Read loop exits
	for iter := 0; iter < 16; iter++ {
		cRaw, sRaw := net.Pipe()
		cli := NewConn(cRaw, ciph, nil, core.ROLE_CLIENT).(*streamConn)
		srv := NewConn(sRaw, ciph, nil, core.ROLE_SERVER).(*streamConn)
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
	srv := NewConn(sRaw, ciph, nil, core.ROLE_SERVER).(*streamConn)
	go func() {
		_, _ = cRaw.Write(bytes.Repeat([]byte{0xCD}, 64))
		_ = cRaw.Close()
	}()
	if err := srv.InitServer(); err == nil {
		t.Fatal("expected InitServer error for garbage 2022 handshake")
	}
	if srv.r != nil {
		if br, ok := srv.r.Reader.(*core.BufReader); ok && br.Buffered() != 0 {
			t.Fatalf("expected released BufReader after 2022 InitServer error, buffered=%d", br.Buffered())
		}
		if srv.r.bufp != nil {
			t.Fatal("expected nil r.bufp after 2022 InitServer error")
		}
	}
	srv.ReleaseRead()
	_ = sRaw.Close()
	_ = cRaw.Close()
}
