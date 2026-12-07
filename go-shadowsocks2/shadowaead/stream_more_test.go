package shadowaead

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"io"
	"testing"

	"github.com/go-gost/go-shadowsocks2/core"
)

func newTestAEAD(t *testing.T) cipher.AEAD {
	t.Helper()
	key := bytes.Repeat([]byte{0x2A}, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		t.Fatal(err)
	}
	return aead
}

// sealChunk encodes one AEAD v1 record (encrypted 2B len + encrypted payload) and advances nonce.
func sealChunk(aead cipher.AEAD, nonce []byte, payload []byte) []byte {
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(payload)))
	out := aead.Seal(nil, nonce, lenBuf[:], nil)
	increment(nonce)
	out = aead.Seal(out, nonce, payload, nil)
	increment(nonce)
	return out
}

// stepReader serves pre-baked wire chunks one Read at a time and can fail if Read is called
// unexpectedly (to prove r.more() never blocks waiting for an unarrived frame).
type stepReader struct {
	chunks    [][]byte
	idx       int
	readCalls int
	onRead    func(call int)
}

func (s *stepReader) Read(p []byte) (int, error) {
	s.readCalls++
	if s.onRead != nil {
		s.onRead(s.readCalls)
	}
	for s.idx < len(s.chunks) && len(s.chunks[s.idx]) == 0 {
		s.idx++
	}
	if s.idx >= len(s.chunks) {
		return 0, io.EOF
	}
	n := copy(p, s.chunks[s.idx])
	s.chunks[s.idx] = s.chunks[s.idx][n:]
	return n, nil
}

func TestReaderMoreCoalescingAndBoundaries(t *testing.T) {
	// 1. Multiple small frames arriving together in a 4 KiB buffer coalesce in one Read.
	t.Run("small_frames_in_4K_buf", func(t *testing.T) {
		aead := newTestAEAD(t)
		wnonce := make([]byte, aead.NonceSize())
		var wire, want []byte
		for i := 0; i < 5; i++ {
			msg := bytes.Repeat([]byte{byte('a' + i)}, 200)
			wire = append(wire, sealChunk(aead, wnonce, msg)...)
			want = append(want, msg...)
		}
		sr := &stepReader{chunks: [][]byte{wire}}
		br := core.NewBufReader(sr, core.Buf4KSize, core.Buf32KSize)
		defer br.Release()
		r := newReader(br, aead)

		buf := make([]byte, core.Buf4KSize)
		n, err := r.Read(buf)
		if err != nil {
			t.Fatalf("Read err: %v", err)
		}
		if !bytes.Equal(buf[:n], want) {
			t.Fatalf("got %d bytes, want all %d coalesced bytes in one Read", n, len(want))
		}
		if sr.readCalls != 1 {
			t.Fatalf("underlying reads = %d, want 1", sr.readCalls)
		}
		if n, err := r.Read(buf); n != 0 || err != io.EOF {
			t.Fatalf("EOF Read = (%d, %v), want (0, io.EOF)", n, err)
		}
	})

	// 2. Buffer with remaining space < 16383 still coalesces subsequent fitting frames.
	t.Run("remaining_under_16383_still_coalesces", func(t *testing.T) {
		aead := newTestAEAD(t)
		wnonce := make([]byte, aead.NonceSize())
		pad := bytes.Repeat([]byte{0x01}, 4000)
		p1 := bytes.Repeat([]byte{0x11}, 12000)
		p2 := bytes.Repeat([]byte{0x22}, 1500)
		p3 := bytes.Repeat([]byte{0x33}, 1200)

		// Prime BufReader into 32K tier via 2 full 4K fills first, then deliver p1+p2+p3 together.
		var wire []byte
		wire = append(wire, sealChunk(aead, wnonce, pad)...)
		wire = append(wire, sealChunk(aead, wnonce, pad)...)
		wire = append(wire, sealChunk(aead, wnonce, p1)...)
		wire = append(wire, sealChunk(aead, wnonce, p2)...)
		wire = append(wire, sealChunk(aead, wnonce, p3)...)

		sr := &stepReader{chunks: [][]byte{wire[:8192], wire[8192:]}}
		br := core.NewBufReader(sr, core.Buf4KSize, core.Buf32KSize)
		defer br.Release()
		r := newReader(br, aead)

		warmup := make([]byte, 8000)
		if _, err := io.ReadFull(r, warmup); err != nil {
			t.Fatalf("warmup ReadFull: %v", err)
		}

		// Caller provides 15000 B (< 16383 B): p1(12000) leaves 3000 B, enough for p2(1500) + p3(1200).
		dst := make([]byte, 15000)
		n, err := r.Read(dst)
		if err != nil {
			t.Fatalf("Read err: %v", err)
		}
		want := append(append(append([]byte(nil), p1...), p2...), p3...)
		if !bytes.Equal(dst[:n], want) {
			t.Fatalf("got %d bytes, want %d bytes coalesced into 15000B buffer", n, len(want))
		}
	})

	// 3. Next frame exceeds remaining len(b): must not overflow, preserves nextSize for next Read.
	t.Run("next_frame_larger_than_remaining_space", func(t *testing.T) {
		aead := newTestAEAD(t)
		wnonce := make([]byte, aead.NonceSize())
		p1 := bytes.Repeat([]byte{0xA1}, 600)
		p2 := bytes.Repeat([]byte{0xB2}, 500)
		wire := append(sealChunk(aead, wnonce, p1), sealChunk(aead, wnonce, p2)...)

		sr := &stepReader{chunks: [][]byte{wire}}
		br := core.NewBufReader(sr, core.Buf4KSize, core.Buf32KSize)
		defer br.Release()
		r := newReader(br, aead)

		// Only 900B space: fits p1(600), remaining 300B < p2(500)
		dst := make([]byte, 900)
		n, err := r.Read(dst)
		if err != nil {
			t.Fatalf("1st Read err: %v", err)
		}
		if !bytes.Equal(dst[:n], p1) {
			t.Fatalf("1st Read got %d bytes, want p1 (%d)", n, len(p1))
		}
		if r.nextSize != len(p2)+1 {
			t.Fatalf("expected r.nextSize=%d preserved, got %d", len(p2)+1, r.nextSize)
		}
		n, err = r.Read(dst)
		if err != nil {
			t.Fatalf("2nd Read err: %v", err)
		}
		if !bytes.Equal(dst[:n], p2) {
			t.Fatalf("2nd Read got %d bytes, want p2 (%d)", n, len(p2))
		}
	})

	// 4. Next frame length header arrived, payload body not yet arrived: must return immediately without extra Read.
	t.Run("header_arrived_body_pending_nonblocking", func(t *testing.T) {
		aead := newTestAEAD(t)
		wnonce := make([]byte, aead.NonceSize())
		p1 := bytes.Repeat([]byte{0x41}, 500)
		p2 := bytes.Repeat([]byte{0x42}, 200)
		c1 := sealChunk(aead, wnonce, p1)
		c2 := sealChunk(aead, wnonce, p2)
		hdrLen := 2 + aead.Overhead()

		// First delivery has full c1 + ONLY c2's encrypted length header (body not arrived yet).
		firstPkt := append(append([]byte(nil), c1...), c2[:hdrLen]...)
		secondPkt := c2[hdrLen:]

		allowSecond := false
		sr := &stepReader{
			chunks: [][]byte{firstPkt, secondPkt},
			onRead: func(call int) {
				if call >= 2 && !allowSecond {
					t.Errorf("r.more() blocked/triggered underlying Read #%d while waiting for unarrived frame body", call)
				}
			},
		}
		br := core.NewBufReader(sr, core.Buf4KSize, core.Buf32KSize)
		defer br.Release()
		r := newReader(br, aead)

		buf := make([]byte, core.Buf4KSize)
		n, err := r.Read(buf)
		if err != nil {
			t.Fatalf("1st Read err: %v", err)
		}
		if !bytes.Equal(buf[:n], p1) {
			t.Fatalf("1st Read got %d bytes, want p1 (%d)", n, len(p1))
		}
		if r.nextSize != len(p2)+1 {
			t.Fatalf("expected r.nextSize=%d, got %d", len(p2)+1, r.nextSize)
		}

		// Now release the body of frame 2 and verify clean delivery.
		allowSecond = true
		n, err = r.Read(buf)
		if err != nil {
			t.Fatalf("2nd Read err: %v", err)
		}
		if !bytes.Equal(buf[:n], p2) {
			t.Fatalf("2nd Read got %d bytes, want p2 (%d)", n, len(p2))
		}
	})

	// 5. Empty payload chunk (size == 0) and max-size payload chunk (0x3FFF) preserve nonce & state.
	t.Run("empty_and_max_payload", func(t *testing.T) {
		aead := newTestAEAD(t)
		wnonce := make([]byte, aead.NonceSize())
		p1 := []byte("hello")
		pMax := bytes.Repeat([]byte{0x7E}, payloadSizeMask)
		pTail := []byte("tail")

		var wire []byte
		wire = append(wire, sealChunk(aead, wnonce, p1)...)
		wire = append(wire, sealChunk(aead, wnonce, nil)...) // empty chunk
		wire = append(wire, sealChunk(aead, wnonce, pMax)...)
		wire = append(wire, sealChunk(aead, wnonce, nil)...) // trailing empty chunk
		wire = append(wire, sealChunk(aead, wnonce, pTail)...)

		sr := &stepReader{chunks: [][]byte{wire}}
		br := core.NewBufReader(sr, core.Buf4KSize, core.Buf32KSize)
		defer br.Release()
		r := newReader(br, aead)

		got, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("ReadAll err: %v", err)
		}
		want := append(append(append([]byte(nil), p1...), pMax...), pTail...)
		if !bytes.Equal(got, want) {
			t.Fatalf("ReadAll len=%d, want %d (content mismatch)", len(got), len(want))
		}
	})

	// 6. AEAD auth failure on 2nd frame (payload & header): delivers 1st frame, reports auth error on 2nd Read.
	t.Run("auth_failure_on_second_frame_body", func(t *testing.T) {
		aead := newTestAEAD(t)
		wnonce := make([]byte, aead.NonceSize())
		p1 := bytes.Repeat([]byte{0x55}, 300)
		p2 := bytes.Repeat([]byte{0x66}, 300)
		c1 := sealChunk(aead, wnonce, p1)
		c2 := sealChunk(aead, wnonce, p2)
		c2[len(c2)-1] ^= 0xFF // corrupt payload tag

		sr := &stepReader{chunks: [][]byte{append(c1, c2...)}}
		br := core.NewBufReader(sr, core.Buf4KSize, core.Buf32KSize)
		defer br.Release()
		r := newReader(br, aead)

		buf := make([]byte, core.Buf4KSize)
		n, err := r.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], p1) {
			t.Fatalf("1st Read = (%d, %v), want p1(%d) with nil err", n, err, len(p1))
		}
		if n2, err2 := r.Read(buf); err2 == nil {
			t.Fatalf("2nd Read expected auth error, got (%d, nil)", n2)
		}
	})

	t.Run("auth_failure_on_second_frame_header", func(t *testing.T) {
		aead := newTestAEAD(t)
		wnonce := make([]byte, aead.NonceSize())
		p1 := bytes.Repeat([]byte{0x77}, 300)
		p2 := bytes.Repeat([]byte{0x88}, 300)
		c1 := sealChunk(aead, wnonce, p1)
		c2 := sealChunk(aead, wnonce, p2)
		c2[0] ^= 0xFF // corrupt length header

		sr := &stepReader{chunks: [][]byte{append(c1, c2...)}}
		br := core.NewBufReader(sr, core.Buf4KSize, core.Buf32KSize)
		defer br.Release()
		r := newReader(br, aead)

		buf := make([]byte, core.Buf4KSize)
		n, err := r.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], p1) {
			t.Fatalf("1st Read = (%d, %v), want p1(%d) with nil err", n, err, len(p1))
		}
		if n2, err2 := r.Read(buf); err2 == nil {
			t.Fatalf("2nd Read expected header auth error, got (%d, nil)", n2)
		}
	})

	// 7. Draining leftover into a larger buffer coalesces the next already-buffered frame via more().
	t.Run("leftover_drain_coalesces_next_frame", func(t *testing.T) {
		aead := newTestAEAD(t)
		wnonce := make([]byte, aead.NonceSize())
		p1 := bytes.Repeat([]byte{0xC1}, 3000)
		p2 := bytes.Repeat([]byte{0xC2}, 500)
		wire := append(sealChunk(aead, wnonce, p1), sealChunk(aead, wnonce, p2)...)

		sr := &stepReader{chunks: [][]byte{wire}}
		br := core.NewBufReader(sr, core.Buf4KSize, core.Buf32KSize)
		defer br.Release()
		r := newReader(br, aead)

		// 1st Read with 1000B forces fallback into r.buf and leaves 2000B leftover while p2 sits in BufReader.
		small := make([]byte, 1000)
		n1, err := r.Read(small)
		if err != nil || n1 != 1000 || !bytes.Equal(small, p1[:1000]) {
			t.Fatalf("1st Read = (%d, %v), want 1000 bytes of p1", n1, err)
		}

		// 2nd Read with 4K buffer must drain remaining 2000B of p1 AND coalesce p2(500B) in one Read.
		big := make([]byte, core.Buf4KSize)
		n2, err := r.Read(big)
		if err != nil {
			t.Fatalf("2nd Read err: %v", err)
		}
		want := append(append([]byte(nil), p1[1000:]...), p2...)
		if !bytes.Equal(big[:n2], want) {
			t.Fatalf("2nd Read got %d bytes, want %d bytes (leftover + coalesced p2)", n2, len(want))
		}
		if sr.readCalls != 1 {
			t.Fatalf("underlying reads = %d, want 1", sr.readCalls)
		}
	})
}
