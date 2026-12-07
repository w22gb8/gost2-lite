package shadowaead2022

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"io"
	"testing"

	"github.com/go-gost/go-shadowsocks2/core"
)

func newTestAEAD2022(t *testing.T) cipher.AEAD {
	t.Helper()
	key := bytes.Repeat([]byte{0x3B}, 32)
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

func sealChunk2022(aead cipher.AEAD, nonce []byte, payload []byte) []byte {
	var lenBuf [2]byte
	binary.BigEndian.PutUint16(lenBuf[:], uint16(len(payload)))
	out := aead.Seal(nil, nonce, lenBuf[:], nil)
	core.Increment(nonce)
	out = aead.Seal(out, nonce, payload, nil)
	core.Increment(nonce)
	return out
}

type stepReader2022 struct {
	chunks    [][]byte
	idx       int
	readCalls int
	onRead    func(call int)
}

func (s *stepReader2022) Read(p []byte) (int, error) {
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

func TestReader2022MoreCoalescingAndBoundaries(t *testing.T) {
	// 1. Multiple small frames arriving together in a 4 KiB buffer coalesce in one Read.
	t.Run("small_frames_in_4K_buf", func(t *testing.T) {
		aead := newTestAEAD2022(t)
		wnonce := make([]byte, aead.NonceSize())
		var wire, want []byte
		for i := 0; i < 5; i++ {
			msg := bytes.Repeat([]byte{byte('a' + i)}, 200)
			wire = append(wire, sealChunk2022(aead, wnonce, msg)...)
			want = append(want, msg...)
		}
		sr := &stepReader2022{chunks: [][]byte{wire}}
		br := core.NewBufReader(sr, core.Buf4KSize, core.Buf32KSize)
		defer br.Release()
		r := newReader(br, aead, 32)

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
		aead := newTestAEAD2022(t)
		wnonce := make([]byte, aead.NonceSize())
		pad := bytes.Repeat([]byte{0x01}, 4000)
		p1 := bytes.Repeat([]byte{0x11}, 12000)
		p2 := bytes.Repeat([]byte{0x22}, 1500)
		p3 := bytes.Repeat([]byte{0x33}, 1200)
		var wire []byte
		wire = append(wire, sealChunk2022(aead, wnonce, pad)...)
		wire = append(wire, sealChunk2022(aead, wnonce, pad)...)
		wire = append(wire, sealChunk2022(aead, wnonce, p1)...)
		wire = append(wire, sealChunk2022(aead, wnonce, p2)...)
		wire = append(wire, sealChunk2022(aead, wnonce, p3)...)

		sr := &stepReader2022{chunks: [][]byte{wire[:8192], wire[8192:]}}
		br := core.NewBufReader(sr, core.Buf4KSize, core.Buf32KSize)
		defer br.Release()
		r := newReader(br, aead, 32)

		warmup := make([]byte, 8000)
		if _, err := io.ReadFull(r, warmup); err != nil {
			t.Fatalf("warmup ReadFull: %v", err)
		}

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
		aead := newTestAEAD2022(t)
		wnonce := make([]byte, aead.NonceSize())
		p1 := bytes.Repeat([]byte{0xA1}, 600)
		p2 := bytes.Repeat([]byte{0xB2}, 500)
		wire := append(sealChunk2022(aead, wnonce, p1), sealChunk2022(aead, wnonce, p2)...)

		sr := &stepReader2022{chunks: [][]byte{wire}}
		br := core.NewBufReader(sr, core.Buf4KSize, core.Buf32KSize)
		defer br.Release()
		r := newReader(br, aead, 32)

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
		aead := newTestAEAD2022(t)
		wnonce := make([]byte, aead.NonceSize())
		p1 := bytes.Repeat([]byte{0x41}, 500)
		p2 := bytes.Repeat([]byte{0x42}, 200)
		c1 := sealChunk2022(aead, wnonce, p1)
		c2 := sealChunk2022(aead, wnonce, p2)
		hdrLen := 2 + aead.Overhead()

		firstPkt := append(append([]byte(nil), c1...), c2[:hdrLen]...)
		secondPkt := c2[hdrLen:]

		allowSecond := false
		sr := &stepReader2022{
			chunks: [][]byte{firstPkt, secondPkt},
			onRead: func(call int) {
				if call >= 2 && !allowSecond {
					t.Errorf("r.more() blocked/triggered underlying Read #%d while waiting for unarrived frame body", call)
				}
			},
		}
		br := core.NewBufReader(sr, core.Buf4KSize, core.Buf32KSize)
		defer br.Release()
		r := newReader(br, aead, 32)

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

		allowSecond = true
		n, err = r.Read(buf)
		if err != nil {
			t.Fatalf("2nd Read err: %v", err)
		}
		if !bytes.Equal(buf[:n], p2) {
			t.Fatalf("2nd Read got %d bytes, want p2 (%d)", n, len(p2))
		}
	})

	// 5. Empty payload chunk (size == 0) and max-size payload chunk (0xFFFF) preserve nonce & state.
	t.Run("empty_and_max_payload", func(t *testing.T) {
		aead := newTestAEAD2022(t)
		wnonce := make([]byte, aead.NonceSize())
		p1 := []byte("hello2022")
		pMax := bytes.Repeat([]byte{0x7E}, payloadSizeMask)
		pTail := []byte("tail2022")

		var wire []byte
		wire = append(wire, sealChunk2022(aead, wnonce, p1)...)
		wire = append(wire, sealChunk2022(aead, wnonce, nil)...)
		wire = append(wire, sealChunk2022(aead, wnonce, pMax)...)
		wire = append(wire, sealChunk2022(aead, wnonce, nil)...)
		wire = append(wire, sealChunk2022(aead, wnonce, pTail)...)

		sr := &stepReader2022{chunks: [][]byte{wire}}
		br := core.NewBufReader(sr, core.Buf4KSize, core.Buf32KSize)
		defer br.Release()
		r := newReader(br, aead, 32)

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
		aead := newTestAEAD2022(t)
		wnonce := make([]byte, aead.NonceSize())
		p1 := bytes.Repeat([]byte{0x55}, 300)
		p2 := bytes.Repeat([]byte{0x66}, 300)
		c1 := sealChunk2022(aead, wnonce, p1)
		c2 := sealChunk2022(aead, wnonce, p2)
		c2[len(c2)-1] ^= 0xFF

		sr := &stepReader2022{chunks: [][]byte{append(c1, c2...)}}
		br := core.NewBufReader(sr, core.Buf4KSize, core.Buf32KSize)
		defer br.Release()
		r := newReader(br, aead, 32)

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
		aead := newTestAEAD2022(t)
		wnonce := make([]byte, aead.NonceSize())
		p1 := bytes.Repeat([]byte{0x77}, 300)
		p2 := bytes.Repeat([]byte{0x88}, 300)
		c1 := sealChunk2022(aead, wnonce, p1)
		c2 := sealChunk2022(aead, wnonce, p2)
		c2[0] ^= 0xFF

		sr := &stepReader2022{chunks: [][]byte{append(c1, c2...)}}
		br := core.NewBufReader(sr, core.Buf4KSize, core.Buf32KSize)
		defer br.Release()
		r := newReader(br, aead, 32)

		buf := make([]byte, core.Buf4KSize)
		n, err := r.Read(buf)
		if err != nil || !bytes.Equal(buf[:n], p1) {
			t.Fatalf("1st Read = (%d, %v), want p1(%d) with nil err", n, err, len(p1))
		}
		if n2, err2 := r.Read(buf); err2 == nil {
			t.Fatalf("2nd Read expected header auth error, got (%d, nil)", n2)
		}
	})
}

func TestReader2022LargeChunks32K64K(t *testing.T) {
	// 1. 64 KiB (0xFFFF) chunks: sets largeChunks one-way on 1st chunk; subsequent chunks
	// decrypt in-place into 72K dst with zero fallback r.buf allocation and zero leftover.
	t.Run("64K_chunks_inplace_oneway", func(t *testing.T) {
		aead := newTestAEAD2022(t)
		wnonce := make([]byte, aead.NonceSize())
		var wire []byte
		chunks := make([][]byte, 4)
		for i := range chunks {
			chunks[i] = bytes.Repeat([]byte{byte(0x20 + i)}, payloadSizeMask)
			wire = append(wire, sealChunk2022(aead, wnonce, chunks[i])...)
		}

		sr := &stepReader2022{chunks: [][]byte{wire}}
		br := core.NewBufReader(sr, core.Buf4KSize, core.Buf32KSize)
		defer br.Release()
		r := newReader(br, aead, 32)

		// 1st Read starts with 4K dst (simulating copyActive initial tier): detects 64K chunk,
		// marks largeChunks=true, returns 4K + keeps leftover.
		buf4K := make([]byte, core.Buf4KSize)
		n, err := r.Read(buf4K)
		if err != nil || n != core.Buf4KSize {
			t.Fatalf("1st Read(4K) = (%d, %v), want (%d, nil)", n, err, core.Buf4KSize)
		}
		if !r.largeChunks {
			t.Fatal("expected largeChunks=true after 1st 64K chunk")
		}

		// Upgrade dst to 72K: drains leftover in one shot.
		buf72K := make([]byte, core.RecBufLarge)
		n2, err := r.Read(buf72K)
		if err != nil || n2 != payloadSizeMask-core.Buf4KSize {
			t.Fatalf("2nd Read(72K leftover) = (%d, %v), want (%d, nil)", n2, err, payloadSizeMask-core.Buf4KSize)
		}
		got0 := append(append([]byte(nil), buf4K[:n]...), buf72K[:n2]...)
		if !bytes.Equal(got0, chunks[0]) {
			t.Fatal("chunk 0 content mismatch")
		}
		if r.bufp != nil {
			t.Fatal("expected fallback r.buf released after draining leftover")
		}

		// Chunks 1..3: each must decrypt in-place into buf72K (r.bufp stays nil, zero leftover).
		for i := 1; i < len(chunks); i++ {
			ni, err := r.Read(buf72K)
			if err != nil || ni != payloadSizeMask {
				t.Fatalf("chunk %d Read(72K) = (%d, %v), want (%d, nil)", i, ni, err, payloadSizeMask)
			}
			if !bytes.Equal(buf72K[:ni], chunks[i]) {
				t.Fatalf("chunk %d content mismatch", i)
			}
			if r.bufp != nil || len(r.leftover) != 0 {
				t.Fatalf("chunk %d unexpectedly used fallback buffer or leftover", i)
			}
		}
	})

	// 2. 32 KiB (32768 B) chunks: > Buf32KSize-16, sets largeChunks and decrypts in-place into 72K without 2B leftover.
	t.Run("32K_chunks_inplace_oneway", func(t *testing.T) {
		aead := newTestAEAD2022(t)
		wnonce := make([]byte, aead.NonceSize())
		const size32K = 32 << 10 // 32768 B
		var wire []byte
		chunks := make([][]byte, 3)
		for i := range chunks {
			chunks[i] = bytes.Repeat([]byte{byte(0x40 + i)}, size32K)
			wire = append(wire, sealChunk2022(aead, wnonce, chunks[i])...)
		}

		sr := &stepReader2022{chunks: [][]byte{wire}}
		br := core.NewBufReader(sr, core.Buf4KSize, core.Buf32KSize)
		defer br.Release()
		r := newReader(br, aead, 32)

		buf32K := make([]byte, core.Buf32KSize)
		n, err := r.Read(buf32K)
		if err != nil || n != core.Buf32KSize {
			t.Fatalf("1st Read(32K) = (%d, %v), want (%d, nil)", n, err, core.Buf32KSize)
		}
		if !r.largeChunks {
			t.Fatal("expected largeChunks=true on 32768B chunk")
		}

		buf72K := make([]byte, core.RecBufLarge)
		n2, err := r.Read(buf72K)
		if err != nil || n2 != 2 {
			t.Fatalf("leftover Read = (%d, %v), want (2, nil)", n2, err)
		}
		got0 := append(append([]byte(nil), buf32K[:n]...), buf72K[:n2]...)
		if !bytes.Equal(got0, chunks[0]) {
			t.Fatal("32K chunk 0 mismatch")
		}
		for i := 1; i < len(chunks); i++ {
			ni, err := r.Read(buf72K)
			if err != nil || ni != size32K {
				t.Fatalf("32K chunk %d Read(72K) = (%d, %v), want (%d, nil)", i, ni, err, size32K)
			}
			if !bytes.Equal(buf72K[:ni], chunks[i]) {
				t.Fatalf("32K chunk %d mismatch", i)
			}
			if r.bufp != nil || len(r.leftover) != 0 {
				t.Fatalf("32K chunk %d unexpectedly fell back to r.buf or left leftover", i)
			}
		}
	})

	// 3. 16 KiB (0x3FFF) chunks: never trigger largeChunks.
	t.Run("16K_chunks_stay_normal", func(t *testing.T) {
		aead := newTestAEAD2022(t)
		wnonce := make([]byte, aead.NonceSize())
		var wire, want []byte
		for i := 0; i < 4; i++ {
			p := bytes.Repeat([]byte{byte(0x60 + i)}, writeChunkSize)
			wire = append(wire, sealChunk2022(aead, wnonce, p)...)
			want = append(want, p...)
		}
		sr := &stepReader2022{chunks: [][]byte{wire}}
		br := core.NewBufReader(sr, core.Buf4KSize, core.Buf32KSize)
		defer br.Release()
		r := newReader(br, aead, 32)

		buf32K := make([]byte, core.Buf32KSize)
		var got []byte
		for {
			n, err := r.Read(buf32K)
			if n > 0 {
				got = append(got, buf32K[:n]...)
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			if r.largeChunks {
				t.Fatal("16K chunk unexpectedly triggered largeChunks")
			}
		}
		if !bytes.Equal(got, want) {
			t.Fatal("16K stream content mismatch")
		}
	})

	// 4. Per-chunk tracking: largeChunks clears on small chunks (so copyActive can downgrade to 4K
	// without bouncing back) and sets again on a subsequent 64K chunk.
	t.Run("64K_to_small_clears_and_resets_on_next_64K", func(t *testing.T) {
		aead := newTestAEAD2022(t)
		wnonce := make([]byte, aead.NonceSize())

		big1 := bytes.Repeat([]byte{0x91}, payloadSizeMask)
		small := bytes.Repeat([]byte{0x92}, 200)
		big2 := bytes.Repeat([]byte{0x93}, payloadSizeMask)
		sr := &stepReader2022{chunks: [][]byte{
			sealChunk2022(aead, wnonce, big1),
			sealChunk2022(aead, wnonce, small),
			sealChunk2022(aead, wnonce, big2),
		}}
		br := core.NewBufReader(sr, core.Buf4KSize, core.Buf32KSize)
		defer br.Release()
		r := newReader(br, aead, 32)

		buf72K := make([]byte, core.RecBufLarge)
		if n, err := r.Read(buf72K); err != nil || n != len(big1) || !bytes.Equal(buf72K[:n], big1) {
			t.Fatalf("big1 Read = (%d, %v), want %d", n, err, len(big1))
		}
		if !r.largeChunks {
			t.Fatal("expected largeChunks=true after big1")
		}
		if n, err := r.Read(buf72K); err != nil || n != len(small) || !bytes.Equal(buf72K[:n], small) {
			t.Fatalf("small Read = (%d, %v), want %d", n, err, len(small))
		}
		if r.largeChunks {
			t.Fatal("expected largeChunks=false after small chunk")
		}
		if n, err := r.Read(buf72K); err != nil || n != len(big2) || !bytes.Equal(buf72K[:n], big2) {
			t.Fatalf("big2 Read = (%d, %v), want %d", n, err, len(big2))
		}
		if !r.largeChunks {
			t.Fatal("expected largeChunks=true again after big2")
		}
	})
}
