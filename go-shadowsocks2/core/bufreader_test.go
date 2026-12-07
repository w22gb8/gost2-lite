package core

import (
	"bytes"
	"io"
	"testing"
)

type chunkedReader struct {
	chunks [][]byte
	idx    int
}

func (c *chunkedReader) Read(p []byte) (int, error) {
	for c.idx < len(c.chunks) && len(c.chunks[c.idx]) == 0 {
		c.idx++
	}
	if c.idx >= len(c.chunks) {
		return 0, io.EOF
	}
	n := copy(p, c.chunks[c.idx])
	c.chunks[c.idx] = c.chunks[c.idx][n:]
	return n, nil
}

func TestBufReaderPooledUpgradeDowngradeAndRelease(t *testing.T) {
	// 1. Lazy borrow before first Read; small 5 KiB transfer stays in 4K tier
	small := bytes.Repeat([]byte{0x41}, 5000)
	brSmall := NewBufReader(&chunkedReader{chunks: [][]byte{small}}, Buf4KSize, Buf32KSize)
	if brSmall.bp != nil || brSmall.buf != nil {
		t.Fatal("NewBufReader should borrow buffer lazily")
	}
	hdr := make([]byte, 18)
	if _, err := io.ReadFull(brSmall, hdr); err != nil {
		t.Fatal(err)
	}
	if brSmall.big || len(brSmall.buf) != Buf4KSize {
		t.Fatalf("after 1st 4K fill: big=%v len=%d, want 4K", brSmall.big, len(brSmall.buf))
	}
	rest := make([]byte, len(small)-len(hdr))
	if _, err := io.ReadFull(brSmall, rest); err != nil {
		t.Fatal(err)
	}
	if brSmall.big {
		t.Fatal("5 KiB response should not upgrade to 32K")
	}
	brSmall.Release()
	if brSmall.bp != nil || brSmall.buf != nil {
		t.Fatal("Release did not clear pooled buffer")
	}

	// 2. Bulk transfer upgrades 4K -> 32K after 2 full fills, then 8 small reads downgrade 32K -> 4K
	chunks := [][]byte{
		bytes.Repeat([]byte{0x5A}, 64<<10),
	}
	for i := 0; i < 10; i++ {
		chunks = append(chunks, bytes.Repeat([]byte{byte(i + 1)}, 64))
	}
	br := NewBufReader(&chunkedReader{chunks: chunks}, Buf4KSize, Buf32KSize)
	defer br.Release()

	tmp := make([]byte, 2048)
	upgraded := false
	for read := 0; read < 64<<10; {
		n, err := io.ReadFull(br, tmp)
		if err != nil {
			t.Fatalf("bulk ReadFull at %d: %v", read, err)
		}
		read += n
		if br.big && len(br.buf) == Buf32KSize {
			upgraded = true
		}
	}
	if !upgraded || !br.big {
		t.Fatalf("expected upgrade to 32K during bulk read (upgraded=%v big=%v)", upgraded, br.big)
	}

	smallDst := make([]byte, 64)
	downgraded := false
	for i := 0; i < 10; i++ {
		if _, err := io.ReadFull(br, smallDst); err != nil {
			t.Fatalf("small ReadFull %d: %v", i, err)
		}
		if !br.big && len(br.buf) == Buf4KSize {
			downgraded = true
		}
	}
	if !downgraded || br.big {
		t.Fatalf("expected downgrade back to 4K after 8 small fills (downgraded=%v big=%v)", downgraded, br.big)
	}

	// EOF auto-releases buffer
	if n, err := br.Read(smallDst); n != 0 || err != io.EOF {
		t.Fatalf("EOF read = (%d, %v), want (0, io.EOF)", n, err)
	}
	if br.bp != nil || br.buf != nil {
		t.Fatal("EOF did not auto-release pooled buffer")
	}

	// Post-Release Read must not re-borrow pooled buffer
	br.Release()
	_, _ = br.Read(smallDst)
	if br.bp != nil || br.buf != nil {
		t.Fatal("Read after Release unexpectedly re-borrowed pooled buffer")
	}
}

type hookReader struct {
	r      io.Reader
	onRead func(lenP int)
}

func (h *hookReader) Read(p []byte) (int, error) {
	if h.onRead != nil {
		h.onRead(len(p))
	}
	return h.r.Read(p)
}

func TestBufReaderPassthroughReleasesIdlePoolBuf(t *testing.T) {
	src := &chunkedReader{chunks: [][]byte{
		bytes.Repeat([]byte{0x11}, 128<<10),
	}}
	var br *BufReader
	sawDirectReadNoBuf := 0
	hr := &hookReader{
		r: src,
		onRead: func(lenP int) {
			if lenP == 12<<10 || lenP == 40<<10 {
				if br.bp != nil || br.buf != nil {
					t.Errorf("passthrough read(len=%d) held idle pooled buffer", lenP)
				}
				sawDirectReadNoBuf++
			}
		},
	}
	br = NewBufReader(hr, Buf4KSize, Buf32KSize)
	defer br.Release()

	// 1. Small read borrows 4K (1st full 4K fill), then drain the rest of the 4K slice.
	small := make([]byte, 18)
	if _, err := io.ReadFull(br, small); err != nil {
		t.Fatal(err)
	}
	if br.bp == nil || br.big {
		t.Fatalf("expected 4K buffer after initial small read: bp=%v big=%v", br.bp != nil, br.big)
	}
	rem4K := make([]byte, Buf4KSize-len(small))
	if _, err := io.ReadFull(br, rem4K); err != nil {
		t.Fatal(err)
	}

	// 2. Next 12 KiB read bypasses 4K buffer and releases it before blocking in r.Read,
	// while still counting as the 2nd >=4K read toward 32K upgrade.
	p12K := make([]byte, 12<<10)
	if _, err := io.ReadFull(br, p12K); err != nil {
		t.Fatal(err)
	}
	if br.bp != nil || br.buf != nil {
		t.Fatal("expected nil pooled buffer immediately after 12K passthrough read")
	}

	// 3. Subsequent small read upgrades directly to 32K tier.
	if _, err := io.ReadFull(br, small); err != nil {
		t.Fatal(err)
	}
	if !br.big || br.bp == nil || len(br.buf) != Buf32KSize {
		t.Fatalf("expected 32K buffer after 2nd >=4K read: big=%v len=%d", br.big, len(br.buf))
	}
	rem32K := make([]byte, Buf32KSize-len(small))
	if _, err := io.ReadFull(br, rem32K); err != nil {
		t.Fatal(err)
	}

	// 4. 40 KiB read in 32K tier releases the idle 32K buffer before r.Read, but stays in 32K tier.
	p40K := make([]byte, 40<<10)
	if _, err := io.ReadFull(br, p40K); err != nil {
		t.Fatal(err)
	}
	if br.bp != nil || !br.big {
		t.Fatalf("after 40K passthrough: bp=%v big=%v, want nil/true", br.bp != nil, br.big)
	}
	if _, err := io.ReadFull(br, small); err != nil {
		t.Fatal(err)
	}
	if !br.big || br.bp == nil || len(br.buf) != Buf32KSize {
		t.Fatalf("expected 32K re-borrow after 40K passthrough: big=%v len=%d", br.big, len(br.buf))
	}
	if sawDirectReadNoBuf != 2 {
		t.Fatalf("expected 2 passthrough reads without idle buffer, got %d", sawDirectReadNoBuf)
	}
}
