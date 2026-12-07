package core

import "io"

const (
	bufReaderUpgradeFullReads = 2 // consecutive >=4K reads before upgrading 4K -> 32K
	bufReaderDowngradeQuiet   = 8 // consecutive <=2K fills before downgrading 32K -> 4K
)

// BufReader is a bufio-like adaptive reader backed by the shared 4 KiB / 32 KiB pools:
//   - Lazy borrow on first Read (zero pool usage if closed before reading).
//   - Starts in the 4 KiB tier (idle connections stay cheap); after 2 consecutive >=4 KiB reads,
//     upgrades directly to the 32 KiB tier (Buf32KSize = 2*0x3FFF) for bulk AEAD coalescing.
//   - After 8 consecutive small fills (<= 2 KiB) while in 32 KiB tier, downgrades back to 4 KiB
//     on the next refill (hysteresis avoids 4K/32K ping-pong under WAN jitter; burst-then-silent
//     connections remain in 32 KiB until subsequent small reads, EOF/error, or Release).
//   - Automatically returns its pooled buffer on EOF/read error and on Release().
type BufReader struct {
	r          io.Reader
	bp         *[]byte
	buf        []byte
	rpos, wpos int
	canGrow    bool
	big        bool
	closed     bool
	fullReads  int
	quietReads int
	err        error
}

// NewBufReader creates a pooled adaptive reader.
// When max > Buf4KSize, it dynamically switches between the shared 4 KiB and 32 KiB pools;
// otherwise it stays in the 4 KiB tier.
func NewBufReader(r io.Reader, min, max int) *BufReader {
	if max < min {
		max = min
	}
	return &BufReader{
		r:       r,
		canGrow: max > Buf4KSize,
	}
}

func (b *BufReader) putBuf() {
	if b.bp != nil {
		if b.big {
			PutBuf32K(b.bp)
		} else {
			PutBuf4K(b.bp)
		}
		b.bp = nil
	}
	b.buf = nil
	b.rpos, b.wpos = 0, 0
}

func (b *BufReader) releaseBuf() {
	b.putBuf()
	b.big = false
	b.fullReads = 0
	b.quietReads = 0
}

// Release returns the pooled backing buffer to the shared pool and prevents subsequent
// Read calls from re-borrowing pooled buffers.
// Must be called only after all Read/Peek/Discard calls on this BufReader have finished.
func (b *BufReader) Release() {
	if b == nil {
		return
	}
	b.closed = true
	b.err = nil
	b.releaseBuf()
}

func (b *BufReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if b.rpos == b.wpos {
		if b.err != nil {
			err := b.err
			b.err = nil
			b.releaseBuf()
			return 0, err
		}
		if b.closed {
			return b.r.Read(p)
		}

		// Apply pending 4K <-> 32K tier transition once drained, before checking passthrough
		// or borrowing a pooled buffer (after 2 full >=4K reads or 8 small <=2K fills).
		if !b.big && b.canGrow && b.fullReads >= bufReaderUpgradeFullReads {
			b.putBuf()
			b.big = true
			b.fullReads = 0
			b.quietReads = 0
		} else if b.big && b.quietReads >= bufReaderDowngradeQuiet {
			b.putBuf()
			b.big = false
			b.fullReads = 0
			b.quietReads = 0
		}

		targetSize := Buf4KSize
		if b.big {
			targetSize = Buf32KSize
		}
		if len(p) >= targetSize { // large read: bypass buffer and release any idle pooled slice
			b.putBuf()
			n, err := b.r.Read(p)
			if n > 0 {
				if !b.big {
					if n >= Buf4KSize {
						b.fullReads++
					} else {
						b.fullReads = 0
					}
				} else if n <= Buf4KSize/2 {
					b.quietReads++
				} else {
					b.quietReads = 0
				}
			}
			if err != nil {
				b.releaseBuf()
			}
			return n, err
		}

		if b.buf == nil {
			if b.big {
				b.bp = GetBuf32K()
			} else {
				b.bp = GetBuf4K()
			}
			b.buf = *b.bp
		}

		n, err := b.r.Read(b.buf)
		b.rpos, b.wpos = 0, n
		if n == 0 {
			b.releaseBuf()
			return 0, err
		}
		if !b.big {
			if n == len(b.buf) {
				b.fullReads++
			} else {
				b.fullReads = 0
			}
		} else if n <= Buf4KSize/2 {
			b.quietReads++
		} else {
			b.quietReads = 0
		}
		b.err = err
	}
	n := copy(p, b.buf[b.rpos:b.wpos])
	b.rpos += n
	return n, nil
}

// Buffered returns the number of bytes that can be read without touching the underlying reader.
func (b *BufReader) Buffered() int { return b.wpos - b.rpos }

// Peek returns the next n buffered bytes without consuming them and without any I/O.
// ok is false when fewer than n bytes are buffered. The slice is only valid until the next Read or Release.
func (b *BufReader) Peek(n int) (p []byte, ok bool) {
	if b.wpos-b.rpos < n {
		return nil, false
	}
	return b.buf[b.rpos : b.rpos+n], true
}

// Discard drops n already-buffered bytes (n must not exceed Buffered()).
func (b *BufReader) Discard(n int) { b.rpos += n }
