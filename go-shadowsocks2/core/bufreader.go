package core

import "io"

// BufReader is a bufio-like reader whose buffer starts small (idle connections stay cheap) and
// doubles, up to max, as long as a fill keeps returning a completely full buffer (bulk transfer).
// A bigger buffer lets one read syscall deliver several AEAD records.
type BufReader struct {
	r          io.Reader
	buf        []byte
	rpos, wpos int
	max        int
	grow       bool
	err        error
}

func NewBufReader(r io.Reader, min, max int) *BufReader {
	if max < min {
		max = min
	}
	return &BufReader{r: r, buf: make([]byte, min), max: max}
}

func (b *BufReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if b.rpos == b.wpos {
		if b.err != nil {
			err := b.err
			b.err = nil
			return 0, err
		}
		if b.grow && len(b.buf) < b.max {
			n := 2 * len(b.buf)
			if n > b.max {
				n = b.max
			}
			b.buf = make([]byte, n)
		}
		b.grow = false
		if len(p) >= len(b.buf) { // large read: skip the copy
			return b.r.Read(p)
		}
		n, err := b.r.Read(b.buf)
		b.rpos, b.wpos = 0, n
		if n == len(b.buf) {
			b.grow = true
		}
		if n == 0 {
			return 0, err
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
// ok is false when fewer than n bytes are buffered. The slice is only valid until the next Read.
func (b *BufReader) Peek(n int) (p []byte, ok bool) {
	if b.wpos-b.rpos < n {
		return nil, false
	}
	return b.buf[b.rpos : b.rpos+n], true
}

// Discard drops n already-buffered bytes (n must not exceed Buffered()).
func (b *BufReader) Discard(n int) { b.rpos += n }
