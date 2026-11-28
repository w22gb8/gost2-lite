package shadowaead

import (
	"crypto/cipher"
	"crypto/rand"
	"io"
	"net"

	"github.com/go-gost/go-shadowsocks2/core"
	"github.com/go-gost/go-shadowsocks2/socks"
)

const (
	readBufSize = 4 << 10  // initial size
	readBufMax  = 32 << 10 // grows up to this while the stream keeps filling it
)

// payloadSizeMask is the maximum size of payload in bytes.
const payloadSizeMask = 0x3FFF // 16*1024 - 1

type writer struct {
	io.Writer
	cipher.AEAD
	nonce []byte
}

// NewWriter wraps an io.Writer with AEAD encryption.
func NewWriter(w io.Writer, aead cipher.AEAD) io.Writer { return newWriter(w, aead) }

func newWriter(w io.Writer, aead cipher.AEAD) *writer {
	return &writer{
		Writer: w,
		AEAD:   aead,
		nonce:  make([]byte, aead.NonceSize()),
	}
}

// Write encrypts b into one or more records and writes them to the embedded io.Writer,
// coalescing as many records as fit in a shared scratch buffer into a single Write call.
func (w *writer) Write(b []byte) (int, error) {
	bp := core.GetBatchBuf()
	defer core.PutBatchBuf(bp)
	buf := *bp
	oh := w.Overhead()
	total := 0
	for len(b) > 0 {
		pos, consumed := 0, 0
		for len(b) > 0 {
			room := len(buf) - pos - (2 + oh) - oh
			if room <= 0 {
				break
			}
			nr := len(b)
			if nr > payloadSizeMask {
				nr = payloadSizeMask
			}
			if nr > room {
				nr = room
			}
			buf[pos], buf[pos+1] = byte(nr>>8), byte(nr) // big-endian payload size
			w.Seal(buf[pos:pos], w.nonce, buf[pos:pos+2], nil)
			increment(w.nonce)
			pos += 2 + oh
			w.Seal(buf[pos:pos], w.nonce, b[:nr], nil)
			increment(w.nonce)
			pos += nr + oh
			b = b[nr:]
			consumed += nr
		}
		if _, err := w.Writer.Write(buf[:pos]); err != nil {
			return total, err
		}
		total += consumed
	}
	return total, nil
}

// ReadFrom reads from the given io.Reader until EOF or error, encrypts and
// writes to the embedded io.Writer. Returns number of bytes read from r and
// any error encountered.
func (w *writer) ReadFrom(r io.Reader) (n int64, err error) {
	bp := core.GetBuf32K()
	defer core.PutBuf32K(bp)
	buf := *bp
	for {
		nr, er := r.Read(buf)
		if nr > 0 {
			nw, ew := w.Write(buf[:nr])
			n += int64(nw)
			if ew != nil {
				return n, ew
			}
		}
		if er != nil {
			if er != io.EOF { // ignore EOF as per io.ReaderFrom contract
				err = er
			}
			return n, err
		}
	}
}

type reader struct {
	io.Reader
	cipher.AEAD
	nonce    []byte
	buf      []byte
	leftover []byte
	salt     []byte
	filter   *Filter
	nextSize int          // >0 means header was already decrypted and consumed by more(): nextSize = size + 1
	hdr      [2 + 16]byte // scratch for the length record, so r.buf is only needed when a record can't be decrypted in place
	bufp     *[]byte      // pooled backing array of buf (nil when buf is nil or !freeBuf)
	freeBuf  bool         // use shared core recBufPools (4K/18K) for r.buf and release once drained or on error
}

// ensureBuf makes r.buf at least n bytes long.
// In freeBuf mode it borrows from shared core recBufPools on demand; otherwise it uses ss47 lazy allocation.
func (r *reader) ensureBuf(n int) {
	if len(r.buf) >= n {
		return
	}
	if r.freeBuf {
		r.releaseBuf()
		r.buf, r.bufp = core.GetRecBuf(n, true)
		return
	}
	c := 2048
	for c < n {
		c <<= 1
	}
	// a normal record (<= 16383 bytes + tag) never needs more than that; bigger records can only come
	// from other implementations, then round up to 4KB instead of doubling
	if limit := payloadSizeMask + r.Overhead(); n <= limit {
		if c > limit {
			c = limit
		}
	} else {
		c = (n + 4095) &^ 4095
	}
	r.buf = make([]byte, c)
}

// releaseBuf returns r.buf to the shared core pool when freeBuf mode is enabled.
// Callers must make sure nothing (leftover) still aliases it.
func (r *reader) releaseBuf() {
	if !r.freeBuf {
		return
	}
	if r.bufp != nil {
		core.PutRecBuf(r.bufp)
		r.bufp = nil
	}
	r.buf = nil
}

// NewReader wraps an io.Reader with AEAD decryption.
func NewReader(r io.Reader, aead cipher.AEAD) io.Reader { return newReader(r, aead) }

func newReader(r io.Reader, aead cipher.AEAD) *reader {
	return &reader{
		Reader: r,
		AEAD:   aead,
		nonce:  make([]byte, aead.NonceSize()),
	}
}

// read and decrypt a record into the internal buffer. Return decrypted payload length and any error encountered.
func (r *reader) read() (int, error) {
	size, _, err := r.readInto(nil)
	return size, err
}

// readInto decrypts the next record directly into dst when possible (inDst == true: the plaintext
// is in dst[:size], either zero-copy from the BufReader or in place within len(dst)); otherwise it
// is in r.buf[:size]. It never touches dst beyond len(dst).
func (r *reader) readInto(dst []byte) (size int, inDst bool, err error) {
	oh := r.Overhead()
	if r.nextSize > 0 {
		size = r.nextSize - 1
		r.nextSize = 0
	} else {
		// decrypt payload size
		buf := r.hdr[:2+oh]
		if _, err = io.ReadFull(r.Reader, buf); err != nil {
			return 0, false, err
		}
		_, err = r.Open(buf[:0], r.nonce, buf, nil)
		increment(r.nonce)
		if err != nil {
			return 0, false, err
		}
		if r.salt != nil {
			salt := r.salt
			r.salt = nil
			if r.filter.Repeated(salt) {
				return 0, false, ErrRepeatedSalt
			}
		}
		size = (int(buf[0])<<8 + int(buf[1])) & payloadSizeMask
	}

	if size == 0 {
		// Empty payload chunk: still need to consume and authenticate its tag
		buf := r.hdr[:oh]
		if _, err = io.ReadFull(r.Reader, buf); err != nil {
			if err == io.EOF {
				err = io.ErrUnexpectedEOF
			}
			return 0, false, err
		}
		_, err = r.Open(buf[:0], r.nonce, buf, nil)
		increment(r.nonce)
		if err != nil {
			return 0, false, err
		}
		return 0, false, nil
	}

	// zero-copy: the whole record is already buffered and the plaintext fits in dst
	if len(dst) >= size {
		if br, ok := r.Reader.(*core.BufReader); ok {
			if rec, ok := br.Peek(size + oh); ok {
				_, err = r.Open(dst[:0], r.nonce, rec, nil)
				increment(r.nonce)
				if err != nil {
					return 0, false, err
				}
				br.Discard(size + oh)
				return size, true, nil
			}
		}
	}
	// in place: dst is long enough for ciphertext + tag
	if len(dst) >= size+oh {
		cbuf := dst[:size+oh]
		if _, err = io.ReadFull(r.Reader, cbuf); err != nil {
			if err == io.EOF { // the length record promised a payload: truncated stream, not a clean end
				err = io.ErrUnexpectedEOF
			}
			return 0, false, err
		}
		_, err = r.Open(dst[:0], r.nonce, cbuf, nil)
		increment(r.nonce)
		if err != nil {
			return 0, false, err
		}
		return size, true, nil
	}
	// fallback: decrypt in the internal buffer
	r.ensureBuf(size + oh)
	buf := r.buf[:size+oh]
	if _, err = io.ReadFull(r.Reader, buf); err != nil {
		if r.freeBuf {
			r.releaseBuf()
		}
		if err == io.EOF {
			err = io.ErrUnexpectedEOF
		}
		return 0, false, err
	}
	_, err = r.Open(buf[:0], r.nonce, buf, nil)
	increment(r.nonce)
	if err != nil {
		if r.freeBuf {
			r.releaseBuf()
		}
		return 0, false, err
	}
	return size, false, nil
}

// Read reads from the embedded io.Reader, decrypts and writes to b.
func (r *reader) Read(b []byte) (int, error) {
	// copy decrypted bytes (if any) from previous record first
	if len(r.leftover) > 0 {
		n := copy(b, r.leftover)
		r.leftover = r.leftover[n:]
		if len(r.leftover) == 0 {
			r.leftover = nil
			if r.freeBuf {
				r.releaseBuf()
			}
		}
		return n, nil
	}

	for {
		n, inDst, err := r.readInto(b)
		if err != nil {
			return 0, err
		}
		if n == 0 {
			continue
		}
		m := n
		if !inDst {
			m = copy(b, r.buf[:n])
			if m < n { // insufficient len(b), keep leftover for next read
				r.leftover = r.buf[m:n]
				return m, nil
			}
			if r.freeBuf {
				r.releaseBuf()
			}
		}
		m += r.more(b[m:])
		return m, nil
	}
}

// more decrypts further records straight into b, but only records that are already completely
// buffered, so it never blocks. This lets one Read hand the caller several 16KB records at once
// (v1 records are small), cutting the number of Read/Write round trips in a relay loop.
// Anything unusual (partial record, auth failure, not enough room) is left for the regular path.
func (r *reader) more(b []byte) (total int) {
	if len(b) < payloadSizeMask {
		return 0
	}
	br, ok := r.Reader.(*core.BufReader)
	if !ok {
		return 0
	}
	oh := r.Overhead()
	for len(b) >= payloadSizeMask {
		var size int
		if r.nextSize > 0 {
			size = r.nextSize - 1
		} else {
			hdr, ok := br.Peek(2 + oh)
			if !ok {
				return
			}
			if _, err := r.Open(r.hdr[:0], r.nonce, hdr, nil); err != nil {
				return
			}
			br.Discard(2 + oh)
			increment(r.nonce)
			size = (int(r.hdr[0])<<8 + int(r.hdr[1])) & payloadSizeMask
			r.nextSize = size + 1
		}
		if size == 0 {
			return
		}
		rec, ok := br.Peek(size + oh)
		if !ok {
			return
		}
		if _, err := r.Open(b[:0], r.nonce, rec, nil); err != nil {
			return
		}
		br.Discard(size + oh)
		increment(r.nonce)
		r.nextSize = 0
		b = b[size:]
		total += size
	}
	return
}

// WriteTo reads from the embedded io.Reader, decrypts and writes to w until
// there's no more data to write or when an error occurs. Return number of
// bytes written to w and any error encountered.
func (r *reader) WriteTo(w io.Writer) (n int64, err error) {
	if r.freeBuf {
		defer func() {
			if len(r.leftover) == 0 {
				r.releaseBuf()
			}
		}()
	}
	// write decrypted bytes left over from previous record
	for len(r.leftover) > 0 {
		nw, ew := w.Write(r.leftover)
		r.leftover = r.leftover[nw:]
		n += int64(nw)
		if ew != nil {
			return n, ew
		}
	}
	r.leftover = nil

	for {
		nr, er := r.read()
		if nr > 0 {
			nw, ew := w.Write(r.buf[:nr])
			n += int64(nw)

			if ew != nil {
				err = ew
				break
			}
		}

		if er != nil {
			if er != io.EOF { // ignore EOF as per io.Copy contract (using src.WriteTo shortcut)
				err = er
			}
			break
		}
	}

	return n, err
}

// increment little-endian encoded unsigned integer b. Wrap around on overflow.
func increment(b []byte) {
	for i := range b {
		b[i]++
		if b[i] != 0 {
			return
		}
	}
}

type streamConn struct {
	net.Conn
	core.ShadowCipher
	r                 *reader
	w                 *writer
	target            socks.Addr
	shouldWriteTarget bool // for client
	isServer          bool
	freeBuf           bool
}

func (c *streamConn) initReader() error {
	salt := make([]byte, c.SaltSize())
	if _, err := io.ReadFull(c.Conn, salt); err != nil {
		return err
	}

	aead, err := c.Decrypter(nil, salt)
	if err != nil {
		return err
	}

	c.r = newReader(core.NewBufReader(c.Conn, readBufSize, readBufMax), aead)
	c.r.freeBuf = c.freeBuf
	c.r.salt = salt
	if c.isServer {
		c.r.filter = serverSaltFilter
	} else {
		c.r.filter = clientSaltFilter
	}
	return nil
}

func (c *streamConn) Read(b []byte) (int, error) {
	if c.r == nil {
		if err := c.initReader(); err != nil {
			return 0, err
		}
	}
	return c.r.Read(b)
}

func (c *streamConn) WriteTo(w io.Writer) (int64, error) {
	if c.r == nil {
		if err := c.initReader(); err != nil {
			return 0, err
		}
	}
	return c.r.WriteTo(w)
}

func (c *streamConn) initWriterWithPayload(b []byte) (int, error) {
	salt := make([]byte, c.SaltSize())
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return 0, err
	}
	aead, err := c.Encrypter(nil, salt)
	if err != nil {
		return 0, err
	}
	w := newWriter(c.Conn, aead)

	consumed := 0
	if c.shouldWriteTarget && len(c.target) > 0 && len(c.target) <= payloadSizeMask {
		// Coalesce salt + target + initial payload into a single AEAD chunk and one Write.
		first := min(len(b), payloadSizeMask-len(c.target))
		n := len(c.target) + first
		bp := core.GetBatchBuf()
		buf := *bp
		oh := aead.Overhead()
		pos := copy(buf, salt)
		buf[pos], buf[pos+1] = byte(n>>8), byte(n)
		aead.Seal(buf[pos:pos], w.nonce, buf[pos:pos+2], nil)
		increment(w.nonce)
		pos += 2 + oh
		copy(buf[pos:], c.target)
		copy(buf[pos+len(c.target):], b[:first])
		aead.Seal(buf[pos:pos], w.nonce, buf[pos:pos+n], nil)
		increment(w.nonce)
		pos += n + oh
		_, err = c.Conn.Write(buf[:pos])
		core.PutBatchBuf(bp)
		if err != nil {
			return 0, err
		}
		c.shouldWriteTarget = false
		consumed = first
	} else if !c.shouldWriteTarget && len(b) > 0 {
		// Coalesce salt + first response chunk into a single Write to avoid a bare salt packet.
		first := min(len(b), payloadSizeMask)
		bp := core.GetBatchBuf()
		buf := *bp
		oh := aead.Overhead()
		pos := copy(buf, salt)
		buf[pos], buf[pos+1] = byte(first>>8), byte(first)
		aead.Seal(buf[pos:pos], w.nonce, buf[pos:pos+2], nil)
		increment(w.nonce)
		pos += 2 + oh
		aead.Seal(buf[pos:pos], w.nonce, b[:first], nil)
		increment(w.nonce)
		pos += first + oh
		_, err = c.Conn.Write(buf[:pos])
		core.PutBatchBuf(bp)
		if err != nil {
			return 0, err
		}
		consumed = first
	} else {
		if _, err = c.Conn.Write(salt); err != nil {
			return 0, err
		}
		if c.shouldWriteTarget {
			if _, err = w.Write(c.target); err != nil {
				return 0, err
			}
			c.shouldWriteTarget = false
		}
	}
	if c.isServer {
		serverSaltFilter.Add(salt)
	} else {
		clientSaltFilter.Add(salt)
	}
	c.w = w

	return consumed, nil
}

func (c *streamConn) Write(b []byte) (int, error) {
	if c.w == nil {
		n, err := c.initWriterWithPayload(b)
		if err != nil {
			return 0, err
		}
		if n == len(b) {
			return n, nil
		}
		m, err := c.w.Write(b[n:])
		return n + m, err
	}
	return c.w.Write(b)
}

func (c *streamConn) ReadFrom(r io.Reader) (int64, error) {
	if c.w == nil {
		if _, err := c.initWriterWithPayload(nil); err != nil {
			return 0, err
		}
	}
	return c.w.ReadFrom(r)
}

func (c *streamConn) InitClient(target socks.Addr) error {
	c.target = target
	c.shouldWriteTarget = true

	return nil
}

func (c *streamConn) InitServer() error {
	c.isServer = true
	// Initialize reader (reads salt and checks for replay)
	if c.r == nil {
		if err := c.initReader(); err != nil {
			return err
		}
	}

	target, err := socks.ReadAddr(c.r)
	if err != nil {
		return err
	}
	c.target = target

	return nil
}

func (c *streamConn) Target() socks.Addr {
	return c.target
}

func (c *streamConn) Buffered() int {
	if c.r == nil {
		return 0
	}
	return len(c.r.leftover)
}

func (c *streamConn) ClientID() string { return "" }

func (c *streamConn) ClientFirstWrite() error {
	// Initialize writer (sends salt and target)
	if c.w == nil {
		if _, err := c.initWriterWithPayload(nil); err != nil {
			return err
		}
	}
	c.shouldWriteTarget = false

	return nil
}

// NewConn wraps a stream-oriented net.Conn with cipher.
func NewConn(c net.Conn, ciph core.ShadowCipher) core.TCPConn {
	freeBuf := false
	if p, ok := ciph.(*cp); ok {
		freeBuf = p.freeBuf
	}
	return &streamConn{Conn: c, ShadowCipher: ciph, shouldWriteTarget: false, freeBuf: freeBuf}
}
