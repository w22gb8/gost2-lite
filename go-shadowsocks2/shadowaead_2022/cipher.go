package shadowaead2022

import (
	"crypto/cipher"
	"net"
	"strings"
	"time"

	"github.com/go-gost/go-shadowsocks2/core"
	"github.com/zeebo/blake3"
	"golang.org/x/crypto/chacha20poly1305"
)

func deriveKey(ctx string, key, salt, out []byte) {
	var km [64]byte
	buf := append(append(km[:0], key...), salt...)
	blake3.DeriveKey(ctx, buf, out)
}

type cp struct {
	psk      [][]byte
	meta     core.MetaCipher
	makeAEAD func(key []byte) (cipher.AEAD, error)
	freeBuf  bool
}

// SetFreeBuf configures shared sync.Pool recycling (18K/72K) for SS-2022 reader record buffers on this cipher.
// Must be called during initialization before handling connections.
func (a *cp) SetFreeBuf(enabled bool) {
	a.freeBuf = enabled
}

func (a *cp) SaltSize() int {
	return a.meta.SaltSize
}

func (a *cp) KeySize() int {
	return a.meta.KeySize
}

func (a *cp) NonceSize() int {
	return a.meta.NonceSize
}

func (a *cp) TagSize() int {
	return a.meta.TagSize
}

func (a *cp) Key() []byte {
	return a.psk[len(a.psk)-1]
}

func (a *cp) FirstKey() []byte {
	return a.psk[0]
}

func (a *cp) Keys() [][]byte {
	return a.psk
}

func (a *cp) Encrypter(key, salt []byte) (cipher.AEAD, error) {
	subkey := make([]byte, a.meta.KeySize)
	deriveKey("shadowsocks 2022 session subkey", key, salt, subkey)
	return a.makeAEAD(subkey)
}

func (a *cp) Decrypter(key, salt []byte) (cipher.AEAD, error) {
	subkey := make([]byte, a.meta.KeySize)
	deriveKey("shadowsocks 2022 session subkey", key, salt, subkey)
	return a.makeAEAD(subkey)
}

func (a *cp) TCPConn(c net.Conn, users []core.UserConfig, role int) core.TCPConn {
	return NewConn(c, a, users, role)
}

func (a *cp) NewUDPSessionManager(timeout time.Duration, users []core.UserConfig, windowSize, role int) core.UDPSessionManager {
	userTable := core.UsersToEIHHash(users)
	return newUDPSessionManager(a, userTable, timeout, windowSize, role)
}

// AESGCM creates a new Cipher with a pre-shared key. Every key in password
// must match meta.KeySize (16 or 32 bytes for AES-128/256-GCM).
func AESGCM(meta core.MetaCipher, password string) (core.ShadowCipher, error) {
	if meta.KeySize != 16 && meta.KeySize != 32 {
		return nil, core.KeySizeError(meta.KeySize)
	}
	c := cp{psk: make([][]byte, 0), meta: meta, makeAEAD: core.GCMWithAES}
	s := strings.Split(password, ":")
	for _, v := range s {
		p, err := core.Base64Decode(v)
		if err != nil {
			return nil, err
		}
		if len(p) != meta.KeySize {
			return nil, core.KeySizeError(meta.KeySize)
		}
		c.psk = append(c.psk, p)
	}
	return &c, nil
}

// Chacha20Poly1305 creates a new Cipher with a pre-shared key. Every key in
// password must be 32 bytes.
func Chacha20Poly1305(meta core.MetaCipher, password string) (core.ShadowCipher, error) {
	c := cp{psk: make([][]byte, 0), meta: meta, makeAEAD: chacha20poly1305.New}

	s := strings.Split(password, ":")
	for _, v := range s {
		p, err := core.Base64Decode(v)
		if err != nil {
			return nil, err
		}
		if len(p) != chacha20poly1305.KeySize {
			return nil, core.KeySizeError(chacha20poly1305.KeySize)
		}
		c.psk = append(c.psk, p)
	}
	return &c, nil
}
