package wire

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	KeyLen   = 32
	TagLen   = 16
	NonceLen = 12
)

type Suite uint8

const (
	SuiteChaCha20Poly1305 Suite = iota
	SuiteAES256GCM
)

var (
	ErrInvalidKeyLength = errors.New("udpx: invalid cipher key length")
	ErrUnknownSuite     = errors.New("udpx: unknown cipher suite")
	ErrAuthentication   = errors.New("udpx: packet failed authentication")
)

type Cipher struct {
	aead cipher.AEAD
}

func NewCipher(key []byte, suite Suite) (*Cipher, error) {
	if len(key) != KeyLen {
		return nil, ErrInvalidKeyLength
	}
	switch suite {
	case SuiteChaCha20Poly1305:
		aead, err := chacha20poly1305.New(key)
		if err != nil {
			return nil, err
		}
		return &Cipher{aead: aead}, nil
	case SuiteAES256GCM:
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}
		return &Cipher{aead: aead}, nil
	default:
		return nil, ErrUnknownSuite
	}
}

func GenerateKey() ([]byte, error) {
	key := make([]byte, KeyLen)
	_, err := rand.Read(key)
	if err != nil {
		return nil, err
	}
	return key, nil
}

var noncePool = sync.Pool{
	New: func() any {
		return new([NonceLen]byte)
	},
}

func acquireNonce(packetNumber uint64) *[NonceLen]byte {
	nonce := noncePool.Get().(*[NonceLen]byte)
	binary.BigEndian.PutUint64(nonce[4:], packetNumber)
	return nonce
}

func (c *Cipher) Seal(dst, header []byte, packetNumber uint64, payload []byte) []byte {
	nonce := acquireNonce(packetNumber)
	sealed := c.aead.Seal(dst, nonce[:], payload, header)
	noncePool.Put(nonce)
	return sealed
}

func (c *Cipher) Open(dst, header []byte, packetNumber uint64, ciphertext []byte) ([]byte, error) {
	if len(ciphertext) < TagLen {
		return nil, ErrAuthentication
	}
	nonce := acquireNonce(packetNumber)
	plaintext, err := c.aead.Open(dst, nonce[:], ciphertext, header)
	noncePool.Put(nonce)
	if err != nil {
		return nil, ErrAuthentication
	}
	return plaintext, nil
}

func (c *Cipher) Overhead() int {
	return c.aead.Overhead()
}
