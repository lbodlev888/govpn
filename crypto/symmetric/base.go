package symmetric

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/subtle"
	"errors"
	"slices"

	"github.com/lbodlev888/govpn/config"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	KeySize = 32
	NonceSize = 12
	TagSize = 16
)

var (
	ErrAuth = errors.New("crypto: authentication failed")
	ErrInvalidKey = errors.New("crypto: invalid key length")
	ErrInvalidNonce = errors.New("crypto: invalid nonce length")
)

type Cipher interface {
	Seal(dst, nonce, plaintext, aad []byte) []byte
	Open(dst, nonce, ciphertext, aad []byte) ([]byte, error)
}

type customBackend interface {
	tag(nonce, ciphertext, aad []byte) []byte
	keystreamXOR(nonce, src []byte) []byte
	deriveKeys(key []byte) ([]byte, []byte)
}

type customBase struct {
	customBackend
}

func (b *customBase) Seal(dst, nonce, plaintext, aad []byte) []byte {
	if len(nonce) != NonceSize {
		panic(ErrInvalidNonce)
	}

	ciphertext := b.keystreamXOR(nonce, plaintext)
	mac := b.tag(nonce, ciphertext, aad)

	dst = slices.Grow(dst, len(ciphertext)+len(mac))

	dst = append(dst, ciphertext...)
	return append(dst, mac...)
}

func (b *customBase) Open(dst, nonce, ciphertext, aad []byte) ([]byte, error) {
	if len(nonce) != NonceSize {
		return nil, ErrInvalidNonce
	}

	if len(ciphertext) < TagSize {
		return nil, errors.New("Open: slice too small")
	}

	ct := ciphertext[:len(ciphertext) - TagSize]
	mac := ciphertext[len(ct):]

	localMac := b.tag(nonce, ct, aad)

	if subtle.ConstantTimeCompare(mac, localMac) != 1 {
		return nil, errors.New("Open: authentication failed")
	}

	dst = slices.Grow(dst, len(ct))
	dst = append(dst, b.keystreamXOR(nonce, ct)...)

	return dst, nil
}

func NewCipher(key []byte, backend config.CipherBackend) (Cipher, error) {
	if len(key) != KeySize {
		return nil, ErrInvalidKey
	}

	switch backend {
	case config.Blake3:
		return &customBase{newBlakerBackend(key)}, nil
	case config.Shake256:
		return &customBase{newShakerBackend(key)}, nil
	case config.AES256GCM:
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}

		aead, err := cipher.NewGCM(block)
		if err != nil {
			return nil, err
		}

		return aead, nil
	case config.ChaCha20Poly1305:
		aead, err := chacha20poly1305.New(key)
		if err != nil {
			return nil, err
		}

		return aead, nil
	default:
		return nil, errors.New("invalid cipher backend")
	}
}
