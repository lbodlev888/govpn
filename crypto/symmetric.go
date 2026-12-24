package crypto

import (
	"crypto/subtle"
	"encoding/binary"
	"errors"

	"github.com/zeebo/blake3"
)

const (
	KeySize = 32
	NonceSize = 12
	TagSize = 16
)

var (
	ErrAuth = errors.New("crypto: authentication failed")
	ErrInvalidKeyLength = errors.New("crypto: invalid key length")
)

type Cipher struct {
	hEnc, hTag *blake3.Hasher
}

func NewCipher(key []byte) (*Cipher, error) {
	if len(key) != KeySize {
		return nil, ErrInvalidKeyLength
	}

	encKey, macKey := deriveKeys(key)

	hEnc, err := blake3.NewKeyed(encKey)
	if err != nil {
		return nil, err
	}

	hTag, err := blake3.NewKeyed(macKey)
	if err != nil {
		return nil, err
	}

	c := &Cipher{
		hEnc: hEnc,
		hTag: hTag,
	}

	return c, nil
}

func deriveKeys(key []byte) (encKey, macKey []byte) {
	h := blake3.New()
	h.WriteString("v1 keys")
	h.Write(key)
	okm := make([]byte, 64)
	h.Digest().Read(okm)

	return okm[:32], okm[32:]
}

func (c *Cipher) tag(nonce, aad, ciphertext []byte) []byte {
	c.hTag.WriteString("v1 tag")
	c.hTag.Write(nonce)
	l := make([]byte, 8)
	binary.BigEndian.PutUint64(l, uint64(len(aad)))
	c.hTag.Write(l)
	c.hTag.Write(aad)
	c.hTag.Write(ciphertext)

	tag := make([]byte, TagSize)
	c.hTag.Digest().Read(tag)
	c.hTag.Reset()
	return tag
}

func (c *Cipher) keystreamXOR(nonce, dst, src []byte) {
	c.hEnc.WriteString("v1 stream")
	c.hEnc.Write(nonce)
	c.hEnc.Digest().Read(dst)
	c.hEnc.Reset()
	subtle.XORBytes(dst, dst, src)
}

func (c *Cipher) Encrypt(nonce, plaintext, aad []byte) ([]byte, error) {
	if len(nonce) != NonceSize {
		return nil, errors.New("crypto: bad key size or nonce size")
	}

	out := make([]byte, len(plaintext) + TagSize)
	ciphertext := out[:len(plaintext)]
	c.keystreamXOR(nonce, ciphertext, plaintext)
	copy(out[len(plaintext):], c.tag(nonce, aad, ciphertext))

	return out, nil
}

func (c *Cipher) Decrypt(nonce, ciphertext, aad []byte) ([]byte, error) {
	if len(nonce) != NonceSize {
		return nil, errors.New("crypto: bad key size or nonce size")
	}

	if len(ciphertext) < TagSize {
		return nil, errors.New("crypto: ciphertext too small")
	}

	ct := ciphertext[:len(ciphertext) - TagSize]
	mac := ciphertext[len(ct):]

	if subtle.ConstantTimeCompare(mac, c.tag(nonce, aad, ct)) != 1 {
		return nil, ErrAuth
	}

	plaintext := make([]byte, len(ct))
	c.keystreamXOR(nonce, plaintext, ct)

	return plaintext, nil
}
