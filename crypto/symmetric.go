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

var ErrAuth = errors.New("crypto: authentication failed")

func deriveKeys(key, nonce []byte) (encKey, macKey []byte) {
	h := blake3.New()
	h.Write([]byte("v1 keys"))
	h.Write(key)
	h.Write(nonce)
	okm := make([]byte, 64)
	h.Digest().Read(okm)

	return okm[:32], okm[32:]
}

func tag(macKey, aad, ciphertext []byte) []byte {
	h := blake3.New()
	h.Write([]byte("v1 tag"))
	h.Write(macKey)
	var l [8]byte
	binary.BigEndian.PutUint64(l[:], uint64(len(aad)))
	h.Write(l[:])
	h.Write(aad)
	h.Write(ciphertext)

	tag := make([]byte, TagSize)
	h.Digest().Read(tag)
	return tag
}

func keystreamXOR(encKey, dst, src []byte) {
	h := blake3.New()

	h.Write([]byte("v1 stream"))
	h.Write(encKey)
	h.Digest().Read(dst)
	subtle.XORBytes(dst, dst, src)
}

func Encrypt(key, nonce, plaintext, aad []byte) ([]byte, error) {
	if len(key) != KeySize || len(nonce) != NonceSize {
		return nil, errors.New("crypto: bad key size or nonce size")
	}

	encKey, macKey := deriveKeys(key, nonce)

	out := make([]byte, len(plaintext) + TagSize)
	ciphertext := out[:len(plaintext)]
	keystreamXOR(encKey, ciphertext, plaintext)
	copy(out[len(plaintext):], tag(macKey, aad, ciphertext))

	return out, nil
}

func Decrypt(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	if len(key) != KeySize || len(nonce) != NonceSize {
		return nil, errors.New("crypto: bad key size or nonce size")
	}

	if len(ciphertext) < TagSize {
		return nil, errors.New("crypto: ciphertext too small")
	}

	encKey, macKey := deriveKeys(key, nonce)

	ct := ciphertext[:len(ciphertext) - TagSize]
	mac := ciphertext[len(ct):]

	if subtle.ConstantTimeCompare(mac, tag(macKey, aad, ct)) != 1 {
		return nil, ErrAuth
	}

	plaintext := make([]byte, len(ct))
	keystreamXOR(encKey, plaintext, ct)

	return plaintext, nil
}
