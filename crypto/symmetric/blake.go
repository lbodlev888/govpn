package symmetric

import (
	"crypto/subtle"
	"encoding/binary"
	"sync"

	"github.com/zeebo/blake3"
)

type blaker struct {
	hEnc, hMac *blake3.Hasher
	encMu, macMu sync.Mutex
}

func newBlakerBackend(key []byte) *blaker {
	b := blaker{}
	encKey, macKey := b.deriveKeys(key)
	b.hEnc, _ = blake3.NewKeyed(encKey)
	b.hMac, _ = blake3.NewKeyed(macKey)

	return &b
}

func (b *blaker) keystreamXOR(nonce, src []byte) []byte {
	b.encMu.Lock()
	defer b.encMu.Unlock()

	dst := make([]byte, len(src))

	b.hEnc.WriteString("v1 stream")
	b.hEnc.Write(nonce)
	b.hEnc.Digest().Read(dst)
	b.hEnc.Reset()

	subtle.XORBytes(dst, dst, src)

	return dst
}

func (b *blaker) tag(nonce, ciphertext, aad []byte) []byte {
	b.macMu.Lock()
	defer b.macMu.Unlock()

	b.hMac.WriteString("v1 tag")
	b.hMac.Write(nonce)
	b.hMac.Write(ciphertext)
	l := make([]byte, 8)
	binary.BigEndian.PutUint64(l, uint64(len(aad)))
	b.hMac.Write(l)
	b.hMac.Write(aad)

	mac := make([]byte, TagSize)
	b.hMac.Digest().Read(mac)
	b.hMac.Reset()

	return mac
}

func (b *blaker) deriveKeys(key []byte) ([]byte, []byte) {
	h, _ := blake3.NewKeyed(key)
	h.WriteString("v1 keys")
	okm := make([]byte, KeySize * 2)
	h.Digest().Read(okm)

	return okm[:KeySize], okm[KeySize:]
}
