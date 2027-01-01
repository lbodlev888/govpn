package symmetric

import (
	"crypto/sha3"
	"crypto/subtle"
	"encoding/binary"
	"sync"
)

type shaker struct {
	hEnc, hMac *sha3.SHAKE
	encMu, macMu sync.Mutex
}

func newShakerBackend(key []byte) *shaker {
	s := shaker{}

	encKey, macKey := s.deriveKeys(key)

	s.hEnc = sha3.NewCSHAKE256(nil, encKey)
	s.hMac = sha3.NewCSHAKE256(nil, macKey)

	return &s
}

func (s *shaker) keystreamXOR(nonce, src []byte) []byte {
	s.encMu.Lock()
	defer s.encMu.Unlock()

	dst := make([]byte, len(src))

	s.hEnc.Write([]byte("v1 stream"))
	s.hEnc.Write(nonce)
	s.hEnc.Read(dst)
	s.hEnc.Reset()
	subtle.XORBytes(dst, dst, src)

	return dst
}

func (s *shaker) tag(nonce, ciphertext, aad []byte) []byte {
	s.macMu.Lock()
	defer s.macMu.Unlock()

	s.hMac.Write([]byte("v1 tag"))
	s.hMac.Write(nonce)
	s.hMac.Write(ciphertext)
	l := make([]byte, 8)
	binary.BigEndian.PutUint64(l, uint64(len(aad)))
	s.hMac.Write(l)
	s.hMac.Write(aad)

	mac := make([]byte, TagSize)
	s.hMac.Read(mac)
	s.hMac.Reset()

	return mac
}

func (s *shaker) deriveKeys(key []byte) ([]byte, []byte) {
	h := sha3.NewCSHAKE256(nil, []byte("v1 keys"))
	h.Write(key)

	okm := make([]byte, KeySize * 2)
	h.Read(okm)

	return okm[:KeySize], okm[KeySize:]
}
