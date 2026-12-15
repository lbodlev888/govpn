package crypto

import (
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/lbodlev888/govpn/proto"
)

var (
	MldsaParams = mldsa.MLDSA65()
)

func GeneratePrivate() (string, error) {
	sk, err := mldsa.GenerateKey(MldsaParams)
	if err != nil {
		return "", fmt.Errorf("could not generate decaps key: %w", err)
	}

	return base64.StdEncoding.EncodeToString(sk.Bytes()), nil
}

func GetPublicKey(privKey string) (string, error) {
	seed, err := base64.StdEncoding.DecodeString(privKey)
	if err != nil {
		return "", fmt.Errorf("invalid input private key: %w", err)
	}

	sk, err := mldsa.NewPrivateKey(MldsaParams, seed)
	if err != nil {
		return "", fmt.Errorf("invalid private key: %w", err)
	}

	return base64.StdEncoding.EncodeToString(sk.PublicKey().Bytes()), nil
}

func ParsePrivateKey(privKey string) (*mldsa.PrivateKey, error) {
	seed, err := base64.StdEncoding.DecodeString(privKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decode private key: %w", err)
	}

	return mldsa.NewPrivateKey(MldsaParams, seed)
}

func ParsePublicKey(pubKey string) (*mldsa.PublicKey, error) {
	pk, err := base64.StdEncoding.DecodeString(pubKey)
	if err != nil {
		return nil, fmt.Errorf("failed to decode public key: %w", err)
	}

	if len(pk) != MldsaParams.PublicKeySize() {
		return nil, fmt.Errorf("invalid public key size")
	}

	return mldsa.NewPublicKey(MldsaParams, pk)
}

func DeriveEncryptionKey(material, salt []byte, infoString string, length int) ([]byte, error) {
	return hkdf.Key(sha256.New, material, salt, infoString, length)
}

func SignClientHello(privKey *mldsa.PrivateKey, h *proto.ClientHello) error {
	h.Timestamp = make([]byte, proto.TimestampLen)
	binary.BigEndian.PutUint64(h.Timestamp, uint64(time.Now().Unix()))

	payloadLen := len(h.Name) + proto.MlkemEncapsLen + proto.TimestampLen
	payload := make([]byte, 0, payloadLen)
	payload = append(payload, h.Name...)
	payload = append(payload, h.EncapsKey...)
	payload = append(payload, h.Timestamp...)

	signature, err := privKey.Sign(nil, payload, nil)
	if err != nil {
		return fmt.Errorf("failed to sign client hello: %w", err)
	}
	h.Signature = signature
	return nil
}

func SignServerHello(privKey *mldsa.PrivateKey, h *proto.ServerHello) error {
	payload := make([]byte, 0, proto.MlkemCiphertextLen)
	payload = append(payload, h.Ciphertext...)

	signature, err := privKey.Sign(nil, payload, nil)
	if err != nil {
		return fmt.Errorf("failed to sign server hello: %w", err)
	}
	h.Signature = signature
	return nil
}

func CheckClientHello(pubKey *mldsa.PublicKey, payload []byte, h *proto.ClientHello) bool {
	timestamp := int64(binary.BigEndian.Uint64(h.Timestamp))
	diff := time.Now().Unix() - timestamp
	if diff < 0 {
		diff *= -1
	}

	payloadLen := len(h.Name) + proto.MlkemEncapsLen + proto.TimestampLen

	status := diff < 2 && mldsa.Verify(pubKey, payload[2:2+payloadLen], h.Signature, nil) == nil

	return status
}

func CheckServerHello(pubKey *mldsa.PublicKey, h proto.ServerHello) bool {
	return mldsa.Verify(pubKey, h.Ciphertext, h.Signature, nil) == nil
}
