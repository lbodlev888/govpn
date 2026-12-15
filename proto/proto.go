package proto

import (
	"crypto/mldsa"
	"crypto/mlkem"
	"fmt"
)

const (
	MsgClientHello byte = iota + 1
	MsgServerHello
	MsgData
	MsgKeepAliveSYN
	MsgKeepAliveACK
	MsgClientConfirm

	TimestampLen        = 8

	MaxNameLen          = 255
)

var (
	mldsaSignatureSize = mldsa.MLDSA65().SignatureSize()
	MlkemCiphertextLen = mlkem.CiphertextSize768
	MlkemEncapsLen     = mlkem.EncapsulationKeySize768
)

type ClientHello struct {
	Name      string
	EncapsKey []byte
	Timestamp []byte
	Signature []byte
}

type ServerHello struct {
	Ciphertext []byte
	Signature  []byte
}

func EncodeClientHello(h ClientHello) ([]byte, error) {
	if len(h.Name) == 0 || len(h.Name) > MaxNameLen {
		return nil, fmt.Errorf("invalid name length %d", len(h.Name))
	}
	if len(h.Signature) != mldsaSignatureSize {
		return nil, fmt.Errorf("invalid signature length %d", len(h.Signature))
	}
	if len(h.EncapsKey) != MlkemEncapsLen {
		return nil, fmt.Errorf("invalid public data length %d", len(h.EncapsKey))
	}
	if len(h.Timestamp) != TimestampLen {
		return nil, fmt.Errorf("invalid timestamp length %d", len(h.Timestamp))
	}

	buf := make([]byte, 0, 2+len(h.Name)+MlkemEncapsLen+TimestampLen+mldsaSignatureSize)
	buf = append(buf, MsgClientHello)
	buf = append(buf, byte(len(h.Name)))
	buf = append(buf, h.Name...)
	buf = append(buf, h.EncapsKey...)
	buf = append(buf, h.Timestamp...)
	buf = append(buf, h.Signature...)
	return buf, nil
}

func DecodeClientHello(buf []byte) (ClientHello, error) {
	if buf[0] != MsgClientHello {
		return ClientHello{}, fmt.Errorf("not a clientHello")
	}
	nameLen := int(buf[1])
	if nameLen < 1 {
		return ClientHello{}, fmt.Errorf("client name is empty")
	}

	if len(buf) != 2+nameLen+MlkemEncapsLen+TimestampLen+mldsaSignatureSize {
		return ClientHello{}, fmt.Errorf("malformed ClientHello: got %d bytes, should be %d", len(buf), 2+nameLen+MlkemEncapsLen+TimestampLen+mldsaSignatureSize)
	}
	return ClientHello{
		Name:      string(buf[2 : 2+nameLen]),
		EncapsKey: append([]byte(nil), buf[2+nameLen:2+nameLen+MlkemEncapsLen]...),
		Timestamp: append([]byte(nil), buf[2+nameLen+MlkemEncapsLen:2+nameLen+MlkemEncapsLen+TimestampLen]...),
		Signature: append([]byte(nil), buf[2+nameLen+MlkemEncapsLen+TimestampLen:]...),
	}, nil
}

func EncodeServerHello(h ServerHello) ([]byte, error) {
	if len(h.Ciphertext) != MlkemCiphertextLen {
		return nil, fmt.Errorf("invalid ciphertext length %d", len(h.Ciphertext))
	}
	if len(h.Signature) != mldsaSignatureSize {
		return nil, fmt.Errorf("invalid signature length %d", len(h.Signature))
	}

	buf := make([]byte, 1+MlkemCiphertextLen+mldsaSignatureSize)
	buf[0] = MsgServerHello
	copy(buf[1:], h.Ciphertext)
	copy(buf[1+MlkemCiphertextLen:], h.Signature)
	return buf, nil
}

func DecodeServerHello(buf []byte) (ServerHello, error) {
	if len(buf) != 1+MlkemCiphertextLen+mldsaSignatureSize || buf[0] != MsgServerHello {
		return ServerHello{}, fmt.Errorf("malformed serverHello")
	}
	return ServerHello{
		Ciphertext: append([]byte(nil), buf[1:1+MlkemCiphertextLen]...),
		Signature:  append([]byte(nil), buf[1+MlkemCiphertextLen:]...),
	}, nil
}
