package client

import (
	"context"
	"crypto/mlkem"
	"encoding/binary"
	"fmt"
	"log"
	"math/rand/v2"
	"time"

	"github.com/lbodlev888/govpn/crypto"
	"github.com/lbodlev888/govpn/proto"
)

func keepaliveLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(cfg.Keepalive) * time.Second):
		}

		//do not send keepalives if the session isnt initialized
		if c2sKey.Load() == nil || s2cKey.Load() == nil {
			continue
		}

		select {
		case <-keepAliveChan:
		default:
		}

		sendEncrypted(proto.MsgKeepAliveSYN, nil)

		var keepaliveAck []byte
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
			c2sKey.Store(nil)
			s2cKey.Store(nil)
			rehandshakeChan <- struct{}{}
			continue
		case keepaliveAck = <- keepAliveChan:
		}

		if _, err := parseEncrypted(proto.MsgKeepAliveACK, keepaliveAck); err != nil {
			c2sKey.Store(nil)
			s2cKey.Store(nil)
			rehandshakeChan <- struct{}{}
			log.Println("invalid keepaliveAck")
		}
	}
}

func udpReadLoop(ctx context.Context) {
	buf := make([]byte, buffersize)
	for {
		n, src, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Println("Failed to read from server: " + err.Error())
			continue
		}

		if src.String() != serverAddr.String() {
			continue
		}

		switch buf[0] {
		case proto.MsgServerHello:
			select {
			case <-ctx.Done():
				return
			case serverHelloChan <- append([]byte(nil), buf[:n]...):
			default:
			}
			continue
		case proto.MsgKeepAliveACK:
			select {
			case <-ctx.Done():
				return
			case keepAliveChan <- append([]byte(nil), buf[:n]...):
			default:
			}
			continue
		}

		if s2cKey.Load() == nil {
			continue
		}

		packet, err := parseEncrypted(proto.MsgData, buf[:n])
		if err != nil {
			log.Println("Failed parsing encrypted packet: " + err.Error())
			continue
		}

		_, _ = iface.Write(packet)
	}
}

func tunReadLoop(ctx context.Context) {
	packet := make([]byte, buffersize)
	for {
		if ctx.Err() != nil {
			return
		}

		//ignore all packets until a valid session is established
		if c2sKey.Load() == nil {
			<-time.After(100 * time.Millisecond)
			continue
		}

		plen, err := iface.Read(packet)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Println("Failed to read from iface: " + err.Error())
			continue
		}

		sendEncrypted(proto.MsgData, packet[:plen])
	}
}

func rehandshakeLoop(ctx context.Context, tunnelStatus chan <-State) {
	attempt := 0
	for {
		t := delay(attempt)
		log.Printf("Now waiting: %v\n", t)
		attempt += 1
		select {
		case <-time.After(t):
		case <-ctx.Done():
			return
		}

		s2cKey.Store(nil)
		c2sKey.Store(nil)
		filter.Reset()
		lastNonceOut.Store(0)

		log.Println("Re-handshaking...")
		tunnelStatus <- Handshaking

		ephemeralMLKEM, err := mlkem.GenerateKey768()
		if err != nil {
			log.Println("Failed to generate ephemeral keypair: " + err.Error())
			continue
		}

		clientHello := proto.ClientHello{
			Name:      cfg.Name,
			EncapsKey: ephemeralMLKEM.EncapsulationKey().Bytes(),
		}

		if err := crypto.SignClientHello(privKey, &clientHello); err != nil {
			log.Println("Failed to sign client hello: " + err.Error())
			continue
		}

		clientHelloBytes, err := proto.EncodeClientHello(clientHello)
		if err != nil {
			log.Println("Failed to encode ClientHello: " + err.Error())
			continue
		}

		select {
		case <-serverHelloChan:
		default:
		}

		if _, err := conn.WriteTo(clientHelloBytes, serverAddr); err != nil {
			log.Println("Failed to send ClientHello: " + err.Error())
			tunnelStatus <- Unreachable
			<-time.After(5 * time.Second)
			continue
		}

		var respBuf []byte
		select {
		case <-ctx.Done():
			return
		case respBuf = <-serverHelloChan:
		case <-time.After(2 * time.Second):
			log.Println("ServerHello timeout")
			tunnelStatus <- ServerTimeout
			continue
		}

		serverHello, err := proto.DecodeServerHello(respBuf)
		if err != nil {
			log.Println("Invalid ServerHello: " + err.Error())
			tunnelStatus <- HandshakeFailed
			continue
		}

		if !crypto.CheckServerHello(pubKey, serverHello) {
			log.Println("Invalid signature from server")
			tunnelStatus <- HandshakeFailed
			continue
		}

		sharedSecret, err := ephemeralMLKEM.Decapsulate(serverHello.Ciphertext)
		if err != nil {
			log.Println("Could not decapsulate ServerHello: " + err.Error())
			tunnelStatus <- HandshakeFailed
			continue
		}

		c2s, err := crypto.DeriveEncryptionKey(sharedSecret, nil, "c2s_" + cfg.Name, crypto.KeySize)
		if err != nil {
			log.Println("Could not derive encryption key: " + err.Error())
			continue
		}
		var k1 [crypto.KeySize]byte
		copy(k1[:], c2s)
		c2sKey.Store(&k1)

		s2c, err := crypto.DeriveEncryptionKey(sharedSecret, nil, "s2c_" + cfg.Name, crypto.KeySize)
		if err != nil {
			log.Println("Could not derive encryption key: " + err.Error())
			continue
		}
		var k2 [crypto.KeySize]byte
		copy(k2[:], s2c)
		s2cKey.Store(&k2)

		sendEncrypted(proto.MsgClientConfirm, nil)
		log.Println("Latest handshake " + time.Now().Format(time.RFC1123))
		tunnelStatus <- Connected
		attempt = 0

		select {
		case <-ctx.Done():
			return
		case <-time.After(sessionTimeout): //re-establish encrypted connection
		case <-rehandshakeChan:
		}
	}
}

func sendEncrypted(messageType byte, packet []byte) {
	key := c2sKey.Load()
	if key == nil {
		return
	}

	nonce := make([]byte, crypto.NonceSize)
	binary.BigEndian.PutUint64(nonce, lastNonceOut.Add(1))

	out := make([]byte, 1 + crypto.NonceSize + len(packet) + crypto.TagSize)
	out[0] = messageType
	copy(out[1:13], nonce)

	cipher, err := crypto.NewCipher(key[:])
	if err != nil {
		log.Println("Failed to init blake3 cipher: " + err.Error())
		return
	}

	ciphertext, err := cipher.Encrypt(nonce, packet, out[:13])
	if err != nil {
		log.Println("Failed to encrypt: " + err.Error())
		return
	}

	copy(out[13:], ciphertext)

	if _, err := conn.WriteToUDP(out, serverAddr); err != nil {
		log.Println("Failed to send to server: " + err.Error())
	}
}

func parseEncrypted(expectedFlag byte, packet []byte) ([]byte, error) {
	if len(packet) < 1 + crypto.NonceSize + crypto.TagSize || packet[0] != expectedFlag {
		return nil, fmt.Errorf("invalid packet: too small or header mismatch")
	}

	key := s2cKey.Load()
	if key == nil {
		return nil, fmt.Errorf("session not initialized")
	}

	nonce := packet[1:1+crypto.NonceSize]
	ciphertext := packet[1+crypto.NonceSize:]

	cipher, err := crypto.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("failed to init cipher: %w", err)
	}

	plaintext, err := cipher.Decrypt(nonce, ciphertext, packet[:13])
	if err != nil {
		return nil, fmt.Errorf("failed decrypting: %w", err)
	}

	if err := filter.ValidateNonce(binary.BigEndian.Uint64(nonce)); err != nil {
		return nil, err
	}

	return plaintext, nil
}

func delay(attempt int) time.Duration {
	const base, max = time.Second, 32 * time.Second
	d := base << attempt

	if d < 0 || d > max {
		d = max
	}

	return time.Duration(rand.Int64N(int64(d)))
}
