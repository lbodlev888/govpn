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
	"github.com/lbodlev888/govpn/crypto/symmetric"
	"github.com/lbodlev888/govpn/proto"
)

func (c *Client) keepaliveLoop(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Duration(c.cfg.Keepalive) * time.Second):
		}

		//do not send keepalives if the session isnt initialized
		if c.aeadC2S.Load() == nil || c.aeadS2C.Load() == nil {
			continue
		}

		select {
		case <-c.keepAliveChan:
		default:
		}

		c.sendEncrypted(proto.MsgKeepAliveSYN, nil)

		var keepaliveAck []byte
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
			c.aeadC2S.Store(nil)
			c.aeadS2C.Store(nil)
			c.rehandshakeChan <- struct{}{}
			continue
		case keepaliveAck = <- c.keepAliveChan:
		}

		if _, err := c.parseEncrypted(proto.MsgKeepAliveACK, keepaliveAck); err != nil {
			c.aeadC2S.Store(nil)
			c.aeadS2C.Store(nil)
			c.rehandshakeChan <- struct{}{}
			log.Println("invalid keepaliveAck")
		}
	}
}

func (c *Client) udpReadLoop(ctx context.Context) {
	buf := make([]byte, buffersize)
	for {
		n, src, err := c.conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Println("Failed to read from server: " + err.Error())
			continue
		}

		if src.String() != c.serverAddr.String() {
			continue
		}

		switch buf[0] {
		case proto.MsgServerHello:
			select {
			case <-ctx.Done():
				return
			case c.serverHelloChan <- append([]byte(nil), buf[:n]...):
			default:
			}
			continue
		case proto.MsgKeepAliveACK:
			select {
			case <-ctx.Done():
				return
			case c.keepAliveChan <- append([]byte(nil), buf[:n]...):
			default:
			}
			continue
		}

		if c.aeadS2C.Load() == nil {
			continue
		}

		packet, err := c.parseEncrypted(proto.MsgData, buf[:n])
		if err != nil {
			log.Println("Failed parsing encrypted packet: " + err.Error())
			continue
		}

		_, _ = c.iface.Write(packet)
	}
}

func (c *Client) tunReadLoop(ctx context.Context) {
	packet := make([]byte, buffersize)
	for {
		if ctx.Err() != nil {
			return
		}

		//ignore all packets until a valid session is established
		if c.aeadC2S.Load() == nil {
			<-time.After(100 * time.Millisecond)
			continue
		}

		plen, err := c.iface.Read(packet)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Println("Failed to read from iface: " + err.Error())
			continue
		}

		c.sendEncrypted(proto.MsgData, packet[:plen])
	}
}

func (c *Client) rehandshakeLoop(ctx context.Context, tunnelStatus chan <-State) {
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

		c.aeadC2S.Store(nil)
		c.aeadS2C.Store(nil)
		c.filter.Reset()
		c.lastNonceOut.Store(0)

		log.Println("Re-handshaking...")
		tunnelStatus <- Handshaking

		ephemeralMLKEM, err := mlkem.GenerateKey768()
		if err != nil {
			log.Println("Failed to generate ephemeral keypair: " + err.Error())
			continue
		}

		clientHello := proto.ClientHello{
			Name:      c.cfg.Name,
			EncapsKey: ephemeralMLKEM.EncapsulationKey().Bytes(),
		}

		if err := crypto.SignClientHello(c.privKey, &clientHello); err != nil {
			log.Println("Failed to sign client hello: " + err.Error())
			continue
		}

		clientHelloBytes, err := proto.EncodeClientHello(clientHello)
		if err != nil {
			log.Println("Failed to encode ClientHello: " + err.Error())
			continue
		}

		select {
		case <-c.serverHelloChan:
		default:
		}

		if _, err := c.conn.WriteTo(clientHelloBytes, c.serverAddr); err != nil {
			log.Println("Failed to send ClientHello: " + err.Error())
			tunnelStatus <- Unreachable
			<-time.After(5 * time.Second)
			continue
		}

		var respBuf []byte
		select {
		case <-ctx.Done():
			return
		case respBuf = <-c.serverHelloChan:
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

		if !crypto.CheckServerHello(c.pubKey, serverHello) {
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

		c2s, err := crypto.DeriveEncryptionKey(sharedSecret, nil, "c2s_" + c.cfg.Name, symmetric.KeySize)
		if err != nil {
			log.Println("Could not derive encryption key: " + err.Error())
			continue
		}

		aead1, err := symmetric.NewCipher(c2s, c.profile.Backend)
		if err != nil {
			log.Println("Failed to init cipher: " + err.Error())
			continue
		}

		c.aeadC2S.Store(&aead1)

		s2c, err := crypto.DeriveEncryptionKey(sharedSecret, nil, "s2c_" + c.cfg.Name, symmetric.KeySize)
		if err != nil {
			log.Println("Could not derive encryption key: " + err.Error())
			continue
		}

		aead2, err := symmetric.NewCipher(s2c, c.profile.Backend)
		if err != nil {
			log.Println("Failed to init cipher: " + err.Error())
			continue
		}

		c.aeadS2C.Store(&aead2)

		c.sendEncrypted(proto.MsgClientConfirm, nil)
		log.Println("Latest handshake " + time.Now().Format(time.RFC1123))
		tunnelStatus <- Connected
		attempt = 0

		select {
		case <-ctx.Done():
			return
		case <-time.After(sessionTimeout): //re-establish encrypted connection
		case <-c.rehandshakeChan:
		}
	}
}

func (c *Client) sendEncrypted(messageType byte, packet []byte) {
	aead := c.aeadC2S.Load()
	if aead == nil {
		return
	}

	nonce := make([]byte, symmetric.NonceSize)
	binary.BigEndian.PutUint64(nonce, c.lastNonceOut.Add(1))

	out := make([]byte, 1 + symmetric.NonceSize + len(packet) + symmetric.TagSize)
	out[0] = messageType
	copy(out[1:13], nonce)

	ciphertext := (*aead).Seal(nil, nonce, packet, out[:13])

	copy(out[13:], ciphertext)

	if _, err := c.conn.WriteToUDP(out, c.serverAddr); err != nil {
		log.Println("Failed to send to server: " + err.Error())
	}
}

func (c *Client) parseEncrypted(expectedFlag byte, packet []byte) ([]byte, error) {
	if len(packet) < 1 + symmetric.NonceSize + symmetric.TagSize || packet[0] != expectedFlag {
		return nil, fmt.Errorf("invalid packet: too small or header mismatch")
	}

	aead := c.aeadS2C.Load()
	if aead == nil {
		return nil, fmt.Errorf("session not initialized")
	}

	nonce := packet[1:1 + symmetric.NonceSize]
	ciphertext := packet[1 + symmetric.NonceSize:]

	plaintext, err := (*aead).Open(nil, nonce, ciphertext, packet[:13])
	if err != nil {
		return nil, fmt.Errorf("failed decrypting: %w", err)
	}

	if err := c.filter.ValidateNonce(binary.BigEndian.Uint64(nonce)); err != nil {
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
