package server

import (
	"context"
	"crypto/mlkem"
	"encoding/binary"
	"fmt"
	"log"
	"net"
	"time"

	"github.com/lbodlev888/govpn/crypto"
	"github.com/lbodlev888/govpn/crypto/symmetric"
	"github.com/lbodlev888/govpn/proto"
)

func readFromPeers(ctx context.Context) {
	buf := make([]byte, buffersize)
	for {
		n, src, err := udpConn.ReadFromUDP(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Println("Failed to read UDP datagram: " + err.Error())
			continue
		}
		if n < 1 {
			continue
		}

		pkt := buf[:n]
		switch pkt[0] {
		case proto.MsgClientHello:
			handleHandshake(pkt, src)
		case proto.MsgData:
			handleData(pkt, src)
		case proto.MsgKeepAliveSYN:
			handleKeepAlive(pkt, src)
		case proto.MsgClientConfirm:
			handleConfirm(pkt, src)
		default:
			log.Printf("Invalid packet from %s\n", net.IP(src.IP).String())
		}
	}
}

func handleKeepAlive(packet []byte, src *net.UDPAddr) {
	peersMu.RLock()
	defer peersMu.RUnlock()
	peer, ok := peersByAddr[src.String()]
	if !ok || peer.disabled {
		log.Println("Got keepalive from unexisting or disabled peer")
		return
	}

	if _, err := parseEncrypted(peer, packet); err != nil {
		log.Printf("handleKeepAlive: from %s: %s\n", src.String(), err.Error())
		return
	}

	sendEncrypted(peer, proto.MsgKeepAliveACK, nil)
}

func handleConfirm(packet []byte, src *net.UDPAddr) {
	pendingMu.Lock()
	defer pendingMu.Unlock()
	pend, ok := pendingByAddr[src.String()]
	if !ok || time.Since(pend.peer.createdAt) > 5 * time.Second {
		return
	}

	if _, err := parseEncrypted(pend.peer, packet); err != nil {
		log.Printf("handleConfirm: from %s: %s\n", src.String(), err.Error())
		return
	}

	delete(pendingByAddr, src.String())

	allowedPeersMu.RLock()
	defer allowedPeersMu.RUnlock()
	peerCfg, ok := allowedPeers[pend.name]
	if !ok || peerCfg.Disabled {
		return
	}

	peersMu.Lock()
	defer peersMu.Unlock()
	if old, ok := peersByIP[pend.virtualIP]; ok && old.addr.String() != src.String() {
		delete(peersByAddr, old.addr.String())
	}
	peersByIP[pend.virtualIP] = pend.peer
	peersByAddr[src.String()] = pend.peer

	log.Printf("Peer confirmed: %s -> %s (from %s)\n", pend.name, pend.virtualIP, src)
}

func handleHandshake(pkt []byte, src *net.UDPAddr) {
	clientHello, err := proto.DecodeClientHello(pkt)
	if err != nil {
		log.Println("Invalid ClientHello: " + err.Error())
		return
	}

	allowedPeersMu.RLock()
	peerCfg, ok := allowedPeers[clientHello.Name]
	allowedPeersMu.RUnlock()
	if !ok {
		log.Printf("Unknown peer %q from %s. Dropping\n", clientHello.Name, src)
		return
	}

	if peerCfg.Disabled {
		log.Printf("Peer %s is disabled. Rejecting handshake", peerCfg.Name)
		return
	}

	pubKey, err := crypto.ParsePublicKey(peerCfg.PublicKey)
	if err != nil {
		log.Printf("Could not import public key of peer %s: %v\n", peerCfg.Name, err)
		return
	}

	if !crypto.CheckClientHello(pubKey, pkt, &clientHello) {
		log.Printf("Invalid signature on client hello from %s\n", peerCfg.Name)
		return
	}

	encaps, err := mlkem.NewEncapsulationKey768(clientHello.EncapsKey)
	if err != nil {
		log.Println("Invalid encapsulation key: " + err.Error())
		return
	}

	sharedKey, ciphertext := encaps.Encapsulate()

	serverHello := proto.ServerHello{Ciphertext: ciphertext}
	if err := crypto.SignServerHello(privKey, &serverHello); err != nil {
		log.Println("Failed to sign server hello: " + err.Error())
		return
	}

	serverHelloBytes, err := proto.EncodeServerHello(serverHello)
	if err != nil {
		log.Println("Failed to encode ServerHello: " + err.Error())
		return
	}

	if _, err := udpConn.WriteToUDP(serverHelloBytes, src); err != nil {
		log.Println("Failed to send ServerHello: " + err.Error())
		return
	}

	c2s, err := crypto.DeriveEncryptionKey(sharedKey, nil, "c2s_" + peerCfg.Name, symmetric.KeySize)
	if err != nil {
		log.Println("Failed to derive c2s encryption key: " + err.Error())
		return
	}

	s2c, err := crypto.DeriveEncryptionKey(sharedKey, nil, "s2c_" + peerCfg.Name, symmetric.KeySize)
	if err != nil {
		log.Println("Failed to derive s2c encryption key: " + err.Error())
		return
	}

	aeadC2S, err := symmetric.NewCipher(c2s, "aes-gcm")
	if err != nil {
		log.Println("Failed to init cipher: " + err.Error())
		return
	}

	aeadS2C, err := symmetric.NewCipher(s2c, "aes-gcm")
	if err != nil {
		log.Println("Failed to init cipher: " + err.Error())
		return
	}

	newPeer := &peer{
		addr:      src,
		virtualIP: net.ParseIP(peerCfg.Address),
		aeadS2C:    aeadS2C,
		aeadC2S:    aeadC2S,
		createdAt: time.Now(),
	}

	pendingMu.Lock()
	defer pendingMu.Unlock()

	for k, p := range pendingByAddr {
		if time.Since(p.peer.createdAt) > 5 * time.Second {
			delete(pendingByAddr, k)
		}
	}
	pendingByAddr[src.String()] = &pendingSession{
		peer:      newPeer,
		name:      peerCfg.Name,
		virtualIP: peerCfg.Address,
	}
}

func handleData(packet []byte, src *net.UDPAddr) {
	peersMu.RLock()
	peer, ok := peersByAddr[src.String()]
	peersMu.RUnlock()
	if !ok || peer.disabled {
		return
	}

	if time.Since(peer.createdAt) > 6 * time.Minute {
		log.Println("Peer session lasted longer than expected")
		peersMu.Lock()
		delete(peersByAddr, src.String())
		delete(peersByIP, peer.virtualIP.String())
		peersMu.Unlock()
		return
	}

	packet, err := parseEncrypted(peer, packet)
	if err != nil {
		log.Printf("handleData: from %s: %s\n", src.String(), err.Error())
		return
	}

	if len(packet) < 20 || packet[0] >> 4 != 4 {
		return
	}

	dstIP := net.IP(packet[16:20]).String()
	srcIP := net.IP(packet[12:16])

	if !srcIP.Equal(peer.virtualIP) {
		log.Printf("handleData: forgedIP from %s pretending to be %s\n", peer.virtualIP.String(), srcIP.String())
		return
	}

	peersMu.RLock()
	dstPeer, ok := peersByIP[dstIP]
	peersMu.RUnlock()
	if !ok {
		_, _ = iface.Write(packet)
		return
	}

	sendEncrypted(dstPeer, proto.MsgData, packet)
}

func readFromIface(ctx context.Context) {
	buf := make([]byte, buffersize)
	for {
		n, err := iface.Read(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			log.Println("Failed to read from iface: " + err.Error())
			continue
		}
		packet := buf[:n]

		if len(packet) < 20 || packet[0] >> 4 != 4 {
			continue
		}

		dstIP := net.IP(packet[16:20]).String()
		peersMu.RLock()
		peer, ok := peersByIP[dstIP]
		peersMu.RUnlock()
		if !ok || peer.disabled {
			continue
		}

		sendEncrypted(peer, proto.MsgData, packet)
	}
}

func sendEncrypted(peer *peer, messageType byte, packet []byte) {
	nonce := make([]byte, symmetric.NonceSize)
	binary.BigEndian.PutUint64(nonce, peer.lastNonceOut.Add(1))

	out := make([]byte, 1 + symmetric.NonceSize + len(packet) + symmetric.TagSize)
	out[0] = messageType
	copy(out[1:13], nonce)

	ciphertext := peer.aeadS2C.Seal(nil, nonce, packet, out[:13])
	copy(out[13:], ciphertext)

	if _, err := udpConn.WriteToUDP(out, peer.addr); err != nil {
		log.Println("Failed to send to peer " + peer.addr.String() + ": " + err.Error())
	}
}

func parseEncrypted(peer *peer, packet []byte) ([]byte, error) {
	if len(packet) < 1 + symmetric.NonceSize {
		return nil, fmt.Errorf("packet too small")
	}

	nonce := packet[1:1 + symmetric.NonceSize]
	ciphertext := packet[1 + symmetric.NonceSize:]

	plaintext, err := peer.aeadC2S.Open(nil, nonce, ciphertext, packet[:13])
	if err != nil {
		return nil, fmt.Errorf("failed decrypting: %w", err)
	}

	if err := peer.filter.ValidateNonce(binary.BigEndian.Uint64(nonce)); err != nil {
		return nil, err
	}

	return plaintext, nil
}
