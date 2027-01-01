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

func (sv *Server) readFromPeers(ctx context.Context) {
	buf := make([]byte, buffersize)
	for {
		n, src, err := sv.udpConn.ReadFromUDP(buf)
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
			sv.handleHandshake(pkt, src)
		case proto.MsgData:
			sv.handleData(pkt, src)
		case proto.MsgKeepAliveSYN:
			sv.handleKeepAlive(pkt, src)
		case proto.MsgClientConfirm:
			sv.handleConfirm(pkt, src)
		default:
			log.Printf("Invalid packet from %s\n", net.IP(src.IP).String())
		}
	}
}

func (sv *Server) handleKeepAlive(packet []byte, src *net.UDPAddr) {
	sv.peersMu.RLock()
	defer sv.peersMu.RUnlock()
	peer, ok := sv.peersByAddr[src.String()]
	if !ok || peer.disabled {
		log.Println("Got keepalive from unexisting or disabled peer")
		return
	}

	if _, err := parseEncrypted(peer, packet); err != nil {
		log.Printf("handleKeepAlive: from %s: %s\n", src.String(), err.Error())
		return
	}

	sendEncrypted(peer, proto.MsgKeepAliveACK, nil, sv.udpConn)
}

func (sv *Server) handleConfirm(packet []byte, src *net.UDPAddr) {
	sv.pendingMu.Lock()
	defer sv.pendingMu.Unlock()
	pend, ok := sv.pendingByAddr[src.String()]
	if !ok || time.Since(pend.peer.createdAt) > sv.profile.Timers.PeerPendingTimeout {
		return
	}

	if _, err := parseEncrypted(pend.peer, packet); err != nil {
		log.Printf("handleConfirm: from %s: %s\n", src.String(), err.Error())
		return
	}

	delete(sv.pendingByAddr, src.String())

	sv.allowedPeersMu.RLock()
	defer sv.allowedPeersMu.RUnlock()
	peerCfg, ok := sv.allowedPeers[pend.name]
	if !ok || peerCfg.Disabled {
		return
	}

	sv.peersMu.Lock()
	defer sv.peersMu.Unlock()
	if old, ok := sv.peersByIP[pend.virtualIP]; ok && old.addr.String() != src.String() {
		delete(sv.peersByAddr, old.addr.String())
	}
	sv.peersByIP[pend.virtualIP] = pend.peer
	sv.peersByAddr[src.String()] = pend.peer

	log.Printf("Peer confirmed: %s -> %s (from %s)\n", pend.name, pend.virtualIP, src)
}

func (sv *Server) handleHandshake(pkt []byte, src *net.UDPAddr) {
	clientHello, err := proto.DecodeClientHello(pkt)
	if err != nil {
		log.Println("Invalid ClientHello: " + err.Error())
		return
	}

	sv.allowedPeersMu.RLock()
	peerCfg, ok := sv.allowedPeers[clientHello.Name]
	sv.allowedPeersMu.RUnlock()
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

	if !crypto.CheckClientHello(pubKey, pkt, &clientHello, sv.profile.Timers.ClientHelloTimeout) {
		log.Printf("Invalid signature on client hello from %s\n", peerCfg.Name)
		return
	}

	encaps, err := mlkem.NewEncapsulationKey768(clientHello.EncapsKey)
	if err != nil {
		log.Println("Invalid encapsulation key: " + err.Error())
		return
	}

	sharedKey, ciphertext := encaps.Encapsulate()

	serverHello := proto.ServerHello{
		Ciphertext: ciphertext,
	}
	if err := crypto.SignServerHello(sv.privKey, pkt[1:], &serverHello); err != nil {
		log.Println("Failed to sign server hello: " + err.Error())
		return
	}

	serverHelloBytes, err := proto.EncodeServerHello(serverHello)
	if err != nil {
		log.Println("Failed to encode ServerHello: " + err.Error())
		return
	}

	if _, err := sv.udpConn.WriteToUDP(serverHelloBytes, src); err != nil {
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

	aeadC2S, err := symmetric.NewCipher(c2s, sv.profile.Backend)
	if err != nil {
		log.Println("Failed to init cipher: " + err.Error())
		return
	}

	aeadS2C, err := symmetric.NewCipher(s2c, sv.profile.Backend)
	if err != nil {
		log.Println("Failed to init cipher: " + err.Error())
		return
	}

	newPeer := &peer{
		addr:      src,
		virtualIP: net.ParseIP(peerCfg.Address),
		aeadS2C:   aeadS2C,
		aeadC2S:   aeadC2S,
		createdAt: time.Now(),
	}

	sv.pendingMu.Lock()
	defer sv.pendingMu.Unlock()

	for k, p := range sv.pendingByAddr {
		if time.Since(p.peer.createdAt) > sv.profile.Timers.PeerPendingTimeout {
			delete(sv.pendingByAddr, k)
		}
	}
	sv.pendingByAddr[src.String()] = &pendingSession{
		peer:      newPeer,
		name:      peerCfg.Name,
		virtualIP: peerCfg.Address,
	}
}

func (sv *Server) handleData(packet []byte, src *net.UDPAddr) {
	sv.peersMu.RLock()
	peer, ok := sv.peersByAddr[src.String()]
	sv.peersMu.RUnlock()
	if !ok || peer.disabled {
		return
	}

	if time.Since(peer.createdAt) > sv.profile.Timers.RejectAfter {
		log.Printf("Peer session %s lasted longer than expected\n", peer.virtualIP)
		sv.peersMu.Lock()
		delete(sv.peersByAddr, src.String())
		delete(sv.peersByIP, peer.virtualIP.String())
		sv.peersMu.Unlock()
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

	sv.peersMu.RLock()
	dstPeer, ok := sv.peersByIP[dstIP]
	sv.peersMu.RUnlock()
	if !ok {
		_, _ = sv.iface.Write(packet)
		return
	}

	sendEncrypted(dstPeer, proto.MsgData, packet, sv.udpConn)
}

func (sv *Server) readFromIface(ctx context.Context) {
	buf := make([]byte, buffersize)
	for {
		n, err := sv.iface.Read(buf)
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
		sv.peersMu.RLock()
		peer, ok := sv.peersByIP[dstIP]
		sv.peersMu.RUnlock()
		if !ok || peer.disabled {
			continue
		}

		sendEncrypted(peer, proto.MsgData, packet, sv.udpConn)
	}
}

func sendEncrypted(peer *peer, messageType byte, packet []byte, udpConn *net.UDPConn) {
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
