package server

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"sync"

	"github.com/lbodlev888/govpn/config"
	"github.com/lbodlev888/govpn/crypto"
	"github.com/lbodlev888/govpn/tunif"
	"github.com/songgao/water"
)

const (
	buffersize = 2048
)

type Server struct {
	peersMu        sync.RWMutex
	allowedPeersMu sync.RWMutex
	wg             sync.WaitGroup
	privKey        ed25519.PrivateKey
	iface          *water.Interface
	udpConn        *net.UDPConn
	cfg            *config.ServerConfig
	pendingMu      sync.Mutex
	peersByIP map[string]*peer
	peersByAddr map[string]*peer
	allowedPeers map[string]config.PeerConfig
	pendingByAddr map[string]*pendingSession
	profile *config.Profile
}

func NewServer(cfg config.ServerConfig, profile config.Profile) (*Server, error) {
	sv := Server{
		cfg: &cfg,
		peersByIP: make(map[string]*peer),
		peersByAddr: make(map[string]*peer),
		allowedPeers: make(map[string]config.PeerConfig),
		pendingByAddr: make(map[string]*pendingSession),
		profile: &profile,
	}

	if err := sv.setup(); err != nil {
		return nil, err
	}

	return &sv, nil
}

func (sv *Server) setup() error {
	var err error
	sv.privKey, err = crypto.ParsePrivateKey(sv.cfg.PrivateKey)
	if err != nil {
		return fmt.Errorf("Init: could not import private key: %w", err)
	}

	if err := sv.loadAllowedPeers(); err != nil {
		return fmt.Errorf("Init: failed to load allowed peers: %w", err)
	}

	sv.iface, err = tunif.SetupInterface(sv.cfg.Address)
	if err != nil {
		return fmt.Errorf("Init: could not create tun interface: %w", err)
	}

	udpAddr, err := net.ResolveUDPAddr("udp", sv.cfg.Listen)
	if err != nil {
		return fmt.Errorf("Init: could not resolve bind address: %w", err)
	}

	sv.udpConn, err = net.ListenUDP("udp", udpAddr)
	if err != nil {
		return fmt.Errorf("Init: could not bind UDP socket: %w", err)
	}

	return nil
}

func (sv *Server) Run(ctx context.Context) {
	log.Printf("Server listening on %s (UDP, VPN IP: %s)\n", sv.cfg.Listen, sv.cfg.Address)

	sv.wg.Go(func() { sv.readFromPeers(ctx) })
	sv.wg.Go(func() { sv.readFromIface(ctx) })

	sv.wg.Go(func() {
		<-ctx.Done()
		_ = sv.iface.Close()
		_ = sv.udpConn.Close()
	})

	sv.wg.Wait()
}

func (sv *Server) NewPeer(peer config.PeerConfig) error {
	sv.allowedPeersMu.Lock()
	defer sv.allowedPeersMu.Unlock()

	if err := checkPublicKey(peer.PublicKey); err != nil {
		return fmt.Errorf("NewPeer: invalid encapsulation key: %w", err)
	}

	sv.allowedPeers[peer.Name] = peer

	return nil
}

func (sv *Server) GetAllPeers() []config.PeerConfig {
	sv.allowedPeersMu.RLock()
	defer sv.allowedPeersMu.RUnlock()

	out := make([]config.PeerConfig, 0, len(sv.allowedPeers))
	for _, peer := range sv.allowedPeers {
		out = append(out, peer)
	}

	return out
}

func (sv *Server) RemovePeer(name string) {
	sv.allowedPeersMu.Lock()
	sv.peersMu.Lock()
	defer func() {
		sv.allowedPeersMu.Unlock()
		sv.peersMu.Unlock()
	}()

	peer, ok := sv.allowedPeers[name]
	if !ok {
		return
	}
	delete(sv.allowedPeers, name)

	virtualPeer, ok := sv.peersByIP[peer.Address]
	if !ok {
		return
	}
	delete(sv.peersByIP, peer.Address)

	addr := virtualPeer.addr.String()
	_, ok = sv.peersByAddr[addr]
	if !ok {
		return
	}

	delete(sv.peersByAddr, addr)
}

func (sv *Server) EnablePeer(name string) {
	sv.allowedPeersMu.Lock()
	defer sv.allowedPeersMu.Unlock()
	peer, ok := sv.allowedPeers[name]
	if !ok {
		return
	}
	peer.Disabled = false
	sv.allowedPeers[name] = peer

	sv.peersMu.Lock()
	defer sv.peersMu.Unlock()

	virtualPeer, ok := sv.peersByIP[peer.Address]
	if !ok {
		return
	}
	virtualPeer.disabled = false

	logicalPeer, ok := sv.peersByAddr[virtualPeer.addr.String()]
	if !ok {
		return
	}
	logicalPeer.disabled = false
}

func (sv *Server) DisablePeer(name string) {
	sv.allowedPeersMu.Lock()
	defer sv.allowedPeersMu.Unlock()
	peer, ok := sv.allowedPeers[name]
	if !ok {
		return
	}
	peer.Disabled = true
	sv.allowedPeers[name] = peer

	sv.peersMu.Lock()
	defer sv.peersMu.Unlock()
	virtualPeer, ok := sv.peersByIP[peer.Address]
	if !ok {
		return
	}
	virtualPeer.disabled = true

	logicalPeer, ok := sv.peersByAddr[virtualPeer.addr.String()]
	if !ok {
		return
	}
	logicalPeer.disabled = true
}

func (sv *Server) MarshalPeerSettings() ([]byte, error) {
	sv.allowedPeersMu.RLock()
	defer sv.allowedPeersMu.RUnlock()

	sv.cfg.Peers = nil
	sv.cfg.Peers = make([]config.PeerConfig, 0, len(sv.allowedPeers))

	for _, peer := range sv.allowedPeers {
		sv.cfg.Peers = append(sv.cfg.Peers, peer)
	}

	data, err := json.Marshal(sv.cfg)
	if err != nil {
		return nil, fmt.Errorf("MarshalPeerSettings: %w", err)
	}

	return data, nil
}
