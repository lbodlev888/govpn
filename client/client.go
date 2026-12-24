package client

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"io"
	"log"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/lbodlev888/govpn/config"
	"github.com/lbodlev888/govpn/crypto"
	"github.com/lbodlev888/govpn/proto"
	"github.com/lbodlev888/govpn/tunif"
	"github.com/songgao/water"
)

const (
	buffersize       = 2048
	sessionTimeout = 5 * time.Minute
)

var (
	iface           io.ReadWriteCloser
	s2cKey, c2sKey  atomic.Pointer[[crypto.KeySize]byte]
	lastNonceOut    atomic.Uint64
	rehandshakeChan chan struct{}
	serverHelloChan chan []byte
	keepAliveChan   chan []byte
	serverAddr      *net.UDPAddr
	conn            *net.UDPConn
	cfg             *config.PeerConfig
	privKey         ed25519.PrivateKey
	pubKey          ed25519.PublicKey
	filter          proto.Filter
	endpointAddr	string
)

type State string

const (
	Handshaking State = "handshaking"
	ServerTimeout State = "ServerHello Timeout"
	Connected State = "Connected"
	Unreachable State = "Network unreachable"
	HandshakeFailed State = "Handshake failed"
)

//If you have an existing tun then pass it as the second variable.
//To use it in the normal way (the lib creates its own tun) pass nil to tun interface
func Init(config config.PeerConfig, tun io.ReadWriteCloser) error {
	rehandshakeChan = make(chan struct{}, 1)
	serverHelloChan = make(chan []byte, 1)
	keepAliveChan = make(chan []byte, 1)
	cfg = &config

	if config.Endpoint == "" {
		return fmt.Errorf("init: missing endpoint")
	}

	if tun == nil {
		if err := initTUN(config); err != nil {
			return err
		}
	} else {
		iface = tun
	}

	var err error
	privKey, err = crypto.ParsePrivateKey(config.PrivateKey)
	if err != nil {
		return fmt.Errorf("could not import private key: %w", err)
	}

	pubKey, err = crypto.ParsePublicKey(config.PublicKey)
	if err != nil {
		return fmt.Errorf("could not import public key: %w", err)
	}

	serverAddr, err = net.ResolveUDPAddr("udp", config.Endpoint)
	if err != nil {
		return fmt.Errorf("could not resolve endpoint: %w", err)
	}

	lAddr, _ := net.ResolveUDPAddr("udp", "0.0.0.0:0")
	conn, err = net.ListenUDP("udp", lAddr)
	if err != nil {
		return fmt.Errorf("failed to connect to server: %w", err)
	}

	log.Println("Initiated with peer name: " + config.Name)

	return nil
}

func Run(ctx context.Context, tunelStatus chan <-State) {
	var wg sync.WaitGroup

	wg.Go(func() {
		rehandshakeLoop(ctx, tunelStatus)
		log.Println("1 exited")
	})

	if cfg.Keepalive > 0 {
		wg.Go(func() {
			keepaliveLoop(ctx)
			log.Println("2 exited")
		})
	}

	wg.Go(func() {
		udpReadLoop(ctx)
		log.Println("3 exited")
	})
	wg.Go(func() {
		tunReadLoop(ctx)
		log.Println("4 exited")
	})
	if cfg.FullTunnel {
		wg.Go(func() {
			tunif.EnsureBypassRoute(ctx, endpointAddr, rehandshakeChan)
			log.Println("5 exited")
		})
	}

	wg.Go(func() {
		<-ctx.Done()
		log.Println("Received stop signal. Closing everything")
		if cfg.FullTunnel {
			if err := tunif.ClearFullTunnel(strings.Split(cfg.Endpoint, ":")[0]); err != nil {
				log.Println("Failed to clear full tunnel: " + err.Error())
			}
		}
		if err := conn.Close(); err != nil {
			log.Println("Failed to close conn: " + err.Error())
		}
		if err := iface.Close(); err != nil {
			log.Println("Failed to close tun: " + err.Error())
		}

		close(serverHelloChan)
		close(rehandshakeChan)
		close(keepAliveChan)
		log.Println("6 exited")
	})

	wg.Wait()
}

func initTUN(cfg config.PeerConfig) error {
	var err error
	iface, err = tunif.SetupInterface(cfg.Address)
	if err != nil {
		return fmt.Errorf("could not create tun interface: %w", err)
	}

	waterIface, ok := iface.(*water.Interface)
	if !ok {
		return fmt.Errorf("could not obtain tun interface")
	}

	if err := tunif.SetupRoutes(waterIface.Name(), cfg.Routes); err != nil {
		return fmt.Errorf("could not add routes: %w", err)
	}

	if cfg.FullTunnel {
		endpoint, _, found := strings.Cut(cfg.Endpoint, ":")
		if !found {
			return fmt.Errorf("init: invalid endpoint: should be <address>:<port>")
		}
		endpointAddr = endpoint

		if err := tunif.SetupFullTunnel(endpoint, waterIface.Name()); err != nil {
			_ = tunif.ClearFullTunnel(endpoint)
			return fmt.Errorf("init: failed to setup full tunnel: %w", err)
		}
	}

	return nil
}
