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
	"github.com/lbodlev888/govpn/crypto/symmetric"
	"github.com/lbodlev888/govpn/proto"
	"github.com/lbodlev888/govpn/tunif"
	"github.com/songgao/water"
)

type State string

const (
	buffersize       = 2048
	sessionTimeout   = 5 * time.Minute

	Handshaking State = "handshaking"
	ServerTimeout State = "ServerHello Timeout"
	Connected State = "Connected"
	Unreachable State = "Network unreachable"
	HandshakeFailed State = "Handshake failed"
)

type Client struct {
	iface            io.ReadWriteCloser
	aeadS2C, aeadC2S atomic.Pointer[symmetric.Cipher]
	lastNonceOut     atomic.Uint64
	rehandshakeChan  chan struct{}
	serverHelloChan  chan []byte
	keepAliveChan    chan []byte
	serverAddr       *net.UDPAddr
	conn             *net.UDPConn
	cfg              *config.PeerConfig
	privKey          ed25519.PrivateKey
	pubKey           ed25519.PublicKey
	filter           proto.Filter
	endpointAddr     string
	profile *config.Profile
}

func NewClient(cfg config.PeerConfig, profile config.Profile) (*Client, error) {
	return &Client{
		cfg: &cfg,
		profile: &profile,
	}, nil
}

//If you have an existing tun then pass it as the second variable.
//To use it in the normal way (the lib creates its own tun) pass nil to tun interface
func (c *Client) Init(tun io.ReadWriteCloser) error {
	c.rehandshakeChan = make(chan struct{}, 1)
	c.serverHelloChan = make(chan []byte, 1)
	c.keepAliveChan = make(chan []byte, 1)

	if c.cfg.Endpoint == "" {
		return fmt.Errorf("init: missing endpoint")
	}

	if tun == nil {
		if err := c.initTUN(); err != nil {
			return err
		}
	} else {
		c.iface = tun
	}

	var err error
	c.privKey, err = crypto.ParsePrivateKey(c.cfg.PrivateKey)
	if err != nil {
		return fmt.Errorf("could not import private key: %w", err)
	}

	c.pubKey, err = crypto.ParsePublicKey(c.cfg.PublicKey)
	if err != nil {
		return fmt.Errorf("could not import public key: %w", err)
	}

	c.serverAddr, err = net.ResolveUDPAddr("udp", c.cfg.Endpoint)
	if err != nil {
		return fmt.Errorf("could not resolve endpoint: %w", err)
	}

	lAddr, _ := net.ResolveUDPAddr("udp", "0.0.0.0:0")
	c.conn, err = net.ListenUDP("udp", lAddr)
	if err != nil {
		return fmt.Errorf("failed to connect to server: %w", err)
	}

	log.Println("Initiated with peer name: " + c.cfg.Name)

	return nil
}

func (c *Client) Run(ctx context.Context, tunelStatus chan <-State) {
	var wg sync.WaitGroup

	wg.Go(func() { c.rehandshakeLoop(ctx, tunelStatus) })

	if c.cfg.Keepalive > 0 {
		wg.Go(func() { c.keepaliveLoop(ctx) })
	}

	wg.Go(func() { c.udpReadLoop(ctx) })
	wg.Go(func() { c.tunReadLoop(ctx) })

	if c.cfg.FullTunnel {
		wg.Go(func() { tunif.EnsureBypassRoute(ctx, c.endpointAddr, c.rehandshakeChan) })
	}

	wg.Go(func() {
		<-ctx.Done()
		log.Println("Received stop signal. Closing everything")
		if c.cfg.FullTunnel {
			if err := tunif.ClearFullTunnel(strings.Split(c.cfg.Endpoint, ":")[0]); err != nil {
				log.Println("Failed to clear full tunnel: " + err.Error())
			}
		}
		if err := c.conn.Close(); err != nil {
			log.Println("Failed to close conn: " + err.Error())
		}
		if err := c.iface.Close(); err != nil {
			log.Println("Failed to close tun: " + err.Error())
		}

		close(c.serverHelloChan)
		close(c.rehandshakeChan)
		close(c.keepAliveChan)
	})

	wg.Wait()
}

func (c *Client) initTUN() error {
	var err error
	c.iface, err = tunif.SetupInterface(c.cfg.Address)
	if err != nil {
		return fmt.Errorf("could not create tun interface: %w", err)
	}

	waterIface, ok := c.iface.(*water.Interface)
	if !ok {
		return fmt.Errorf("could not obtain tun interface")
	}

	if err := tunif.SetupRoutes(waterIface.Name(), c.cfg.Routes); err != nil {
		return fmt.Errorf("could not add routes: %w", err)
	}

	if c.cfg.FullTunnel {
		endpoint, _, found := strings.Cut(c.cfg.Endpoint, ":")
		if !found {
			return fmt.Errorf("init: invalid endpoint: should be <address>:<port>")
		}
		c.endpointAddr = endpoint

		if err := tunif.SetupFullTunnel(endpoint, waterIface.Name()); err != nil {
			_ = tunif.ClearFullTunnel(endpoint)
			return fmt.Errorf("init: failed to setup full tunnel: %w", err)
		}
	}

	return nil
}
