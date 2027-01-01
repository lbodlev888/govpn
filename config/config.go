package config

import "time"

type CipherBackend string

const (
	AES256GCM CipherBackend = "aes256gcm"
	ChaCha20Poly1305 CipherBackend = "chacha20poly1305"
	Blake3 CipherBackend = "blake3"
	Shake256 CipherBackend = "shake256"
)

type PeerConfig struct {
	Name       string   `json:"name"`
	PrivateKey string   `json:"privkey,omitempty"`
	PublicKey  string   `json:"pubkey"`
	Address    string   `json:"address"`
	Endpoint   string   `json:"endpoint,omitempty"`
	FullTunnel bool     `json:"fulltunnel,omitempty"`
	Disabled   bool     `json:"disabled,omitempty"`
	Routes     []string `json:"routes,omitempty"`
	Keepalive  int		`json:"keepalive,omitempty"`
}

type ServerConfig struct {
	PrivateKey string       `json:"privkey"`
	Listen     string       `json:"listen"`
	Address    string       `json:"address"`
	Peers      []PeerConfig `json:"peers"`
}

type Timers struct {
	Rekey time.Duration
	RejectAfter time.Duration //used only on the server
	KeepaliveAckWait time.Duration
	ServerTimeout time.Duration
	PeerPendingTimeout time.Duration
	ClientHelloTimeout time.Duration
}

type Profile struct {
	Backend CipherBackend
	Timers Timers
}

func DefaultProfile() Profile {
	return Profile{
		Backend: AES256GCM,
		Timers: Timers{
			Rekey: 5 * time.Minute,
			RejectAfter: 6 * time.Minute,
			ServerTimeout: 2 * time.Second,
			PeerPendingTimeout: 5 * time.Second,
			KeepaliveAckWait: 5 * time.Second,
			ClientHelloTimeout: 2 * time.Second,
		},
	}
}
