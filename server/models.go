package server

import (
	"net"
	"sync/atomic"
	"time"

	"github.com/lbodlev888/govpn/crypto/symmetric"
	"github.com/lbodlev888/govpn/proto"
)

type peer struct {
	addr             *net.UDPAddr
	virtualIP        net.IP
	disabled         bool
	aeadC2S, aeadS2C symmetric.Cipher
	lastNonceOut     atomic.Uint64
	filter           proto.Filter
	createdAt	     time.Time
}

type pendingSession struct {
	peer      *peer
	name      string
	virtualIP string
}
