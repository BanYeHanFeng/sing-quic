package udpx

import (
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-quic/udpx/faketcp"
	"github.com/sagernet/sing-quic/udpx/handshake"
)

const (
	synTokenSkewMinutes = 2
	synTokenRetention   = (2*synTokenSkewMinutes + 1) * time.Minute
	synGateCapacity     = 65536
)

type synUse struct {
	from  netip.AddrPort
	until time.Time
}

type synGate struct {
	keys atomic.Pointer[[][32]byte]
	mu   sync.Mutex
	used map[uint32]synUse
}

func newSynGate() *synGate {
	return &synGate{used: make(map[uint32]synUse)}
}

func (g *synGate) setCredentials(credentials []handshake.Credential) {
	keys := make([][32]byte, 0, len(credentials))
	for _, credential := range credentials {
		keys = append(keys, credential.SynKey())
	}
	g.keys.Store(&keys)
}

func (g *synGate) admit(isn uint32, from netip.AddrPort, now time.Time) bool {
	keys := g.keys.Load()
	if keys == nil || len(*keys) == 0 {
		return false
	}
	valid := false
	for _, key := range *keys {
		if faketcp.VerifySynToken(key[:], isn, now) {
			valid = true
			break
		}
	}
	if !valid {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if use, seen := g.used[isn]; seen && now.Before(use.until) {
		return use.from == from
	}
	if len(g.used) >= synGateCapacity {
		for key, use := range g.used {
			if !now.Before(use.until) {
				delete(g.used, key)
			}
		}
		if len(g.used) >= synGateCapacity {
			return false
		}
	}
	g.used[isn] = synUse{from: from, until: now.Add(synTokenRetention)}
	return true
}
