package udpx

import (
	"net"
	"slices"
	"sync"
	"time"
)

const (
	mtuIPv4 = 1452
	mtuIPv6 = 1232

	mtuMin = 1200

	mtuProbeFloor = 250 * time.Millisecond

	mtuMemoryTTL = 10 * time.Minute

	mtuCacheLimit = 1024
)

var (
	mtuCandidatesIPv4 = []int{mtuIPv4, 1352, 1232, mtuMin}
	mtuCandidatesIPv6 = []int{mtuIPv6, mtuMin}
)

func mtuCandidatesFor(remote net.Addr) []int {
	if udpAddr, isUDPAddr := remote.(*net.UDPAddr); isUDPAddr && udpAddr.IP.To4() == nil {
		return slices.Clone(mtuCandidatesIPv6)
	}
	return slices.Clone(mtuCandidatesIPv4)
}

type MTUCache struct {
	mu     sync.Mutex
	values map[string]mtuMemory
}

type mtuMemory struct {
	size int
	at   time.Time
}

func NewMTUCache() *MTUCache {
	return &MTUCache{values: make(map[string]mtuMemory)}
}

func remoteHost(remote net.Addr) string {
	udpAddr, isUDPAddr := remote.(*net.UDPAddr)
	if isUDPAddr && udpAddr.IP != nil {
		return udpAddr.IP.String()
	}
	return remote.String()
}

func sameHost(a, b net.Addr) bool {
	addrA, isUDPA := a.(*net.UDPAddr)
	addrB, isUDPB := b.(*net.UDPAddr)
	if isUDPA && isUDPB {
		return addrA.IP.Equal(addrB.IP)
	}
	return a.String() == b.String()
}

func sameAddr(a, b net.Addr) bool {
	addrA, isUDPA := a.(*net.UDPAddr)
	addrB, isUDPB := b.(*net.UDPAddr)
	if isUDPA && isUDPB {
		return addrA.Port == addrB.Port && addrA.Zone == addrB.Zone && addrA.IP.Equal(addrB.IP)
	}
	return a.String() == b.String()
}

func (c *MTUCache) load(remote net.Addr) (int, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	key := remoteHost(remote)
	memory, loaded := c.values[key]
	if !loaded {
		return 0, false
	}
	if time.Since(memory.at) > mtuMemoryTTL {
		delete(c.values, key)
		return 0, false
	}
	return memory.size, true
}

func (c *MTUCache) store(remote net.Addr, mtu int) {
	key := remoteHost(remote)
	c.mu.Lock()
	if _, loaded := c.values[key]; !loaded && len(c.values) >= mtuCacheLimit {
		c.evict()
	}
	c.values[key] = mtuMemory{size: mtu, at: time.Now()}
	c.mu.Unlock()
}

func (c *MTUCache) evict() {
	var oldestKey string
	var oldestAt time.Time
	for key, memory := range c.values {
		if time.Since(memory.at) > mtuMemoryTTL {
			delete(c.values, key)
			continue
		}
		if oldestKey == "" || memory.at.Before(oldestAt) {
			oldestKey, oldestAt = key, memory.at
		}
	}
	if len(c.values) >= mtuCacheLimit {
		delete(c.values, oldestKey)
	}
}

func initialMTU(configured int) int {
	if configured <= 0 {
		return mtuMin
	}
	return max(mtuMin, min(configured, maxPacketSize))
}

type mtuState struct {
	size       int
	candidates []int

	active    bool
	packet    uint64
	candidate int
	deadline  time.Time
}

func (m *mtuState) init(size, configured int, remote net.Addr, remembered int, rememberedValid bool) {
	m.size = size
	if configured > 0 {
		return
	}
	m.candidates = mtuCandidatesFor(remote)
	if !rememberedValid || !slices.Contains(m.candidates, remembered) {
		return
	}
	ordered := make([]int, 0, len(m.candidates))
	ordered = append(ordered, remembered)
	for _, candidate := range m.candidates {
		if candidate != remembered {
			ordered = append(ordered, candidate)
		}
	}
	m.candidates = ordered
}

func (m *mtuState) inherit(previous mtuState, configured int, remote net.Addr) {
	m.size = initialMTU(configured)
	if configured > 0 {
		return
	}
	m.size = max(m.size, previous.size)
	m.candidates = mtuCandidatesFor(remote)
}

func (m *mtuState) next(current int) (int, bool) {
	for _, candidate := range m.candidates {
		if candidate > current {
			return candidate, true
		}
	}
	return 0, false
}

func (m *mtuState) exhausted() bool {
	_, loaded := m.next(m.size)
	return !loaded
}

func (m *mtuState) nextBelow(current int) (int, bool) {
	next := 0
	for _, candidate := range m.candidates {
		if candidate < current && candidate > next {
			next = candidate
		}
	}
	if next == 0 {
		return 0, false
	}
	m.dropFrom(next)
	return next, true
}

func (m *mtuState) start(candidate int, packetNumber uint64, now time.Time, timeout time.Duration) {
	m.active = true
	m.candidate = candidate
	m.packet = packetNumber
	m.deadline = now.Add(timeout)
}

func (m *mtuState) confirm() {
	m.dropValue(m.candidate)
}

func (m *mtuState) dropCandidate() {
	m.dropValue(m.candidate)
}

func (m *mtuState) dropValue(value int) {
	kept := m.candidates[:0]
	for _, candidate := range m.candidates {
		if candidate == value {
			continue
		}
		kept = append(kept, candidate)
	}
	m.candidates = kept
	m.active = false
}

func (m *mtuState) dropFrom(value int) {
	kept := m.candidates[:0]
	for _, candidate := range m.candidates {
		if candidate >= value {
			continue
		}
		kept = append(kept, candidate)
	}
	m.candidates = kept
}
