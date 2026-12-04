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

	mtuProbeTimeout = time.Second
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

// MTUCache 记住每个对端上次确证可用的 MTU：新会话把它排在探测阶梯最前面，
// 一次往返就能按它发数据，而不是每个会话都从 1452 起跳、白等一个探测超时。
type MTUCache struct {
	mu     sync.Mutex
	values map[string]int
}

func NewMTUCache() *MTUCache {
	return &MTUCache{values: make(map[string]int)}
}

// remoteHost 只保留地址里的 IP：MTU 与路径状态都是路径属性，和端口、连接无关。
func remoteHost(remote net.Addr) string {
	udpAddr, isUDPAddr := remote.(*net.UDPAddr)
	if isUDPAddr && udpAddr.IP != nil {
		return udpAddr.IP.String()
	}
	return remote.String()
}

// sameHost 判断两个对端是否在同一条路径上：端口变化（NAT 重绑）不换路径。
func sameHost(a, b net.Addr) bool {
	addrA, isUDPA := a.(*net.UDPAddr)
	addrB, isUDPB := b.(*net.UDPAddr)
	if isUDPA && isUDPB {
		return addrA.IP.Equal(addrB.IP)
	}
	return a.String() == b.String()
}

// sameAddr 判断两个对端地址是否完全相同，包括端口。
func sameAddr(a, b net.Addr) bool {
	addrA, isUDPA := a.(*net.UDPAddr)
	addrB, isUDPB := b.(*net.UDPAddr)
	if isUDPA && isUDPB {
		return addrA.Port == addrB.Port && addrA.Zone == addrB.Zone && addrA.IP.Equal(addrB.IP)
	}
	return a.String() == b.String()
}

func (c *MTUCache) load(remote net.Addr) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.values[remoteHost(remote)]
}

func (c *MTUCache) store(remote net.Addr, mtu int) {
	if mtu <= mtuMin {
		return
	}
	key := remoteHost(remote)
	c.mu.Lock()
	c.values[key] = mtu
	c.mu.Unlock()
}

func initialMTU(configured int) int {
	if configured <= 0 {
		return mtuMin
	}
	return max(mtuMin, min(configured, maxPacketSize))
}

// mtuState 的字段只在 sendMu 下访问。
type mtuState struct {
	size       int
	candidates []int

	active    bool
	packet    uint64
	candidate int
	deadline  time.Time
}

func (m *mtuState) init(size, configured int, remote net.Addr, remembered int) {
	m.size = size
	if configured > 0 {
		return
	}
	m.candidates = mtuCandidatesFor(remote)
	if !slices.Contains(m.candidates, remembered) {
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

func (m *mtuState) next(current int) (int, bool) {
	for _, candidate := range m.candidates {
		if candidate > current {
			return candidate, true
		}
	}
	return 0, false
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

func (m *mtuState) start(candidate int, packetNumber uint64, now time.Time) {
	m.active = true
	m.candidate = candidate
	m.packet = packetNumber
	m.deadline = now.Add(mtuProbeTimeout)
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
