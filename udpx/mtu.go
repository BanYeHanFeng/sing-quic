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

	// mtuProbeFloor 是一次探测至少等多久：探测要一个往返把 PING 送到对端、再把它引起的
	// 确认带回来，固定的 1 秒在低延迟链路上白等，在高延迟链路上又不够用。
	mtuProbeFloor = 250 * time.Millisecond

	// mtuMemoryTTL 是探测结论的有效期：探到最小值的路径在 TTL 内不再向上探测。
	// 记太久会把一次偶然的丢包锁成永久的小包，TTL 到期后重新探测才能跟上网络变化。
	mtuMemoryTTL = 10 * time.Minute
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

// MTUCache 记住每个对端上次探明的 MTU：新会话把它排在探测阶梯最前面，
// 上次一路探到最小值的路径在 TTL 内直接按最小值发包，不再把整条阶梯重走一遍。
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

func (c *MTUCache) load(remote net.Addr) (int, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	memory, loaded := c.values[remoteHost(remote)]
	if !loaded || time.Since(memory.at) > mtuMemoryTTL {
		return 0, false
	}
	return memory.size, true
}

func (c *MTUCache) store(remote net.Addr, mtu int) {
	key := remoteHost(remote)
	c.mu.Lock()
	c.values[key] = mtuMemory{size: mtu, at: time.Now()}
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

// init 决定这条会话的 MTU 怎么起步：remembered 是 TTL 内有效的记忆值。
// 记忆值排到阶梯最前面；上次一路探到最小值的路径不再探测——每次新会话都从最大候选
// 重走一遍阶梯，白等的是每个候选一个探测超时。
func (m *mtuState) init(size, configured int, remote net.Addr, remembered int, rememberedValid bool) {
	m.size = size
	if configured > 0 {
		return
	}
	if rememberedValid && remembered <= mtuMin {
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

func (m *mtuState) next(current int) (int, bool) {
	for _, candidate := range m.candidates {
		if candidate > current {
			return candidate, true
		}
	}
	return 0, false
}

// exhausted 说明阶梯里已经没有更大的候选：探测走到这里，当前大小就是这条路径的结论。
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
