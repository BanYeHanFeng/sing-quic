package udpio

import (
	"net"
	"net/netip"
)

const (
	StandardPathMTU = 1500
	minIPv4PathMTU  = 576
	minIPv6PathMTU  = 1280
	ipv4HeaderLen   = 20
	ipv6HeaderLen   = 40
	UDPHeaderLen    = 8
	TCPHeaderLen    = 20
)

type PayloadLimiter interface {
	MaxPayload(remote net.Addr) int
}

func ClampPathMTUForAddr(addr netip.Addr, pathMTU int) int {
	minMTU := minIPv4PathMTU
	if !addr.Unmap().Is4() {
		minMTU = minIPv6PathMTU
	}
	if pathMTU < minMTU || pathMTU > StandardPathMTU {
		return StandardPathMTU
	}
	return pathMTU
}

func ClampPathMTU(remote net.Addr, pathMTU int) int {
	if remote == nil {
		return StandardPathMTU
	}
	if addrPort, err := netip.ParseAddrPort(remote.String()); err == nil {
		return ClampPathMTUForAddr(addrPort.Addr(), pathMTU)
	}
	minMTU := minIPv4PathMTU
	if remoteIsIPv6(remote) {
		minMTU = minIPv6PathMTU
	}
	if pathMTU < minMTU || pathMTU > StandardPathMTU {
		return StandardPathMTU
	}
	return pathMTU
}

func PathMTUPayloadLimit(remote net.Addr, pathMTU, transportHeaderLen int) int {
	pathMTU = ClampPathMTU(remote, pathMTU)
	headerLen := ipv4HeaderLen
	if remoteIsIPv6(remote) {
		headerLen = ipv6HeaderLen
	}
	limit := pathMTU - headerLen - transportHeaderLen
	if limit < 0 {
		return 0
	}
	return limit
}

func DefaultPayloadLimit(remote net.Addr) int {
	return PathMTUPayloadLimit(remote, StandardPathMTU, UDPHeaderLen)
}

func PayloadLimit(conn Conn, remote net.Addr) int {
	if limiter, loaded := conn.(PayloadLimiter); loaded {
		if limit := limiter.MaxPayload(remote); limit > 0 {
			return limit
		}
	}
	return DefaultPayloadLimit(remote)
}

func maxPayloadOf(conn net.PacketConn, remote net.Addr) int {
	for range 8 {
		if conn == nil {
			break
		}
		if limiter, loaded := conn.(PayloadLimiter); loaded {
			if limit := limiter.MaxPayload(remote); limit > 0 {
				return limit
			}
		}
		provider, loaded := conn.(interface{ Upstream() any })
		if !loaded {
			break
		}
		next, loaded := provider.Upstream().(net.PacketConn)
		if !loaded {
			break
		}
		conn = next
	}
	if pathMTU, loaded := routePathMTU(conn, remote); loaded {
		return PathMTUPayloadLimit(remote, pathMTU, UDPHeaderLen)
	}
	return DefaultPayloadLimit(remote)
}

func remoteIsIPv6(remote net.Addr) bool {
	if remote == nil {
		return false
	}
	if addr, loaded := remote.(*net.UDPAddr); loaded {
		if addr == nil {
			return false
		}
		return addr.IP.To4() == nil && addr.IP.To16() != nil
	}
	addrPort, err := netip.ParseAddrPort(remote.String())
	if err != nil {
		return false
	}
	return addrPort.Addr().Is6()
}
