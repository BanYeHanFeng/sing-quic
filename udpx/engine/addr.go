package engine

import (
	"net"
	"net/netip"
)

func addrPortOf(addr net.Addr) (netip.AddrPort, bool) {
	if addr == nil {
		return netip.AddrPort{}, false
	}
	switch value := addr.(type) {
	case *net.UDPAddr:
		if value == nil {
			return netip.AddrPort{}, false
		}
		ip, ok := netip.AddrFromSlice(value.IP)
		if !ok {
			return netip.AddrPort{}, false
		}
		ip = ip.Unmap()
		if ip.Is6() {
			ip = ip.WithZone(value.Zone)
		}
		return netip.AddrPortFrom(ip, uint16(value.Port)), true
	case *net.TCPAddr:
		if value == nil {
			return netip.AddrPort{}, false
		}
		ip, ok := netip.AddrFromSlice(value.IP)
		if !ok {
			return netip.AddrPort{}, false
		}
		ip = ip.Unmap()
		if ip.Is6() {
			ip = ip.WithZone(value.Zone)
		}
		return netip.AddrPortFrom(ip, uint16(value.Port)), true
	default:
		parsed, err := netip.ParseAddrPort(addr.String())
		if err != nil {
			return netip.AddrPort{}, false
		}
		parsed = netip.AddrPortFrom(parsed.Addr().Unmap(), parsed.Port())
		return parsed, true
	}
}

func sameAddr(a, b net.Addr) bool {
	if a == nil || b == nil {
		return a == b
	}
	addrA, okA := addrPortOf(a)
	addrB, okB := addrPortOf(b)
	if okA && okB {
		return addrA == addrB
	}
	return a.String() == b.String()
}

func sameHost(a, b net.Addr) bool {
	if a == nil || b == nil {
		return a == b
	}
	addrA, okA := addrPortOf(a)
	addrB, okB := addrPortOf(b)
	if okA && okB {
		return addrA.Addr() == addrB.Addr()
	}
	return a.String() == b.String()
}

func hostKey(remote net.Addr) string {
	if addr, ok := addrPortOf(remote); ok {
		return addr.Addr().String()
	}
	return remote.String()
}

func remoteIsIPv6(remote net.Addr) bool {
	addr, ok := addrPortOf(remote)
	if !ok {
		return false
	}
	return addr.Addr().Is6()
}
