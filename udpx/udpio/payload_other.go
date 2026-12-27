//go:build !linux

package udpio

import "net"

func routePathMTU(net.PacketConn, net.Addr) (int, bool) {
	return 0, false
}
