//go:build linux

package udpio

import (
	"net"
	"syscall"

	"golang.org/x/sys/unix"
)

func routePathMTU(conn net.PacketConn, remote net.Addr) (int, bool) {
	if conn == nil || remote == nil {
		return 0, false
	}
	syscallConn, loaded := conn.(syscall.Conn)
	if !loaded {
		return 0, false
	}
	raw, err := syscallConn.SyscallConn()
	if err != nil {
		return 0, false
	}
	ipv6 := remoteIsIPv6(remote)
	var pathMTU int
	var mtuErr error
	controlErr := raw.Control(func(fd uintptr) {
		if ipv6 {
			pathMTU, mtuErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_IPV6, unix.IPV6_MTU)
		} else {
			pathMTU, mtuErr = unix.GetsockoptInt(int(fd), unix.IPPROTO_IP, unix.IP_MTU)
		}
	})
	if controlErr != nil || mtuErr != nil || pathMTU <= 0 {
		return 0, false
	}
	return ClampPathMTU(remote, pathMTU), true
}
