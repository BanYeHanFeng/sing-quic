//go:build linux

package faketcp

import "net"

func IgnoreReset(socket net.PacketConn, ignore bool) {
	switch conn := socket.(type) {
	case *Listener:
		conn.ignoreReset.Store(ignore)
	case *clientConn:
		conn.ignoreReset.Store(ignore)
	}
}
