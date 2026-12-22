//go:build !linux

package faketcp

import (
	"context"
	"net"
)

const Supported = false

func Dial(context.Context, ClientOptions) (net.PacketConn, error) {
	return nil, ErrUnsupported
}

func Listen(ListenOptions) (net.PacketConn, error) {
	return nil, ErrUnsupported
}

func RouteFromConn(net.Conn) (Route, error) {
	return Route{}, ErrUnsupported
}

func DefaultSourcePortRange() (uint16, uint16) {
	return 40000, 40999
}

func IgnoreReset(net.PacketConn, bool) {}

func Establish(net.PacketConn) error {
	return ErrUnsupported
}
