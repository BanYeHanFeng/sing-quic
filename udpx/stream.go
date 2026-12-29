package udpx

import (
	"net"
	"time"

	"github.com/sagernet/sing-quic/udpx/engine"
	M "github.com/sagernet/sing/common/metadata"
)

type streamConn struct {
	stream      *engine.Stream
	destination M.Socksaddr
}

func (c *streamConn) Read(p []byte) (n int, err error) {
	n, err = c.stream.Read(p)
	return n, normalizeCloseError(err)
}

func (c *streamConn) Write(p []byte) (n int, err error) {
	n, err = c.stream.Write(p)
	return n, normalizeCloseError(err)
}

func (c *streamConn) CloseWrite() error {
	return c.stream.CloseWrite()
}

func (c *streamConn) Close() error {
	return c.stream.Close()
}

func (c *streamConn) LocalAddr() net.Addr {
	return c.destination
}

func (c *streamConn) RemoteAddr() net.Addr {
	return c.stream.RemoteAddr()
}

func (c *streamConn) SetDeadline(deadline time.Time) error {
	return c.stream.SetDeadline(deadline)
}

func (c *streamConn) SetReadDeadline(deadline time.Time) error {
	return c.stream.SetReadDeadline(deadline)
}

func (c *streamConn) SetWriteDeadline(deadline time.Time) error {
	return c.stream.SetWriteDeadline(deadline)
}

var (
	_ net.Conn = (*streamConn)(nil)
	_ interface {
		CloseWrite() error
	} = (*streamConn)(nil)
)
