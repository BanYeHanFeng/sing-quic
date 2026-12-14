package udpx

import (
	"net"
	"time"

	"github.com/sagernet/sing/common/logger"
)

const defaultIdleTimeout = 30 * time.Second

type Config struct {
	IdleTimeout time.Duration

	KeepAlivePeriod time.Duration

	MTU int
}

func (c Config) withDefaults() Config {
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = defaultIdleTimeout
	}
	return c
}

type Dependencies struct {
	Logger logger.Logger

	Trace TraceOptions

	MTUCache *MTUCache

	NewPath func() (net.PacketConn, net.Addr, error)

	NewHandler func(conn *Conn) Handler
}

func (d Dependencies) withDefaults() Dependencies {
	if d.Logger == nil {
		d.Logger = logger.NOP()
	}
	return d
}
