package udpx

import (
	"net"
	"time"

	"github.com/sagernet/sing-quic/udpx/engine"
	"github.com/sagernet/sing/common/logger"
)

type FakeTCPOptions struct {
	SourcePortMin uint16
	SourcePortMax uint16
	WrapSocket    func(net.PacketConn) (net.PacketConn, error)
}

type TransportOptions struct {
	Logger      logger.Logger
	IdleTimeout time.Duration
	Heartbeat   time.Duration
	MTU         int
	Trace       TraceOptions
	FakeTCP     *FakeTCPOptions
}

func (o TransportOptions) engineConfig() engine.Config {
	return engine.Config{
		IdleTimeout:     o.IdleTimeout,
		KeepAlivePeriod: o.Heartbeat,
		MTU:             o.MTU,
	}
}

func (o TransportOptions) engineDependencies() engine.Dependencies {
	return engine.Dependencies{
		Logger:   o.Logger,
		Trace:    o.Trace,
		MTUCache: engine.NewMTUCache(),
	}
}
