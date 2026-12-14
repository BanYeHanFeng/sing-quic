package quicx

import (
	"time"

	"github.com/sagernet/sing-quic/udpx"
	"github.com/sagernet/sing/common/logger"
)

type TransportOptions struct {
	Logger      logger.Logger
	IdleTimeout time.Duration
	Heartbeat   time.Duration
	MTU         int
	Trace       TraceOptions
}

func (o TransportOptions) udpxConfig() udpx.Config {
	return udpx.Config{
		IdleTimeout:     o.IdleTimeout,
		KeepAlivePeriod: o.Heartbeat,
		MTU:             o.MTU,
	}
}

func (o TransportOptions) udpxDependencies() udpx.Dependencies {
	return udpx.Dependencies{
		Logger:   o.Logger,
		Trace:    o.Trace,
		MTUCache: udpx.NewMTUCache(),
	}
}
