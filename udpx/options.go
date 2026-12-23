package udpx

import (
	"time"

	"github.com/sagernet/sing-quic/udpx/engine"
	"github.com/sagernet/sing/common/logger"
)

type TransportOptions struct {
	Logger      logger.Logger
	IdleTimeout time.Duration
	Heartbeat   time.Duration
	MTU         int
	Trace       TraceOptions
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
