package udpx

import (
	"time"

	"github.com/sagernet/sing-quic/udpx/engine"
	"github.com/sagernet/sing/common/logger"
)

type PathProbeOptions = engine.PathProbeConfig

type FECConfig = engine.FECConfig

type TransportOptions struct {
	Logger      logger.Logger
	IdleTimeout time.Duration
	Heartbeat   time.Duration
	MTU         int
	Trace       TraceOptions
	PathProbe   PathProbeOptions
	FEC         FECConfig
}

func (o TransportOptions) engineConfig() engine.Config {
	return engine.Config{
		IdleTimeout:     o.IdleTimeout,
		KeepAlivePeriod: o.Heartbeat,
		MTU:             o.MTU,
		PathProbe:       o.PathProbe,
		FEC:             o.FEC,
	}
}

func (o TransportOptions) engineDependencies() engine.Dependencies {
	return engine.Dependencies{
		Logger:   o.Logger,
		Trace:    o.Trace,
		MTUCache: engine.NewMTUCache(),
	}
}
