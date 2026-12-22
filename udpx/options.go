package udpx

import (
	"net"
	"time"

	"github.com/sagernet/sing-quic/udpx/engine"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

type TransportKind uint8

const (
	TransportUDP TransportKind = iota
	TransportFakeTCP
)

func (k TransportKind) String() string {
	if k == TransportFakeTCP {
		return "fake_tcp"
	}
	return "udp"
}

func ParseTransportKind(value string) (TransportKind, error) {
	switch value {
	case "", "udp":
		return TransportUDP, nil
	case "fake_tcp":
		return TransportFakeTCP, nil
	default:
		return 0, E.New("unknown transport ", value)
	}
}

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
