package engine

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-quic/udpx/handshake"
	"github.com/sagernet/sing-quic/udpx/internal/trace"
	"github.com/sagernet/sing-quic/udpx/udpio"
	E "github.com/sagernet/sing/common/exceptions"
)

const handshakeBufferSize = 4096

func Dial(ctx context.Context, socket net.PacketConn, remote net.Addr, credential handshake.Credential, config Config, deps Dependencies) (*Conn, error) {
	if socket == nil {
		return nil, E.New("missing socket")
	}
	if remote == nil {
		return nil, E.New("missing remote address")
	}
	if deps.NewHandler == nil {
		return nil, E.New("missing NewHandler")
	}
	config = config.withDefaults()
	deps = deps.withDefaults()
	clientHandshake, err := handshake.NewClientHandshake(handshake.ClientOptions{
		Credential: credential,
		Features:   handshake.SupportedFeatures(),
	})
	if err != nil {
		return nil, err
	}
	defer clientHandshake.Close()
	tracer := trace.New(deps.Trace, "client", cidHex(clientHandshake.LocalID()), deps.Logger)
	detachTracer := func() {}
	if tracer != nil {
		detachTracer = attachConnectionTracer(socket, remote, true, tracer)
	}
	if tracer != nil {
		tracer.Record("udpx:handshake_started", trace.HandshakeEvent{
			Remote:  remote.String(),
			LocalID: cidHex(clientHandshake.LocalID()),
		})
	}
	result, pending, err := runClientHandshake(ctx, socket, remote, clientHandshake, tracer)
	if err != nil {
		if tracer != nil {
			tracer.Record("udpx:handshake_failed", trace.HandshakeFailed{Remote: remote.String(), Reason: err.Error()})
		}
		detachTracer()
		tracer.Close()
		return nil, err
	}
	c := newConn(socket, udpio.New(socket), result, remote, config, deps, true, true, tracer)
	handler := deps.NewHandler(c)
	if handler == nil {
		rejected := E.New("the handler rejected the connection")
		if tracer != nil {
			tracer.Record("udpx:handshake_failed", trace.HandshakeFailed{Remote: remote.String(), Reason: rejected.Error()})
		}
		c.cancel(rejected)
		if c.detachTracer != nil {
			c.detachTracer()
			c.detachTracer = nil
		}
		tracer.Close()
		_ = socket.Close()
		return nil, rejected
	}
	c.handler = handler
	path := c.path.Load()
	batch := acquireInboundBatch()
	for _, packet := range pending {
		c.decodeInbound(batch, path, packet, remote, c.clock.Now())
	}
	if len(batch.packets) > 0 {
		c.deliverInboundBatch(batch)
	} else {
		releaseInboundBatch(batch)
	}
	c.start()
	return c, nil
}

func runClientHandshake(ctx context.Context, socket net.PacketConn, remote net.Addr, clientHandshake *handshake.ClientHandshake, tracer *trace.Recorder) (*handshake.Result, [][]byte, error) {
	if err := socket.SetReadDeadline(time.Time{}); err != nil {
		return nil, nil, E.Cause(err, "clear handshake read deadline")
	}
	recv := make(chan []byte, 8)
	stop := make(chan struct{})
	readerDone := make(chan struct{})
	var readErr error
	var lateMu sync.Mutex
	var late [][]byte
	keepLate := func(packet []byte) {
		lateMu.Lock()
		late = append(late, packet)
		lateMu.Unlock()
	}
	go func() {
		defer close(readerDone)
		defer close(recv)
		buffer := make([]byte, handshakeBufferSize)
		for {
			select {
			case <-stop:
				return
			default:
			}
			n, source, err := socket.ReadFrom(buffer)
			if err != nil {
				select {
				case <-stop:
					return
				default:
				}
				if isTimeout(err) {
					continue
				}
				readErr = err
				return
			}
			if !sameAddr(source, remote) {
				continue
			}
			if tracer != nil {
				tracer.Record("udpx:handshake_packet", trace.HandshakePacket{Direction: "received", Length: n})
			}
			packet := make([]byte, n)
			copy(packet, buffer[:n])
			select {
			case recv <- packet:
			case <-stop:
				keepLate(packet)
				return
			}
		}
	}()
	result, runErr := clientHandshake.Run(ctx, func(packet []byte) error {
		if tracer != nil {
			tracer.Record("udpx:handshake_packet", trace.HandshakePacket{Direction: "sent", Length: len(packet)})
		}
		_, err := socket.WriteTo(packet, remote)
		if err != nil && tracer != nil {
			tracer.Record("udpx:failure", trace.FailureEvent{Operation: "handshake_send", Target: remote.String(), Reason: err.Error()})
		}
		return err
	}, recv)
	close(stop)
	_ = socket.SetReadDeadline(time.Now())
	<-readerDone
	var pending [][]byte
	for packet := range recv {
		pending = append(pending, packet)
	}
	lateMu.Lock()
	pending = append(pending, late...)
	lateMu.Unlock()
	if clearErr := socket.SetReadDeadline(time.Time{}); clearErr != nil && runErr == nil {
		return nil, pending, E.Cause(clearErr, "clear handshake read deadline")
	}
	if runErr != nil {
		if readErr != nil {
			return nil, pending, E.Cause(readErr, "read handshake response")
		}
		return nil, pending, runErr
	}
	return result, pending, nil
}
