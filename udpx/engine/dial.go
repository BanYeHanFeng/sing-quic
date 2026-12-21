package engine

import (
	"context"
	"net"
	"sync"
	"time"

	"github.com/sagernet/sing-quic/udpx/handshake"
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
	result, pending, err := runClientHandshake(ctx, socket, remote, clientHandshake)
	if err != nil {
		return nil, err
	}
	c := newConn(socket, udpio.New(socket), result, remote, config, deps, true, true)
	handler := deps.NewHandler(c)
	if handler == nil {
		rejected := E.New("the handler rejected the connection")
		c.cancel(rejected)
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

func runClientHandshake(ctx context.Context, socket net.PacketConn, remote net.Addr, clientHandshake *handshake.ClientHandshake) (*handshake.Result, [][]byte, error) {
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
		_, err := socket.WriteTo(packet, remote)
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
