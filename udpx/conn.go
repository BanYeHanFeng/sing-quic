package udpx

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/sing-quic/udpx/internal/udpio"
	E "github.com/sagernet/sing/common/exceptions"
)

var ErrIdleTimeout = E.New("udpx: idle timeout")

var ErrProbeTimeout = E.New("udpx: probe timeout")

func IsNormalClose(err error) bool {
	if err == nil || E.IsClosedOrCanceled(err) {
		return true
	}
	return errors.Is(err, net.ErrClosed) ||
		errors.Is(err, ErrIdleTimeout) ||
		errors.Is(err, ErrProbeTimeout) ||
		errors.Is(err, os.ErrDeadlineExceeded) ||
		isPathFailure(err)
}

func closeErrorOf(cause error) error {
	if IsNormalClose(cause) {
		return E.Errors(net.ErrClosed, cause)
	}
	return cause
}

const (
	maxPacketSize = 1452

	maxReceiveSize = 64 * 1024

	helloRetransmitInterval = 250 * time.Millisecond

	defaultHandshakeTimeout = 10 * time.Second

	pathRecoveryDebounce = time.Second
)

type Handler interface {
	OnDatagram(conn *Conn, data []byte)
	OnStream(conn *Conn, stream *Stream)
	OnClose(conn *Conn, cause error)
}

type connPath struct {
	socket net.PacketConn
	io     udpio.Conn
	remote net.Addr
}

type pathState struct {
	mu      sync.Mutex
	current atomic.Pointer[connPath]

	recoverMu   sync.Mutex
	repath      atomic.Bool
	recovered   atomic.Bool
	recoveredAt atomic.Int64
	ownsSocket  bool

	epoch     time.Time
	lastHeard atomic.Int64
}

type Conn struct {
	config    Config
	deps      Dependencies
	logTag    string
	tracer    *tracer
	handler   Handler
	initiator bool
	features  Features

	localID    connectionID
	peerID     connectionID
	keyID      [keyIDLen]byte
	sendCipher packetCipher
	recvCipher packetCipher

	ctx       context.Context
	cancel    context.CancelCauseFunc
	closeOnce sync.Once
	sendWake  chan struct{}
	onClose   func()

	smoothedRTT  atomic.Int64
	sendLimit    atomic.Uint64
	closedByPeer atomic.Bool

	path    pathState
	send    sender
	recv    receiver
	streams streamTable
}

func newConn(socket net.PacketConn, io udpio.Conn, result handshakeResult, peer net.Addr, config Config, deps Dependencies, initiator bool, trace *tracer) *Conn {
	ctx, cancel := context.WithCancelCause(context.Background())
	config = config.withDefaults()
	deps = deps.withDefaults()
	if trace == nil {
		trace = newTracer(deps.Trace, "server", result.peerID, deps.Logger)
	}
	c := &Conn{
		logTag:     hex.EncodeToString(result.localID[:2]),
		config:     config,
		deps:       deps,
		tracer:     trace,
		initiator:  initiator,
		localID:    result.localID,
		peerID:     result.peerID,
		keyID:      result.keyID,
		features:   result.features,
		sendCipher: result.send,
		recvCipher: result.recv,
		ctx:        ctx,
		cancel:     cancel,
		sendWake:   make(chan struct{}, 1),
		path:       pathState{epoch: time.Now()},
		recv: receiver{
			window:    newConnectionReceiveWindow(),
			defragger: newDatagramDefragger(trace),
		},
		streams: streamTable{
			byID: make(map[uint32]*Stream),
			outbound: outboundStreamGate{
				credit:     initialStreams,
				creditWait: make(chan struct{}),
			},
			inbound: inboundStreamGate{
				limit:   initialStreams,
				skipped: make(map[uint32]struct{}),
			},
		},
	}
	c.path.current.Store(&connPath{socket: socket, io: io, remote: peer})
	c.sendLimit.Store(initialConnectionWindow)
	mtu := initialMTU(config.MTU)
	c.send.init(c, mtu)
	role := "server"
	if initiator {
		role = "client"
	}
	c.tracer.record("transport:connection_started", traceConnectionStarted{
		Role:        role,
		LocalID:     c.localID.String(),
		PeerID:      c.peerID.String(),
		Remote:      peer.String(),
		MTU:         mtu,
		Version:     version,
		Features:    uint64(c.features),
		IdleTimeout: traceMillis(config.IdleTimeout),
		KeepAlive:   traceMillis(config.KeepAlivePeriod),
	})
	c.logDebug("connection up local=", c.logTag,
		" client=", initiator, " remote=", peer, " mtu=", mtu, " trace=", trace.path)
	return c
}

func (c *Conn) Trace(name string, data any) {
	c.tracer.record(name, data)
}

func (c *Conn) Tracing() bool {
	return c.tracer.enabled
}

func (c *Conn) heardAt() time.Time {
	return c.path.epoch.Add(time.Duration(c.path.lastHeard.Load()))
}

func (c *Conn) silent(now time.Time) bool {
	return now.Sub(c.heardAt()) >= c.config.IdleTimeout/4
}

func (c *Conn) logDebug(args ...any) {
	c.deps.Logger.Debug(append([]any{"udpx[" + c.logTag + "]: "}, args...)...)
}

func (c *Conn) LocalAddr() net.Addr {
	return c.path.current.Load().socket.LocalAddr()
}

func (c *Conn) RemoteAddr() net.Addr {
	return c.path.current.Load().remote
}

func (c *Conn) Context() context.Context {
	return c.ctx
}

func (c *Conn) KeyID() [keyIDLen]byte {
	return c.keyID
}

func (c *Conn) CloseWithError(err error) error {
	c.close(err, true)
	return nil
}

func (c *Conn) close(cause error, notifyPeer bool) {
	first := false
	c.closeOnce.Do(func() {
		first = true
		if cause == nil {
			cause = net.ErrClosed
		}
		c.cancel(cause)
		c.send.mu.Lock()
		c.send.discard()
		packetNumber := c.send.sendPacket
		c.send.sendPacket++
		c.send.mu.Unlock()
		if notifyPeer {
			c.writeClose(packetNumber, cause)
		}
		c.logDebug("connection closed: ", cause)
		trigger, code := traceCloseOf(cause)
		initiator := "local"
		if c.closedByPeer.Load() {
			initiator = "remote"
		}
		c.tracer.record("transport:connection_closed", traceConnectionClosed{
			Initiator: initiator,
			Trigger:   trigger,
			ErrorCode: int(code),
			Reason:    cause.Error(),
		})
		c.closeStreams(cause)
		if c.path.ownsSocket {
			_ = c.path.current.Load().socket.Close()
		}
		if c.onClose != nil {
			c.onClose()
		}
		c.tracer.close()
	})
	if first && c.handler != nil {
		c.handler.OnClose(c, cause)
	}
}

func (c *Conn) writeClose(packetNumber uint64, cause error) {
	code := closeCodeOf(cause)
	payload := appendCloseFrame(nil, code)
	packet := make([]byte, headerLen+len(payload)+tagLen)
	header{ConnectionID: c.peerID, Type: packetTypeData, PacketNumber: packetNumber}.appendTo(packet[:0])
	copy(packet[headerLen:], payload)
	c.sendCipher.seal(packet, headerLen, packetNumber)
	current := c.path.current.Load()
	c.path.mu.Lock()
	written, err := current.io.WritePackets([]udpio.Packet{{Data: packet, Addr: current.remote}})
	c.path.mu.Unlock()
	c.traceBatch([]traceSent{{
		frames:       []traceFrame{closeFrameTrace(code)},
		packetNumber: packetNumber,
		size:         len(packet),
	}}, written, err)
}

func (c *Conn) closeStreams(cause error) {
	c.streams.mu.Lock()
	streams := make([]*Stream, 0, len(c.streams.byID))
	for _, stream := range c.streams.byID {
		streams = append(streams, stream)
	}
	c.streams.byID = make(map[uint32]*Stream)
	c.streams.mu.Unlock()
	for _, stream := range streams {
		stream.end(cause)
	}
}

func (c *Conn) wake() {
	select {
	case c.sendWake <- struct{}{}:
	default:
	}
}

func Dial(ctx context.Context, socket net.PacketConn, remote net.Addr, credential Credential, config Config, deps Dependencies) (*Conn, error) {
	if deps.NewHandler == nil {
		return nil, E.New("missing NewHandler")
	}
	config = config.withDefaults()
	deps = deps.withDefaults()
	if _, loaded := ctx.Deadline(); !loaded {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultHandshakeTimeout)
		defer cancel()
	}
	handshake, err := newClientHandshake(credential, supportedFeatures)
	if err != nil {
		return nil, err
	}
	trace := newTracer(deps.Trace, "client", handshake.connID, deps.Logger)
	result, err := exchangeHello(ctx, socket, remote, handshake)
	if err != nil {
		trace.record("transport:connection_closed", traceConnectionClosed{
			Initiator: "local",
			Trigger:   "handshake_failed",
			Reason:    err.Error(),
		})
		trace.close()
		return nil, err
	}
	c := newConn(socket, udpio.New(socket), result, remote, config, deps, true, trace)
	c.path.ownsSocket = true
	c.handler = deps.NewHandler(c)
	if c.handler == nil {
		rejected := E.New("the handler rejected the connection")
		c.close(rejected, false)
		return nil, rejected
	}
	go c.sendLoop()
	go c.recvLoop()
	return c, nil
}

func (c *Conn) Repath() {
	if c.deps.NewPath == nil {
		return
	}
	if recoveredAt := c.path.recoveredAt.Load(); recoveredAt != 0 && time.Since(time.Unix(0, recoveredAt)) < pathRecoveryDebounce {
		return
	}
	c.path.repath.Store(true)
	c.wake()
}

func (c *Conn) setPath(socket net.PacketConn, remote net.Addr) error {
	c.path.mu.Lock()
	defer c.path.mu.Unlock()
	previous := c.path.current.Load()
	if c.ctx.Err() != nil {
		return net.ErrClosed
	}
	if socket == nil {
		socket = previous.socket
		if sameHost(previous.remote, remote) {
			c.path.current.Store(&connPath{socket: socket, io: previous.io, remote: remote})
			return nil
		}
	}
	reason := "peer_moved"
	io := previous.io
	if socket != previous.socket {
		reason = "migration"
		io = udpio.New(socket)
	}
	c.send.mu.Lock()
	c.send.resetPath(remote)
	c.send.mu.Unlock()
	c.path.current.Store(&connPath{socket: socket, io: io, remote: remote})
	if reason == "migration" {
		_ = previous.socket.Close()
	}
	c.logDebug(reason, " to ", remote)
	c.tracer.record("recovery:path_changed", tracePathChanged{Remote: remote.String(), Reason: reason})
	c.wake()
	return nil
}

func exchangeHello(ctx context.Context, socket net.PacketConn, remote net.Addr, handshake *clientHandshake) (handshakeResult, error) {
	buffer := make([]byte, maxPacketSize)
	hello := handshake.hello()
	for {
		sentAt := time.Now()
		_, err := socket.WriteTo(hello, remote)
		if err != nil {
			return handshakeResult{}, E.Cause(err, "write hello")
		}
		deadline := sentAt.Add(helloRetransmitInterval)
		if contextDeadline, loaded := ctx.Deadline(); loaded && contextDeadline.Before(deadline) {
			deadline = contextDeadline
		}
		err = socket.SetReadDeadline(deadline)
		if err != nil {
			return handshakeResult{}, E.Cause(err, "set read deadline")
		}
		for {
			n, source, readErr := socket.ReadFrom(buffer)
			if readErr != nil {
				select {
				case <-ctx.Done():
					return handshakeResult{}, context.Cause(ctx)
				default:
				}
				if isTimeout(readErr) {
					break
				}
				return handshakeResult{}, E.Cause(readErr, "read hello answer")
			}
			if source.String() != remote.String() {
				continue
			}
			packetHeader, parseErr := parseHeader(buffer[:n])
			if parseErr != nil || packetHeader.Type != packetTypeHandshake {
				continue
			}
			result, handleErr := handshake.handleResponse(buffer[:n], packetHeader)
			if handleErr != nil {
				continue
			}
			err = socket.SetReadDeadline(time.Time{})
			if err != nil {
				return handshakeResult{}, E.Cause(err, "clear read deadline")
			}
			return result, nil
		}
	}
}

func (c *Conn) recvLoop() {
	buffer := make([]byte, maxReceiveSize)
	for {
		current := c.path.current.Load()
		packet, err := current.io.ReadPacket(buffer)
		if err != nil {
			if c.ctx.Err() != nil {
				return
			}
			if isClosed(err) && c.path.current.Load() == current {
				if c.deps.NewPath == nil || !c.recoverFailedPath(current) {
					c.close(net.ErrClosed, false)
					return
				}
			}
			continue
		}
		if c.path.current.Load() != current {
			continue
		}
		packet.ForEach(func(datagram []byte) {
			packetHeader, parseErr := parseHeader(datagram)
			if parseErr == nil {
				_ = c.handlePacket(datagram, packetHeader, packet.Addr)
			}
		})
	}
}

func isTimeout(err error) bool {
	netErr, isNetErr := err.(net.Error)
	return isNetErr && netErr.Timeout()
}

func isClosed(err error) bool {
	return errors.Is(err, net.ErrClosed)
}

func isPathFailure(err error) bool {
	return errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.ENETDOWN) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.EBADF) ||
		errors.Is(err, syscall.ENOTSOCK)
}
