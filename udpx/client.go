package udpx

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/sing-quic/udpx/engine"
	"github.com/sagernet/sing-quic/udpx/faketcp"
	"github.com/sagernet/sing-quic/udpx/handshake"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sync/singleflight"
)

var errSessionSuperseded = E.New("session superseded by network change")

type ClientOptions struct {
	Context       context.Context
	Dialer        N.Dialer
	ServerAddress M.Socksaddr
	Password      string
	TransportOptions
}

type Client struct {
	ctx        context.Context
	dialer     N.Dialer
	serverAddr M.Socksaddr
	credential handshake.Credential
	synKey     [32]byte
	config     engine.Config
	deps       engine.Dependencies
	logger     logger.Logger
	fakeTCP    *FakeTCPOptions
	access     sync.Mutex
	session    *session
	generation uint64
	closed     bool
	dialGroup  singleflight.Group
}

func NewClient(options ClientOptions) (*Client, error) {
	if options.Context == nil {
		options.Context = context.Background()
	}
	if options.Logger == nil {
		options.Logger = logger.NOP()
	}
	if options.Dialer == nil {
		return nil, E.New("missing dialer")
	}
	if !options.ServerAddress.IsValid() {
		return nil, E.New("missing server address")
	}
	if options.Password == "" {
		return nil, E.New("missing password")
	}
	credential := handshake.NewCredential(options.Password)
	return &Client{
		ctx:        options.Context,
		dialer:     options.Dialer,
		serverAddr: options.ServerAddress,
		credential: credential,
		synKey:     credential.SynKey(),
		config:     options.engineConfig(),
		deps:       options.engineDependencies(),
		logger:     options.Logger,
		fakeTCP:    options.FakeTCP,
	}, nil
}

func (c *Client) getSession(ctx context.Context) (*session, error) {
	for {
		c.access.Lock()
		if c.closed {
			c.access.Unlock()
			return nil, os.ErrClosed
		}
		current := c.session
		generation := c.generation
		c.access.Unlock()
		if current != nil && current.live() {
			return current, nil
		}
		result := c.dialGroup.DoChan(strconv.FormatUint(generation, 10), func() (any, error) {
			return c.dialSession(generation)
		})
		select {
		case outcome := <-result:
			if outcome.Err != nil {
				if errors.Is(outcome.Err, errSessionSuperseded) {
					continue
				}
				return nil, outcome.Err
			}
			return outcome.Val.(*session), nil
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		case <-c.ctx.Done():
			return nil, context.Cause(c.ctx)
		}
	}
}

func (c *Client) dialTransport() (net.PacketConn, net.Addr, error) {
	if c.fakeTCP == nil {
		udpConn, err := c.dialer.DialContext(c.ctx, "udp", c.serverAddr)
		if err != nil {
			return nil, nil, err
		}
		return bindPacketConn(udpConn), udpConn.RemoteAddr(), nil
	}
	routeConn, err := c.dialer.DialContext(c.ctx, "udp", c.serverAddr)
	if err != nil {
		return nil, nil, err
	}
	route, routeErr := faketcp.RouteFromConn(routeConn)
	_ = routeConn.Close()
	if routeErr != nil {
		return nil, nil, E.Cause(routeErr, "resolve fake TCP route")
	}
	packetConn, err := faketcp.Dial(c.ctx, faketcp.ClientOptions{
		Server:        route.Server,
		Local:         route.Local.Addr(),
		BindInterface: route.BindInterface,
		RoutingMark:   route.RoutingMark,
		SourcePortMin: c.fakeTCP.SourcePortMin,
		SourcePortMax: c.fakeTCP.SourcePortMax,
		PathMTU:       route.PathMTU,
		SynKey:        c.synKey[:],
		Logger:        c.logger,
	})
	if err != nil {
		return nil, nil, err
	}
	if c.fakeTCP.WrapSocket != nil {
		wrapped, wrapErr := c.fakeTCP.WrapSocket(packetConn)
		if wrapErr != nil {
			_ = packetConn.Close()
			return nil, nil, wrapErr
		}
		packetConn = wrapped
	}
	remote := &net.UDPAddr{
		IP:   route.Server.Addr().AsSlice(),
		Port: int(route.Server.Port()),
	}
	return packetConn, remote, nil
}

func (c *Client) transportName() string {
	if c.fakeTCP != nil {
		return "faketcp"
	}
	return "udp"
}

func (c *Client) dialSession(generation uint64) (*session, error) {
	dialStart := time.Now()
	udpConn, remote, err := c.dialTransport()
	if err != nil {
		c.logger.Error("udpx dial failed: stage=dial transport=", c.transportName(), " server=", c.serverAddr, " elapsed=", dialElapsed(dialStart), " error=", err)
		return nil, err
	}
	deps := c.deps
	var current *session
	deps.NewHandler = func(conn *engine.Conn) engine.Handler {
		current = newSession(conn, c.logger, func() string { return "to " + c.serverAddr.String() }, c.forgetSession, nil)
		return current
	}
	deps.NewPath = c.newPath
	_, err = engine.Dial(c.ctx, udpConn, remote, c.credential, c.config, deps)
	if err != nil {
		_ = udpConn.Close()
		c.logger.Error("udpx dial failed: stage=handshake transport=", c.transportName(), " server=", c.serverAddr, " remote=", remote, " elapsed=", dialElapsed(dialStart), " error=", err)
		return nil, E.Cause(err, "open session")
	}
	c.logger.Debug("udpx dial: stage=handshake transport=", c.transportName(), " server=", c.serverAddr, " remote=", remote, " elapsed=", dialElapsed(dialStart))
	c.access.Lock()
	closed := c.closed
	stale := closed || c.generation != generation
	if !stale {
		c.session = current
	}
	c.access.Unlock()
	if stale {
		if closed {
			current.closeWithError(os.ErrClosed)
			return nil, os.ErrClosed
		}
		current.closeWithError(net.ErrClosed)
		return nil, errSessionSuperseded
	}
	return current, nil
}

func (c *Client) forgetSession(current *session) {
	c.access.Lock()
	if c.session == current {
		c.session = nil
	}
	generation := c.generation
	closed := c.closed
	c.access.Unlock()
	if closed || !errors.Is(current.closeCause(), engine.ErrSessionReset) {
		return
	}
	// The server does not know this session anymore: hand a fresh one to the
	// next request instead of making it wait for a handshake.
	go c.prewarmSession(generation)
}

func (c *Client) prewarmSession(generation uint64) {
	outcome := c.dialGroup.DoChan(strconv.FormatUint(generation, 10), func() (any, error) {
		return c.dialSession(generation)
	})
	select {
	case <-outcome:
	case <-c.ctx.Done():
	}
}

func dialElapsed(start time.Time) time.Duration {
	return time.Since(start).Round(time.Millisecond)
}

func (c *Client) DialConn(ctx context.Context, destination M.Socksaddr) (net.Conn, error) {
	current, err := c.getSession(ctx)
	if err != nil {
		return nil, err
	}
	stream, err := current.conn.OpenStream(ctx)
	if err != nil {
		return nil, E.Cause(err, "open stream")
	}
	err = writeRequest(stream, destination)
	if err != nil {
		_ = stream.Close()
		return nil, err
	}
	return &streamConn{stream: stream, destination: destination}, nil
}

func writeRequest(stream *engine.Stream, destination M.Socksaddr) error {
	request := buf.NewSize(1 + addressSerializer.AddrPortLen(destination))
	defer request.Release()
	err := writeStreamRequest(request, destination)
	if err != nil {
		return err
	}
	_, err = stream.Write(request.Bytes())
	if err != nil {
		return E.Cause(err, "write request")
	}
	return nil
}

func (c *Client) ListenPacket(ctx context.Context) (net.PacketConn, error) {
	current, err := c.getSession(ctx)
	if err != nil {
		return nil, err
	}
	return current.openChannel(c.ctx)
}

func (c *Client) Reset() {
	c.access.Lock()
	c.generation++
	current := c.session
	c.access.Unlock()
	if current == nil {
		return
	}
	c.logger.Debug("udpx network changed: server=", c.serverAddr)
	current.conn.Repath()
}

func (c *Client) newPath() (net.PacketConn, net.Addr, error) {
	packetConn, remote, err := c.dialTransport()
	if err != nil {
		return nil, nil, E.Cause(err, "dial transport")
	}
	return packetConn, remote, nil
}

func (c *Client) CloseWithError(err error) error {
	c.access.Lock()
	c.closed = true
	c.generation++
	current := c.session
	c.session = nil
	c.access.Unlock()
	if current != nil {
		current.closeWithError(err)
	}
	return nil
}

type socketPacketConn struct {
	net.PacketConn
	socket syscallConn
}

type syscallConn interface {
	SyscallConn() (syscall.RawConn, error)
}

func bindPacketConn(conn net.Conn) net.PacketConn {
	unbound := bufio.NewUnbindPacketConn(conn)
	socket, isSocket := conn.(syscallConn)
	if !isSocket {
		return unbound
	}
	return &socketPacketConn{PacketConn: unbound, socket: socket}
}

func (c *socketPacketConn) SyscallConn() (syscall.RawConn, error) {
	return c.socket.SyscallConn()
}
