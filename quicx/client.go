package quicx

import (
	"context"
	"errors"
	"net"
	"os"
	"strconv"
	"sync"
	"syscall"
	"time"

	"github.com/sagernet/sing-quic/udpx"
	"github.com/sagernet/sing/common/buf"
	"github.com/sagernet/sing/common/bufio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"golang.org/x/sync/singleflight"
)

// errSessionSuperseded 表示握手期间网络已经变化：这条会话建立在旧接口上，调用方应当重试。
var errSessionSuperseded = E.New("session superseded by network change")

type ClientOptions struct {
	Context       context.Context
	Dialer        N.Dialer
	ServerAddress M.Socksaddr
	Password      string
	IdleTimeout   time.Duration
	Heartbeat     time.Duration

	MTU    int
	Trace  TraceOptions
	Logger logger.Logger
}

type Client struct {
	ctx        context.Context
	dialer     N.Dialer
	serverAddr M.Socksaddr
	credential udpx.Credential
	options    udpx.Options
	logger     logger.Logger

	access     sync.Mutex
	session    *session
	generation uint64
	closed     bool
	dialGroup  singleflight.Group

	migrateAccess sync.Mutex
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
	return &Client{
		ctx:        options.Context,
		dialer:     options.Dialer,
		serverAddr: options.ServerAddress,
		credential: udpx.NewCredential(options.Password),
		options: udpx.Options{
			IdleTimeout:     options.IdleTimeout,
			KeepAlivePeriod: options.Heartbeat,
			MTU:             options.MTU,
			MTUCache:        udpx.NewMTUCache(),
			Trace:           udpx.TraceOptions{Dir: options.Trace.Path, Capacity: options.Trace.Capacity},
			Logger:          options.Logger,
		},
		logger: options.Logger,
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

func (c *Client) dialSession(generation uint64) (*session, error) {
	dialStart := time.Now()
	udpConn, err := c.dialer.DialContext(c.ctx, "udp", c.serverAddr)
	if err != nil {
		c.logger.Error("QUICX dial failed: stage=dial transport=udp server=", c.serverAddr, " elapsed=", dialElapsed(dialStart), " error=", err)
		return nil, err
	}
	remote := udpConn.RemoteAddr()
	options := c.options
	var current *session
	options.NewHandler = func(conn *udpx.Conn) udpx.Handler {
		current = newSession(c.ctx, conn, c.logger, "to "+c.serverAddr.String(), c.forgetSession, nil)
		return current
	}
	options.NewPath = func() (net.PacketConn, net.Addr, error) {
		c.logger.Debug("QUICX path failed: server=", c.serverAddr)
		return c.newPath()
	}
	_, err = udpx.Dial(c.ctx, bindPacketConn(udpConn), remote, c.credential, options)
	if err != nil {
		_ = udpConn.Close()
		c.logger.Error("QUICX dial failed: stage=handshake server=", c.serverAddr, " remote=", remote, " elapsed=", dialElapsed(dialStart), " error=", err)
		return nil, E.Cause(err, "open session")
	}
	c.logger.Debug("QUICX dial: stage=handshake server=", c.serverAddr, " remote=", remote, " elapsed=", dialElapsed(dialStart))
	c.access.Lock()
	closed := c.closed
	stale := closed || c.generation != generation
	if !stale {
		c.session = current
	}
	c.access.Unlock()
	if stale {
		// 网络在握手期间发生变化：这条会话建立在旧接口上，丢弃后交给调用方重新握手。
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
	c.access.Unlock()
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

func writeRequest(stream *udpx.Stream, destination M.Socksaddr) error {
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

// Reset 网络变化后把现有会话换到新接口上，流与通道都保留；迁移失败才丢掉会话重连。
func (c *Client) Reset() {
	c.access.Lock()
	c.generation++
	current := c.session
	c.access.Unlock()
	if current == nil {
		return
	}
	c.logger.Debug("QUICX network changed: server=", c.serverAddr)
	go c.migrate(current)
}

func (c *Client) migrate(current *session) {
	c.access.Lock()
	active := c.session == current && !c.closed
	c.access.Unlock()
	if !active || current.conn.Context().Err() != nil {
		return
	}
	dialStart := time.Now()
	socket, remote, err := c.newPath()
	if err == nil {
		err = current.conn.Migrate(socket, remote)
		if err != nil {
			_ = socket.Close()
		}
	}
	if err != nil {
		c.logger.Error("QUICX migration failed: server=", c.serverAddr, " elapsed=", dialElapsed(dialStart), " error=", err)
		current.closeWithError(net.ErrClosed)
		return
	}
	c.logger.Debug("QUICX migrated: server=", c.serverAddr, " elapsed=", dialElapsed(dialStart))
}

// newPath 拨一条新的 UDP socket 交给连接换路径；返回错误表示这条路径换不过去。
func (c *Client) newPath() (net.PacketConn, net.Addr, error) {
	c.migrateAccess.Lock()
	defer c.migrateAccess.Unlock()
	udpConn, err := c.dialer.DialContext(c.ctx, "udp", c.serverAddr)
	if err != nil {
		return nil, nil, E.Cause(err, "dial transport")
	}
	return bindPacketConn(udpConn), udpConn.RemoteAddr(), nil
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
