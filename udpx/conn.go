package udpx

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/sing-quic/udpx/internal/udpio"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
)

var ErrIdleTimeout = E.New("udpx: idle timeout")

var ErrProbeTimeout = E.New("udpx: probe timeout")

func IsNormalClose(err error) bool {
	if err == nil || E.IsClosedOrCanceled(err) {
		return true
	}
	return errors.Is(err, net.ErrClosed) ||
		errors.Is(err, ErrIdleTimeout) ||
		errors.Is(err, ErrProbeTimeout)
}

// closeErrorOf 把正常结束的原因包成调用方认得出的关闭错误，异常原因原样返回：
// 上层按 net.ErrClosed 判断连接是不是正常收尾，idle 与 probe timeout 这类正常收尾
// 不包一层就会被当成故障刷日志。
func closeErrorOf(cause error) error {
	if IsNormalClose(cause) {
		return E.Errors(net.ErrClosed, cause)
	}
	return cause
}

const (
	maxPacketSize = 1452

	maxReceiveSize = 64 * 1024

	defaultIdleTimeout = 30 * time.Second

	helloRetransmitInterval = 250 * time.Millisecond

	defaultHandshakeTimeout = 10 * time.Second
)

type Options struct {
	IdleTimeout time.Duration

	KeepAlivePeriod time.Duration

	MTU int

	// MTUCache 让新会话先验证上次用过的 MTU，nil 表示每次都从默认阶梯开始。
	MTUCache *MTUCache

	// NewPath 由发送循环在路径失效或上层要求换路径时调用：返回一条新拨的 socket 与它的对端地址，
	// 连接自己换过去，流与通道继续用。nil 表示这条连接不支持换路径。
	NewPath func() (net.PacketConn, net.Addr, error)

	Logger logger.Logger

	Trace TraceOptions

	// NewHandler 必填：每条连接在握手成功之后、收发循环启动之前被调用一次。
	// 返回 nil 表示拒绝这条连接。
	NewHandler func(conn *Conn) Handler
}

func (o Options) withDefaults() Options {
	if o.IdleTimeout <= 0 {
		o.IdleTimeout = defaultIdleTimeout
	}
	if o.Logger == nil {
		o.Logger = logger.NOP()
	}
	return o
}

// Handler 接收连接上发生的事件。
//
// OnDatagram 在接收循环上调用，data 的所有权转移给 handler，不得阻塞。
// OnStream 每条入站流在新 goroutine 上调用。
// OnClose 在连接结束后恰好调用一次，可能与上面两者并发。
type Handler interface {
	OnDatagram(conn *Conn, data []byte)
	OnStream(conn *Conn, stream *Stream)
	OnClose(conn *Conn, cause error)
}

// connPath 是连接当前所在的一条路径：socket、它的批量收发封装与对端地址。
// 每次换路径都整体换掉，读侧不需要加锁。
type connPath struct {
	socket net.PacketConn
	io     udpio.Conn
	remote net.Addr
}

type Conn struct {
	ownsSocket bool

	pathMu sync.Mutex // 换路径与写批次互斥
	path   atomic.Pointer[connPath]

	recoverMu sync.Mutex // 换路径的请求串行化：只有第一个请求者真正换路径

	options   Options
	logger    logger.Logger
	logTag    string
	tracer    *tracer
	handler   Handler
	initiator bool

	localID    connectionID
	peerID     connectionID
	keyID      [keyIDLen]byte
	sendCipher packetCipher
	recvCipher packetCipher

	ctx       context.Context
	cancel    context.CancelCauseFunc
	closeOnce sync.Once
	sendWake  chan struct{}
	repath    atomic.Bool // 上层要求换路径，发送循环看到后去要一条新 socket

	epoch       time.Time    // 连接建立的时刻，lastHeard 是相对它的偏移
	lastHeard   atomic.Int64 // 最近一次收到对端包的时刻，发送循环据此算静默期限
	smoothedRTT atomic.Int64 // 平滑 RTT，接收循环据此算延迟 ACK 的等待

	rxMu sync.Mutex // 接收侧状态：连接级接收额度与 ACK 调度
	rx   receiver

	openStreams  atomic.Int32 // 供发送循环的空闲判定读取
	closedByPeer atomic.Bool  // 收到对端 CLOSE 帧时置位，只用于 trace

	sendLimit atomic.Uint64 // 对端给的连接级发送额度，收包循环直接抬高它

	sendMu sync.Mutex
	send   sender

	streamsMu sync.Mutex
	streams   map[uint32]*Stream
	outbound  outboundStreamGate
	inbound   inboundStreamGate

	defragger datagramDefragger // 只有接收循环访问

	onClose func() // 内部收尾钩子，供 Listener 把连接移出表
}

func newConn(socket net.PacketConn, io udpio.Conn, result handshakeResult, peer net.Addr, options Options, initiator bool, trace *tracer) *Conn {
	ctx, cancel := context.WithCancelCause(context.Background())
	options = options.withDefaults()
	if trace == nil {
		trace = newTracer(options.Trace.Dir, "server", result.peerID, options.Trace.Capacity, options.Logger)
	}
	c := &Conn{
		logTag:     hex.EncodeToString(result.localID[:2]),
		options:    options,
		logger:     options.Logger,
		tracer:     trace,
		initiator:  initiator,
		localID:    result.localID,
		peerID:     result.peerID,
		keyID:      result.keyID,
		sendCipher: result.send,
		recvCipher: result.recv,
		ctx:        ctx,
		cancel:     cancel,
		epoch:      time.Now(),
		sendWake:   make(chan struct{}, 1),
		streams:    make(map[uint32]*Stream),
		outbound: outboundStreamGate{
			credit:     initialStreams,
			creditWait: make(chan struct{}),
		},
		inbound: inboundStreamGate{
			limit:   initialStreams,
			skipped: make(map[uint32]struct{}),
		},
		rx:        receiver{window: newConnectionReceiveWindow()},
		defragger: newDatagramDefragger(trace),
	}
	c.path.Store(&connPath{socket: socket, io: io, remote: peer})
	c.sendLimit.Store(initialConnectionWindow)
	mtu := initialMTU(options.MTU)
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
		IdleTimeout: traceMillis(options.IdleTimeout),
		KeepAlive:   traceMillis(options.KeepAlivePeriod),
	})
	c.logDebug("connection up local=", c.logTag,
		" client=", initiator, " remote=", peer, " mtu=", mtu, " trace=", trace.path)
	return c
}

// Trace 记录一条自定义 qlog 事件；热路径上先问 Tracing，避免白算一遍事件内容。
func (c *Conn) Trace(name string, data any) {
	c.tracer.record(name, data)
}

// Tracing 报告这条连接是否在写 qlog。
func (c *Conn) Tracing() bool {
	return c.tracer.enabled
}

// heardAt 是最近一次收到对端包的时刻。
func (c *Conn) heardAt() time.Time {
	return c.epoch.Add(time.Duration(c.lastHeard.Load()))
}

func (c *Conn) logDebug(args ...any) {
	c.logger.Debug(append([]any{"udpx[" + c.logTag + "]: "}, args...)...)
}

func (c *Conn) LocalAddr() net.Addr {
	return c.path.Load().socket.LocalAddr()
}

func (c *Conn) RemoteAddr() net.Addr {
	return c.path.Load().remote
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

// close 结束连接：直接给对端发一个 CLOSE，然后收尾。恰好执行一次，
// 后来的调用者等收尾完成后再返回；OnClose 由发起关闭的一方在收尾之后调用，
// 所以 OnClose 里再调 CloseWithError 也不会自锁。
func (c *Conn) close(cause error, notifyPeer bool) {
	first := false
	c.closeOnce.Do(func() {
		first = true
		if cause == nil {
			cause = net.ErrClosed
		}
		c.cancel(cause)
		c.sendMu.Lock()
		c.send.discard()
		packetNumber := c.send.sendPacket
		c.send.sendPacket++
		c.sendMu.Unlock()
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
		if c.ownsSocket {
			_ = c.path.Load().socket.Close()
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

// writeClose 直接写一个只带 CLOSE 帧的包：不进队列、不等排空、不重传。
func (c *Conn) writeClose(packetNumber uint64, cause error) {
	payload := appendCloseFrame(nil, closeCodeOf(cause))
	packet := make([]byte, headerLen+len(payload)+tagLen)
	header{ConnectionID: c.peerID, Type: packetTypeData, PacketNumber: packetNumber}.appendTo(packet[:0])
	copy(packet[headerLen:], payload)
	c.sendCipher.seal(packet, headerLen, packetNumber)
	current := c.path.Load()
	c.pathMu.Lock()
	written, err := current.io.WritePackets([]udpio.Packet{{Data: packet, Addr: current.remote}})
	c.pathMu.Unlock()
	c.traceBatch([]traceSent{{
		frames:       []traceFrame{traceFrameOf(payload)},
		packetNumber: packetNumber,
		size:         len(packet),
	}}, written, err)
}

func (c *Conn) closeStreams(cause error) {
	c.streamsMu.Lock()
	streams := make([]*Stream, 0, len(c.streams))
	for _, stream := range c.streams {
		streams = append(streams, stream)
	}
	c.streams = make(map[uint32]*Stream)
	c.streamsMu.Unlock()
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

func Dial(ctx context.Context, socket net.PacketConn, remote net.Addr, credential Credential, options Options) (*Conn, error) {
	if options.NewHandler == nil {
		return nil, E.New("missing NewHandler")
	}
	options = options.withDefaults()
	if _, loaded := ctx.Deadline(); !loaded {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultHandshakeTimeout)
		defer cancel()
	}
	handshake, err := newClientHandshake(credential)
	if err != nil {
		return nil, err
	}
	trace := newTracer(options.Trace.Dir, "client", handshake.connID, options.Trace.Capacity, options.Logger)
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
	c := newConn(socket, udpio.New(socket), result, remote, options, true, trace)
	c.ownsSocket = true
	c.handler = options.NewHandler(c)
	if c.handler == nil {
		rejected := E.New("the handler rejected the connection")
		c.close(rejected, false)
		return nil, rejected
	}
	go c.sendLoop()
	go c.recvLoop()
	return c, nil
}

// Repath 请发送循环换一条路径：它向 Options.NewPath 要一条新 socket 换过去，
// 流与通道都保留，在途包重新排队，MTU、拥塞窗口与 RTT 按新路径重来。
// 网络接口变化时调用；没有配置 NewPath 时什么也不做。
func (c *Conn) Repath() {
	if c.options.NewPath == nil {
		return
	}
	c.repath.Store(true)
	c.wake()
}

// setPath 把连接换到 (socket, remote) 这条路径上：流与通道保留，在途包重新排队，
// MTU、拥塞窗口与 RTT 按新路径重来。socket 为 nil 表示沿用当前 socket，
// 对端只换了端口时路径状态不动，换了主机才算换路径。
func (c *Conn) setPath(socket net.PacketConn, remote net.Addr) error {
	c.pathMu.Lock()
	defer c.pathMu.Unlock()
	previous := c.path.Load()
	if c.ctx.Err() != nil {
		return net.ErrClosed
	}
	if socket == nil {
		socket = previous.socket
		if sameHost(previous.remote, remote) {
			c.path.Store(&connPath{socket: socket, io: previous.io, remote: remote})
			return nil
		}
	}
	reason := "peer_moved"
	io := previous.io
	if socket != previous.socket {
		reason = "migration"
		io = udpio.New(socket)
	}
	c.sendMu.Lock()
	c.send.resetPath(remote)
	c.sendMu.Unlock()
	c.path.Store(&connPath{socket: socket, io: io, remote: remote})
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

// recvLoop 始终读当前路径的 socket：换路径时被换下来的 socket 随即关闭，
// 读失败的循环换到新 socket 继续，路径已经变了时读到的包直接丢弃。
// socket 被外部关掉（网络接口变化时上层会关掉会话 socket）时向 NewPath 要一条新 socket 接着读，
// 读侧和写侧对路径失效的处理这才一致；没有 NewPath 的连接照旧就此结束。
func (c *Conn) recvLoop() {
	buffer := make([]byte, maxReceiveSize)
	for {
		current := c.path.Load()
		packet, err := current.io.ReadPacket(buffer)
		if err != nil {
			if c.ctx.Err() != nil {
				return
			}
			if isClosed(err) && c.path.Load() == current {
				if c.options.NewPath == nil || !c.recoverPath(current) {
					c.close(net.ErrClosed, false)
					return
				}
			}
			continue
		}
		if c.path.Load() != current {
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

// isPathFailure 报告写失败的包是不是因为这条路径没了，只有这种情况值得换路径重试。
func isPathFailure(err error) bool {
	return errors.Is(err, net.ErrClosed) ||
		errors.Is(err, syscall.ENETUNREACH) ||
		errors.Is(err, syscall.ENETDOWN) ||
		errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.EBADF) ||
		errors.Is(err, syscall.ENOTSOCK)
}
