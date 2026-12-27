package engine

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-quic/udpx/handshake"
	"github.com/sagernet/sing-quic/udpx/internal/congestion"
	"github.com/sagernet/sing-quic/udpx/internal/trace"
	"github.com/sagernet/sing-quic/udpx/udpio"
	"github.com/sagernet/sing-quic/udpx/wire"
	"github.com/sagernet/sing/common/logger"
)

const (
	defaultIdleTimeout   = 30 * time.Second
	minMTU               = 1200
	inboundQueueSize     = 32
	requestQueueSize     = 16
	readErrorQueueSize   = 64
	writeResultQueueSize = 8
	maxSendBatch         = 16
	fecMaxSendBatch      = 4
	maxControlReason     = 256
	closeWriteTimeout    = time.Second
)

const (
	CloseCodeNormal uint64 = iota
	CloseCodeIdleTimeout
	CloseCodeProtocolError
	CloseCodeFlowControlError
	CloseCodeStreamReset
	CloseCodeInternalError
)

var (
	ErrIdleTimeout      = errors.New("udpx: idle timeout")
	ErrProbeTimeout     = errors.New("udpx: probe timeout")
	ErrSessionReset     = errors.New("udpx: peer does not know the session")
	ErrProtocolError    = errors.New("udpx: protocol error")
	ErrFlowControlError = errors.New("udpx: flow control error")
)

type PeerCloseError struct {
	Code   uint64
	Reason string
}

func (e *PeerCloseError) Error() string {
	if e.Reason == "" {
		return fmt.Sprintf("udpx: peer closed connection with code %d", e.Code)
	}
	return fmt.Sprintf("udpx: peer closed connection with code %d: %s", e.Code, e.Reason)
}

func (e *PeerCloseError) Unwrap() error {
	switch e.Code {
	case CloseCodeNormal:
		return net.ErrClosed
	case CloseCodeIdleTimeout:
		return ErrIdleTimeout
	default:
		return nil
	}
}

func IsNormalClose(err error) bool {
	if err == nil {
		return true
	}
	if errors.Is(err, net.ErrClosed) || errors.Is(err, ErrIdleTimeout) || errors.Is(err, ErrProbeTimeout) ||
		errors.Is(err, ErrSessionReset) || errors.Is(err, os.ErrDeadlineExceeded) || isPathFailure(err) {
		return true
	}
	var peerClose *PeerCloseError
	if errors.As(err, &peerClose) {
		return peerClose.Code == CloseCodeNormal || peerClose.Code == CloseCodeIdleTimeout
	}
	return errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded)
}

func closeCodeOf(err error) uint64 {
	var peerClose *PeerCloseError
	if errors.As(err, &peerClose) {
		return peerClose.Code
	}
	switch {
	case errors.Is(err, ErrIdleTimeout):
		return CloseCodeIdleTimeout
	case errors.Is(err, ErrFlowControlError):
		return CloseCodeFlowControlError
	case errors.Is(err, ErrProtocolError):
		return CloseCodeProtocolError
	case IsNormalClose(err):
		return CloseCodeNormal
	default:
		return CloseCodeInternalError
	}
}

func closeErrorOfFrame(frame wire.ConnectionCloseFrame) error {
	return &PeerCloseError{Code: frame.ErrorCode, Reason: frame.Reason}
}

type Config struct {
	IdleTimeout     time.Duration
	KeepAlivePeriod time.Duration
	MTU             int
	PathProbe       PathProbeConfig
	FEC             FECConfig
}

func (c Config) withDefaults() Config {
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = defaultIdleTimeout
	}
	c.PathProbe = c.PathProbe.withDefaults()
	return c
}

type TraceOptions = trace.Options

type Dependencies struct {
	Logger   logger.Logger
	Clock    Clock
	Trace    TraceOptions
	MTUCache *MTUCache
	// NewPath dials an additional path towards the peer, returning the socket
	// and peer address. It is used to recover broken paths and, when client
	// path probing is enabled, to fill the candidate path pool.
	NewPath    func() (socket net.PacketConn, remote net.Addr, err error)
	NewHandler func(conn *Conn) Handler
}

func (d Dependencies) withDefaults() Dependencies {
	if d.Logger == nil {
		d.Logger = logger.NOP()
	}
	if d.Clock == nil {
		d.Clock = realClock{}
	}
	return d
}

type Handler interface {
	OnDatagram(conn *Conn, data []byte)
	OnStream(conn *Conn, stream *Stream)
	OnClose(conn *Conn, cause error)
}

type ConnStats struct {
	PacketsSent          uint64
	PacketsReceived      uint64
	PacketsQueueDropped  uint64
	AuthFailures         uint64
	GenerationDrops      uint64
	ReplayDropped        uint64
	MalformedPackets     uint64
	ProtocolErrors       uint64
	UnknownFrames        uint64
	UnknownCID           uint64
	SessionResets        uint64
	LateHandshake        uint64
	PingsReceived        uint64
	PingsSent            uint64
	AckFramesSent        uint64
	AcksReceived         uint64
	PeerAckLargest       uint64
	UnimplementedFrames  uint64
	WriteBatches         uint64
	WriteErrors          uint64
	PartialWrites        uint64
	MessageTooLong       uint64
	PathSwitches         uint64
	PathRecoveries       uint64
	ReadErrors           uint64
	StreamsOpened        uint64
	StreamsAccepted      uint64
	StreamsClosed        uint64
	StreamsReset         uint64
	StreamFramesSent     uint64
	StreamFramesRecv     uint64
	StreamBytesSent      uint64
	StreamBytesRecv      uint64
	FlowControlErrors    uint64
	DatagramsSent        uint64
	DatagramsReceived    uint64
	DatagramFramesSent   uint64
	DatagramFramesRecv   uint64
	DatagramBytesSent    uint64
	DatagramBytesRecv    uint64
	DatagramsSendDropped uint64
	DatagramsRecvDropped uint64
	DatagramRefragmented uint64
	PacketsLost          uint64
	FramesRetransmitted  uint64
	PTOProbes            uint64
	SpuriousLosses       uint64
	CongestionWindow     uint64
	BytesInFlight        uint64
	MTU                  int
	MTUProbes            uint64
	MTUProbeFailures     uint64
	PathChallengesSent   uint64
	PathChallengesRecv   uint64
	PathResponsesSent    uint64
	PathResponsesRecv    uint64
	PathsValidated       uint64
	PathProbesSent       uint64
	PathProbesReceived   uint64
	PathMigrations       uint64
	FECRepairsSent       uint64
	FECRepairBytesSent   uint64
	FECRepairsReceived   uint64
	FECRecovered         uint64
	FECFeedbacksSent     uint64
	FECFeedbacksReceived uint64
}

type Conn struct {
	config                    Config
	deps                      Dependencies
	clock                     Clock
	logTag                    string
	initiator                 bool
	features                  handshake.Features
	localID                   wire.CID
	peerID                    wire.CID
	keyID                     [handshake.KeyIDLen]byte
	sendCipher                atomic.Pointer[wire.Cipher]
	recvCipher                atomic.Pointer[wire.Cipher]
	ctx                       context.Context
	cancel                    context.CancelCauseFunc
	done                      chan struct{}
	inbound                   chan *inboundBatch
	requests                  chan request
	datagramRequests          chan datagramRequest
	writeCh                   chan writeBatch
	writeResult               chan writeResult
	readErrors                chan readError
	repathCh                  chan struct{}
	timerCh                   chan struct{}
	writerDone                chan struct{}
	writerAbort               chan struct{}
	readersWG                 sync.WaitGroup
	handler                   Handler
	onClose                   func()
	path                      atomic.Pointer[Path]
	entries                   []*pathEntry
	nextEntryID               uint64
	probeConfig               PathProbeConfig
	probeEnabled              bool
	pathProbeSeq              uint64
	probeRound                uint64
	pathProbeNextAt           time.Time
	pendingProbes             map[uint64]pendingPathProbe
	probeResponses            chan pathProbeResponse
	probeWrites               chan pathProbeWrite
	probeOffers               chan pathOffer
	offerMu                   sync.Mutex
	offersClosed              bool
	pendingOffers             int
	offerRetryAt              time.Time
	offerBackoff              time.Duration
	migrateConfirmAt          time.Time
	migrateLastAt             time.Time
	mtu                       atomic.Int64
	tracer                    *trace.Recorder
	mtuState                  mtuState
	pathChallenge             uint64
	pathChallengeSet          bool
	pathChallengeAt           time.Time
	pathFrames                [][]byte
	recvPN                    wire.PacketNumberTracker
	rx                        ackTracker
	sendPN                    uint64
	largestAcked              uint64
	largestAckedVal           bool
	lastHeard                 time.Time
	keepAliveAt               time.Time
	pingPending               bool
	closing                   bool
	closingCause              error
	closeFramePending         bool
	closeSent                 bool
	closeWriteAt              time.Time
	writeBusy                 bool
	pathBlocked               bool
	pathRetryAt               time.Time
	pathRetryAttempts         int
	recoveryAttemptAt         time.Time
	armedAt                   time.Time
	activeStreams             int
	traceCCMode               string
	builder                   packetBuilder
	sendBuffers               []*packetBuffer
	recvBuffers               chan *packetBuffer
	payloadScratch            []byte
	streams                   map[uint64]*Stream
	streamNextSeq             uint64
	streamOpenCredit          uint64
	streamPeerNext            uint64
	streamPeerLimit           uint64
	streamSkipped             map[uint64]struct{}
	streamMaxStreamsPending   uint64
	streamEvents              chan struct{}
	openWaiters               []*openWaiter
	connRecv                  receiveWindow
	maxDataPending            uint64
	rtt                       rttEstimator
	sentFree                  []*sentPacket
	ackedPackets              []*sentPacket
	ackedInfos                []congestion.AckedPacketInfo
	lostInfos                 []congestion.LostPacketInfo
	cc                        congestion.Controller
	inFlight                  inFlightPackets
	probes                    int
	probeSince                time.Time
	pathRecoveries            int
	reorderShift              uint8
	reorderShiftAt            time.Time
	spurious                  []spuriousPacket
	controlRetransmit         [][]byte
	pacingWakeAt              time.Time
	appLimited                bool
	datagramQueue             []*datagramMessage
	datagramQueued            int
	datagramNextID            uint32
	datagramReassembler       datagramReassembler
	fec                       *fecState
	sendFlowMu                sync.Mutex
	sendDataUsed              uint64
	sendDataLimit             uint64
	sendDataNote              notifier
	closeMu                   sync.Mutex
	closeSet                  bool
	closeRequestCause         error
	closeNotify               bool
	statsPacketsSent          atomic.Uint64
	statsPacketsReceived      atomic.Uint64
	statsQueueDropped         atomic.Uint64
	statsAuthFailures         atomic.Uint64
	statsGenerationDrops      atomic.Uint64
	statsReplayDropped        atomic.Uint64
	statsMalformed            atomic.Uint64
	statsProtocolErrors       atomic.Uint64
	statsUnknownFrames        atomic.Uint64
	statsUnknownCID           atomic.Uint64
	statsSessionResets        atomic.Uint64
	statsLateHandshake        atomic.Uint64
	statsPingsReceived        atomic.Uint64
	statsPingsSent            atomic.Uint64
	statsAckFramesSent        atomic.Uint64
	statsAcksReceived         atomic.Uint64
	statsPeerAckLargest       atomic.Uint64
	statsUnimplementedFrames  atomic.Uint64
	statsWriteBatches         atomic.Uint64
	statsWriteErrors          atomic.Uint64
	statsPartialWrites        atomic.Uint64
	statsMessageTooLong       atomic.Uint64
	statsPathSwitches         atomic.Uint64
	statsPathRecoveries       atomic.Uint64
	statsReadErrors           atomic.Uint64
	statsStreamsOpened        atomic.Uint64
	statsStreamsAccepted      atomic.Uint64
	statsStreamsClosed        atomic.Uint64
	statsStreamsReset         atomic.Uint64
	statsStreamFramesSent     atomic.Uint64
	statsStreamFramesRecv     atomic.Uint64
	statsStreamBytesSent      atomic.Uint64
	statsStreamBytesRecv      atomic.Uint64
	statsFlowControlErrors    atomic.Uint64
	statsDatagramsSent        atomic.Uint64
	statsDatagramsReceived    atomic.Uint64
	statsDatagramFramesSent   atomic.Uint64
	statsDatagramFramesRecv   atomic.Uint64
	statsDatagramBytesSent    atomic.Uint64
	statsDatagramBytesRecv    atomic.Uint64
	statsDatagramsSendDropped atomic.Uint64
	statsDatagramsRecvDropped atomic.Uint64
	statsDatagramRefragmented atomic.Uint64
	statsPacketsLost          atomic.Uint64
	statsFramesRetransmitted  atomic.Uint64
	statsPTOProbes            atomic.Uint64
	statsSpuriousLosses       atomic.Uint64
	statsCongestionWindow     atomic.Uint64
	statsBytesInFlight        atomic.Uint64
	statsMTUProbes            atomic.Uint64
	statsMTUProbeFailures     atomic.Uint64
	statsPathChallengesSent   atomic.Uint64
	statsPathChallengesRecv   atomic.Uint64
	statsPathResponsesSent    atomic.Uint64
	statsPathResponsesRecv    atomic.Uint64
	statsPathsValidated       atomic.Uint64
	statsPathProbesSent       atomic.Uint64
	statsPathProbesReceived   atomic.Uint64
	statsPathMigrations       atomic.Uint64
	statsFECRepairsSent       atomic.Uint64
	statsFECRepairBytesSent   atomic.Uint64
	statsFECRepairsReceived   atomic.Uint64
	statsFECRecovered         atomic.Uint64
	statsFECFeedbacksSent     atomic.Uint64
	statsFECFeedbacksReceived atomic.Uint64
}

type requestKind uint8

const (
	requestPing requestKind = iota
	requestSetPath
	requestOpenStream
)

type request struct {
	kind   requestKind
	socket net.PacketConn
	remote net.Addr
	waiter *openWaiter
	result chan error
}

func (r request) respond(err error) {
	if r.result == nil {
		return
	}
	select {
	case r.result <- err:
	default:
	}
}

type frameKind uint8

const (
	frameKindAck frameKind = iota
	frameKindPing
	frameKindClose
	frameKindControl
	frameKindPath
	frameKindFECFeedback
)

type pendingFrame struct {
	data []byte
	kind frameKind
}

func newConn(path *Path, result *handshake.Result, config Config, deps Dependencies, initiator bool, tracer *trace.Recorder) *Conn {
	config = config.withDefaults()
	deps = deps.withDefaults()
	ctx, cancel := context.WithCancelCause(context.Background())
	c := &Conn{
		config:           config,
		deps:             deps,
		clock:            deps.Clock,
		logTag:           hex.EncodeToString(result.LocalID.Bytes[:2]),
		initiator:        initiator,
		features:         result.Features,
		localID:          result.LocalID,
		peerID:           result.PeerID,
		keyID:            result.KeyID,
		ctx:              ctx,
		cancel:           cancel,
		done:             make(chan struct{}),
		inbound:          make(chan *inboundBatch, inboundQueueSize),
		recvBuffers:      make(chan *packetBuffer, connBufferCache),
		payloadScratch:   make([]byte, packetBufferSize),
		requests:         make(chan request, requestQueueSize),
		datagramRequests: make(chan datagramRequest, datagramRequestQueueSize),
		writeCh:          make(chan writeBatch, 1),
		writeResult:      make(chan writeResult, writeResultQueueSize),
		readErrors:       make(chan readError, readErrorQueueSize),
		probeResponses:   make(chan pathProbeResponse, pathProbeResponseQueue),
		probeWrites:      make(chan pathProbeWrite, pathProbeWriteQueue),
		probeOffers:      make(chan pathOffer, pathProbeOfferQueue),
		pendingProbes:    make(map[uint64]pendingPathProbe),
		repathCh:         make(chan struct{}, 1),
		timerCh:          make(chan struct{}, 1),
		streamEvents:     make(chan struct{}, 64),
		writerDone:       make(chan struct{}),
		writerAbort:      make(chan struct{}),
	}
	remote := path.Remote
	if config.FEC.Enabled {
		c.fec = &fecState{}
		c.fec.receiver.tracker.initialized = true
	}
	c.probeConfig = config.PathProbe
	c.probeEnabled = initiator && deps.NewPath != nil && c.probeConfig.enabled()
	if c.probeEnabled {
		if token, ok := randomPathToken(); ok {
			c.pathProbeSeq = token
		} else {
			c.pathProbeSeq = uint64(c.clock.Now().UnixNano())
		}
	}
	c.sendCipher.Store(result.Send)
	c.recvCipher.Store(result.Recv)
	c.initStreamTable()
	c.datagramReassembler.reset()
	c.path.Store(path)
	c.initMTU(remote)
	mtu := c.MTU()
	c.initRecovery(mtu)
	c.lastHeard = c.clock.Now()
	if period := c.keepAlivePeriod(); period > 0 {
		c.keepAliveAt = c.lastHeard.Add(period)
	}
	role := "server"
	groupID := result.PeerID
	if initiator {
		role = "client"
		groupID = result.LocalID
	}
	if tracer == nil {
		tracer = trace.New(deps.Trace, role, cidHex(groupID), deps.Logger)
	}
	c.tracer = tracer
	c.traceConnectionStarted(role, result, remote, mtu)
	c.logDebug("connection up local=", c.logTag, " client=", initiator, " remote=", remote, " mtu=", mtu)
	return c
}

func (c *Conn) start() {
	go c.writerLoop()
	now := c.clock.Now()
	if path := c.path.Load(); path != nil {
		if entry := c.ensurePathEntry(path); entry != nil {
			c.startReader(entry)
		}
	}
	if c.probeEnabled {
		c.pathProbeNextAt = now.Add(time.Duration(c.pathProbeSeq % uint64(c.probeConfig.Interval)))
	}
	go c.run()
}

func (c *Conn) LocalAddr() net.Addr {
	path := c.path.Load()
	if path == nil {
		return nil
	}
	if path.socket != nil {
		return path.socket.LocalAddr()
	}
	return nil
}

func (c *Conn) RemoteAddr() net.Addr {
	path := c.path.Load()
	if path == nil {
		return nil
	}
	return path.Remote
}

func (c *Conn) LocalID() wire.CID {
	return c.localID
}

func (c *Conn) PeerID() wire.CID {
	return c.peerID
}

func (c *Conn) KeyID() [handshake.KeyIDLen]byte {
	return c.keyID
}

func (c *Conn) Features() handshake.Features {
	return c.features
}

func (c *Conn) Context() context.Context {
	return c.ctx
}

func (c *Conn) Done() <-chan struct{} {
	return c.done
}

func (c *Conn) MTU() int {
	return int(c.mtu.Load())
}

func (c *Conn) Tracing() bool {
	return c.tracer != nil
}

func (c *Conn) Trace(name string, data any) {
	if c.tracer != nil {
		c.tracer.Record(name, data)
	}
}

func (c *Conn) logDebug(args ...any) {
	c.deps.Logger.Debug(append([]any{"udpx[" + c.logTag + "]: "}, args...)...)
}

func (c *Conn) Stats() ConnStats {
	return ConnStats{
		PacketsSent:          c.statsPacketsSent.Load(),
		PacketsReceived:      c.statsPacketsReceived.Load(),
		PacketsQueueDropped:  c.statsQueueDropped.Load(),
		AuthFailures:         c.statsAuthFailures.Load(),
		GenerationDrops:      c.statsGenerationDrops.Load(),
		ReplayDropped:        c.statsReplayDropped.Load(),
		MalformedPackets:     c.statsMalformed.Load(),
		ProtocolErrors:       c.statsProtocolErrors.Load(),
		UnknownFrames:        c.statsUnknownFrames.Load(),
		UnknownCID:           c.statsUnknownCID.Load(),
		SessionResets:        c.statsSessionResets.Load(),
		LateHandshake:        c.statsLateHandshake.Load(),
		PingsReceived:        c.statsPingsReceived.Load(),
		PingsSent:            c.statsPingsSent.Load(),
		AckFramesSent:        c.statsAckFramesSent.Load(),
		AcksReceived:         c.statsAcksReceived.Load(),
		PeerAckLargest:       c.statsPeerAckLargest.Load(),
		UnimplementedFrames:  c.statsUnimplementedFrames.Load(),
		WriteBatches:         c.statsWriteBatches.Load(),
		WriteErrors:          c.statsWriteErrors.Load(),
		PartialWrites:        c.statsPartialWrites.Load(),
		MessageTooLong:       c.statsMessageTooLong.Load(),
		PathSwitches:         c.statsPathSwitches.Load(),
		PathRecoveries:       c.statsPathRecoveries.Load(),
		ReadErrors:           c.statsReadErrors.Load(),
		StreamsOpened:        c.statsStreamsOpened.Load(),
		StreamsAccepted:      c.statsStreamsAccepted.Load(),
		StreamsClosed:        c.statsStreamsClosed.Load(),
		StreamsReset:         c.statsStreamsReset.Load(),
		StreamFramesSent:     c.statsStreamFramesSent.Load(),
		StreamFramesRecv:     c.statsStreamFramesRecv.Load(),
		StreamBytesSent:      c.statsStreamBytesSent.Load(),
		StreamBytesRecv:      c.statsStreamBytesRecv.Load(),
		FlowControlErrors:    c.statsFlowControlErrors.Load(),
		DatagramsSent:        c.statsDatagramsSent.Load(),
		DatagramsReceived:    c.statsDatagramsReceived.Load(),
		DatagramFramesSent:   c.statsDatagramFramesSent.Load(),
		DatagramFramesRecv:   c.statsDatagramFramesRecv.Load(),
		DatagramBytesSent:    c.statsDatagramBytesSent.Load(),
		DatagramBytesRecv:    c.statsDatagramBytesRecv.Load(),
		DatagramsSendDropped: c.statsDatagramsSendDropped.Load(),
		DatagramsRecvDropped: c.statsDatagramsRecvDropped.Load(),
		DatagramRefragmented: c.statsDatagramRefragmented.Load(),
		PacketsLost:          c.statsPacketsLost.Load(),
		FramesRetransmitted:  c.statsFramesRetransmitted.Load(),
		PTOProbes:            c.statsPTOProbes.Load(),
		SpuriousLosses:       c.statsSpuriousLosses.Load(),
		CongestionWindow:     c.statsCongestionWindow.Load(),
		BytesInFlight:        c.statsBytesInFlight.Load(),
		MTU:                  c.MTU(),
		MTUProbes:            c.statsMTUProbes.Load(),
		MTUProbeFailures:     c.statsMTUProbeFailures.Load(),
		PathChallengesSent:   c.statsPathChallengesSent.Load(),
		PathChallengesRecv:   c.statsPathChallengesRecv.Load(),
		PathResponsesSent:    c.statsPathResponsesSent.Load(),
		PathResponsesRecv:    c.statsPathResponsesRecv.Load(),
		PathsValidated:       c.statsPathsValidated.Load(),
		PathProbesSent:       c.statsPathProbesSent.Load(),
		PathProbesReceived:   c.statsPathProbesReceived.Load(),
		PathMigrations:       c.statsPathMigrations.Load(),
		FECRepairsSent:       c.statsFECRepairsSent.Load(),
		FECRepairBytesSent:   c.statsFECRepairBytesSent.Load(),
		FECRepairsReceived:   c.statsFECRepairsReceived.Load(),
		FECRecovered:         c.statsFECRecovered.Load(),
		FECFeedbacksSent:     c.statsFECFeedbacksSent.Load(),
		FECFeedbacksReceived: c.statsFECFeedbacksReceived.Load(),
	}
}

func (c *Conn) Close() error {
	return c.CloseWithError(net.ErrClosed)
}

func (c *Conn) CloseWithError(err error) error {
	c.decideClose(err, true)
	return nil
}

func (c *Conn) decideClose(cause error, notifyPeer bool) (error, bool) {
	if cause == nil {
		cause = net.ErrClosed
	}
	c.closeMu.Lock()
	if c.closeSet {
		cause, notifyPeer = c.closeRequestCause, c.closeNotify
		c.closeMu.Unlock()
		return cause, notifyPeer
	}
	c.closeSet = true
	c.closeRequestCause = cause
	c.closeNotify = notifyPeer
	c.closeMu.Unlock()
	c.cancel(cause)
	return cause, notifyPeer
}

func (c *Conn) closeRequest() (error, bool) {
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	if c.closeSet {
		return c.closeRequestCause, c.closeNotify
	}
	return context.Cause(c.ctx), true
}

func (c *Conn) closeCause() error {
	cause := context.Cause(c.ctx)
	if cause == nil {
		return net.ErrClosed
	}
	return cause
}

func (c *Conn) abortWithCause(cause error) {
	c.decideClose(cause, false)
}

func (c *Conn) Repath() {
	select {
	case c.repathCh <- struct{}{}:
	default:
	}
}

func (c *Conn) Ping() error {
	return c.postRequest(request{kind: requestPing})
}

func (c *Conn) SetPath(socket net.PacketConn, remote net.Addr) error {
	if socket == nil && remote == nil {
		return nil
	}
	return c.postRequest(request{kind: requestSetPath, socket: socket, remote: remote})
}

func (c *Conn) postRequest(req request) error {
	req.result = make(chan error, 1)
	if err := c.ctx.Err(); err != nil {
		return context.Cause(c.ctx)
	}
	select {
	case c.requests <- req:
	case <-c.ctx.Done():
		return context.Cause(c.ctx)
	case <-c.done:
		return net.ErrClosed
	}
	select {
	case err := <-req.result:
		return err
	case <-c.ctx.Done():
		select {
		case err := <-req.result:
			return err
		default:
		}
		return context.Cause(c.ctx)
	case <-c.done:
		return net.ErrClosed
	}
}

func (c *Conn) timerFired() {
	c.notifyTimer()
}

func (c *Conn) run() {
	timer := c.clock.AfterFunc(time.Hour, c.timerFired)
	defer timer.Stop()
	for {
		now := c.clock.Now()
		if !c.closing && c.ctx.Err() != nil {
			cause, notify := c.closeRequest()
			c.beginClose(cause, notify, now)
		}
		c.step(now)
		if c.shouldFinalize(now) {
			break
		}
		c.armTimer(timer)
		var ctxDone <-chan struct{}
		if !c.closing {
			ctxDone = c.ctx.Done()
		}
		select {
		case batch := <-c.inbound:
			c.handleInboundBatch(batch, c.clock.Now())
		case req := <-c.requests:
			c.handleRequest(req, c.clock.Now())
		case req := <-c.datagramRequests:
			c.handleDatagramSend(req)
			c.drainDatagramRequests()
		case res := <-c.writeResult:
			c.handleWriteResult(res, c.clock.Now())
		case ev := <-c.readErrors:
			c.handleReadError(ev, c.clock.Now())
		case res := <-c.probeResponses:
			c.handlePathProbeResponse(res, c.clock.Now())
		case offer := <-c.probeOffers:
			c.handlePathOffer(offer, c.clock.Now())
		case <-c.streamEvents:
		case <-c.repathCh:
			c.handleRepath(c.clock.Now())
		case <-c.timerCh:
		case <-ctxDone:
			cause, notify := c.closeRequest()
			c.beginClose(cause, notify, c.clock.Now())
		}
	}
	c.finalize()
}

func (c *Conn) keepAlivePeriod() time.Duration {
	period := c.config.KeepAlivePeriod
	if period <= 0 && c.activeStreams > 0 {
		period = c.config.IdleTimeout / 2
	}
	if period <= 0 {
		return 0
	}
	return period
}

func (c *Conn) nextDeadline(now time.Time) time.Time {
	if c.closing {
		if c.closeFramePending || (c.closeSent && c.writeBusy) {
			return c.closeWriteAt
		}
		return time.Time{}
	}
	var next time.Time
	consider := func(deadline time.Time) {
		if deadline.IsZero() {
			return
		}
		if next.IsZero() || deadline.Before(next) {
			next = deadline
		}
	}
	consider(c.lastHeard.Add(c.config.IdleTimeout))
	if period := c.keepAlivePeriod(); period > 0 {
		if c.keepAliveAt.IsZero() {
			consider(now.Add(period))
		} else {
			consider(c.keepAliveAt)
		}
	}
	if c.pathBlocked && now.Before(c.pathRetryAt) {
		consider(c.pathRetryAt)
	}
	if !c.writeBusy {
		if deadline := c.rx.nextDeadline(); !deadline.IsZero() {
			consider(deadline)
		}
		if c.inFlight.len() > 0 {
			consider(c.ptoDeadline())
		}
		if deadline := c.cc.NextDeadline(); !deadline.IsZero() {
			consider(deadline)
		}
		if !c.pacingWakeAt.IsZero() {
			consider(c.pacingWakeAt)
		}
		if c.mtuProbeReady() {
			consider(now)
		}
	}
	if deadline := c.datagramReassembler.deadline(); !deadline.IsZero() {
		consider(deadline)
	}
	if c.mtuState.active {
		consider(c.mtuState.deadline)
	}
	if deadline := c.mtuState.nextRetry(); !deadline.IsZero() {
		consider(deadline)
	}
	if c.probeEnabled && !c.pathProbeNextAt.IsZero() {
		consider(c.pathProbeNextAt)
	}
	return next
}

func (c *Conn) armTimer(timer Timer) {
	for range 4 {
		now := c.clock.Now()
		deadline := c.nextDeadline(now)
		if deadline.IsZero() {
			if !c.armedAt.IsZero() {
				timer.Stop()
				c.armedAt = time.Time{}
			}
			return
		}
		wait := deadline.Sub(now)
		if wait <= 0 {
			c.armedAt = time.Time{}
			c.notifyTimer()
			return
		}
		if deadline.Equal(c.armedAt) {
			return
		}
		timer.Reset(wait)
		c.armedAt = deadline
		after := c.clock.Now()
		if after.Before(deadline) && c.nextDeadline(after).Equal(deadline) {
			return
		}
	}
	now := c.clock.Now()
	deadline := c.nextDeadline(now)
	if deadline.IsZero() {
		timer.Stop()
		c.armedAt = time.Time{}
		return
	}
	wait := deadline.Sub(now)
	if wait < 0 {
		wait = 0
	}
	timer.Reset(wait)
	c.armedAt = deadline
}

func (c *Conn) notifyTimer() {
	select {
	case c.timerCh <- struct{}{}:
	default:
	}
}

func (c *Conn) step(now time.Time) {
	if c.closing {
		c.stepClosing(now)
		return
	}
	c.runTimers(now)
	if c.closing {
		c.stepClosing(now)
		return
	}
	if !c.writeBusy {
		c.flush(now)
	}
}

func (c *Conn) runTimers(now time.Time) {
	if deadline := c.datagramReassembler.deadline(); !deadline.IsZero() && !now.Before(deadline) {
		c.expireDatagramReassembly(now)
	}
	c.mtuState.revive(now)
	c.runMTUTimers(now)
	c.cc.OnTimePassed(now)
	idleAt := c.lastHeard.Add(c.config.IdleTimeout)
	if !now.Before(idleAt) {
		if c.activeStreams == 0 {
			cause, notify := c.decideClose(ErrIdleTimeout, true)
			c.beginClose(cause, notify, now)
			return
		}
		if c.pathBlocked {
			// The send path is unusable and cannot probe the peer, so a silent
			// peer is given up on after one idle timeout.
			cause, notify := c.decideClose(ErrProbeTimeout, false)
			c.beginClose(cause, notify, now)
			return
		}
		c.lastHeard = now
	}
	if period := c.keepAlivePeriod(); period > 0 {
		if c.keepAliveAt.IsZero() {
			c.keepAliveAt = now.Add(period)
		} else if !now.Before(c.keepAliveAt) {
			c.pingPending = true
			c.keepAliveAt = now.Add(period)
		}
	} else {
		c.keepAliveAt = time.Time{}
	}
	if c.inFlight.len() > 0 && !now.Before(c.ptoDeadline()) {
		if err := c.ptoProbe(now); err != nil {
			c.handleProbeTimeout(now)
		}
	}
	if c.probeEnabled && !c.closing && !c.pathProbeNextAt.IsZero() && !now.Before(c.pathProbeNextAt) {
		c.runPathProbes(now)
	}
}

func (c *Conn) shouldFinalize(now time.Time) bool {
	if !c.closing {
		return false
	}
	if c.closeFramePending {
		if c.writeBusy && !now.Before(c.closeWriteAt) {
			return true
		}
		return false
	}
	if c.closeSent && c.writeBusy && now.Before(c.closeWriteAt) {
		return false
	}
	return true
}

func (c *Conn) beginClose(cause error, notifyPeer bool, now time.Time) {
	if c.closing {
		return
	}
	if cause == nil {
		cause = net.ErrClosed
	}
	c.closing = true
	c.closingCause = cause
	c.pingPending = false
	c.closeFramePending = notifyPeer
	c.closeSent = false
	c.closeWriteAt = now.Add(closeWriteTimeout)
	c.rx.pending = false
	c.rx.elicited = 0
	if c.ctx.Err() == nil {
		c.cancel(cause)
	}
	c.logDebug("connection closing: ", cause)
}

func (c *Conn) stepClosing(now time.Time) {
	if !c.closeFramePending || c.writeBusy {
		return
	}
	payload, ok := c.buildClosePayload()
	if !ok {
		c.closeFramePending = false
		return
	}
	c.closeFramePending = false
	_, sentClose, sent := c.sendFrames([]pendingFrame{{data: payload, kind: frameKindClose}})
	if sent && sentClose {
		c.closeSent = true
		c.closeWriteAt = now.Add(closeWriteTimeout)
	}
}

func (c *Conn) flush(now time.Time) {
	path := c.path.Load()
	if path == nil || c.pathSendBlocked(now) {
		return
	}
	c.pacingWakeAt = time.Time{}
	allowNewData := c.cc.CanSend(c.inFlight.bytes)
	if pacingWait := c.cc.PacingWait(now); pacingWait > 0 {
		allowNewData = false
		if c.hasPendingSend() {
			c.pacingWakeAt = now.Add(pacingWait)
		}
	}
	builder := c.resetBuilder(path, now, allowNewData)
	c.collectRetransmitControls(builder)
	c.collectPathFrames(builder)
	if c.rx.ackDue(now) {
		if encoded, ok := c.rx.buildAck(now, c.ackRangeLifetime()); ok {
			if !builder.appendControl(encoded, frameKindAck) {
				c.rx.requeueAck(now)
			}
		}
	}
	if c.pingPending {
		builder.appendControl(wire.AppendPing(nil), frameKindPing)
	}
	if c.fec != nil {
		if encoded, ok := c.fec.receiver.buildFeedback(now); ok {
			if builder.appendControl(encoded, frameKindFECFeedback) {
				c.statsFECFeedbacksSent.Add(1)
			}
		}
	}
	if c.mtuProbeReady() {
		c.cc.OnAppLimited()
		c.packMTUProbe(builder, now)
	}
	if len(c.datagramQueue) > 0 && allowNewData {
		builder.maxPackets = 1
		c.collectDatagramFrames(builder)
		builder.maxPackets = c.sendBatchLimit()
	}
	c.collectStreamFrames(builder, now)
	if len(c.datagramQueue) > 0 && allowNewData {
		c.collectDatagramFrames(builder)
	}
	builder.sealCurrent()
	if len(builder.packets) == 0 {
		if !c.appLimited && c.inFlight.len() > 0 && !c.hasPendingSend() {
			c.appLimited = true
			c.cc.OnAppLimited()
		}
		return
	}
	c.writeBusy = true
	c.writeCh <- writeBatch{path: path, io: path.io, packets: builder.packets, sent: builder.metas}
}

func (c *Conn) sendBatchLimit() int {
	if c.fec != nil {
		return fecMaxSendBatch
	}
	return maxSendBatch
}

func (c *Conn) hasPendingSend() bool {
	if len(c.controlRetransmit) > 0 || c.pingPending || len(c.datagramQueue) > 0 {
		return true
	}
	for _, stream := range c.streams {
		if stream.hasPendingSend() {
			return true
		}
	}
	return false
}

func (c *Conn) maxPayload(path *Path, packetNumber uint64) int {
	return c.payloadRoom(int(c.mtu.Load()), packetNumber)
}

func (c *Conn) sealPacket(path *Path, packetNumber uint64, payload []byte) (udpio.Packet, sentMeta, error) {
	largestAcked := uint64(0)
	if c.largestAckedVal {
		largestAcked = c.largestAcked
	}
	pnLength := wire.SelectPacketNumberLength(packetNumber, largestAcked)
	mask := uint64(1)<<(pnLength*8) - 1
	truncated := packetNumber & mask
	size := 1 + int(c.peerID.Len) + int(pnLength) + len(payload) + wire.TagLen
	buffer := c.acquireSendBuffer(size)
	header, err := wire.AppendShortHeader(buffer.data[:0], wire.ShortHeader{
		CID:          c.peerID,
		PNLength:     pnLength,
		PacketNumber: truncated,
	})
	if err != nil {
		c.releaseSendBuffer(buffer)
		return udpio.Packet{}, sentMeta{}, err
	}
	cipher := c.sendCipher.Load()
	if cipher == nil {
		c.releaseSendBuffer(buffer)
		return udpio.Packet{}, sentMeta{}, net.ErrClosed
	}
	packet := cipher.Seal(header, header, packetNumber, payload)
	return udpio.Packet{Data: packet, Addr: path.Remote, Owner: buffer}, sentMeta{
		packetNumber: packetNumber,
		size:         len(packet),
	}, nil
}

func (c *Conn) sendFrames(frames []pendingFrame) (sentPing bool, sentClose bool, sent bool) {
	path := c.path.Load()
	var packets []udpio.Packet
	var metas []sentMeta
	index := 0
	for index < len(frames) && len(packets) < maxSendBatch {
		packetNumber := c.sendPN
		maxPayload := c.maxPayload(path, packetNumber)
		payload := make([]byte, 0, min(maxPayload, 256))
		included := make([]frameKind, 0, len(frames)-index)
		for index < len(frames) {
			frame := frames[index]
			if len(payload)+len(frame.data) > maxPayload {
				if len(payload) == 0 {
					index++
					continue
				}
				break
			}
			payload = append(payload, frame.data...)
			included = append(included, frame.kind)
			index++
		}
		if len(payload) == 0 {
			continue
		}
		packet, meta, err := c.sealPacket(path, packetNumber, payload)
		if err != nil {
			c.logDebug("build packet: ", err)
			break
		}
		meta.trace = c.traceFrames(payload)
		c.sendPN++
		for _, kind := range included {
			switch kind {
			case frameKindAck:
				meta.ack = true
				c.statsAckFramesSent.Add(1)
			case frameKindPing:
				meta.ackEliciting = true
				sentPing = true
				c.statsPingsSent.Add(1)
			case frameKindClose:
				sentClose = true
			}
		}
		packets = append(packets, packet)
		metas = append(metas, meta)
	}
	if sentPing {
		c.pingPending = false
	}
	if len(packets) == 0 {
		return sentPing, sentClose, false
	}
	c.writeBusy = true
	c.writeCh <- writeBatch{path: path, io: path.io, packets: packets, sent: metas}
	return sentPing, sentClose, true
}

func (c *Conn) buildClosePayload() ([]byte, bool) {
	cap := c.maxPayload(c.path.Load(), c.sendPN)
	if cap <= 0 {
		return nil, false
	}
	reason := c.closingCause
	if reason == nil {
		reason = net.ErrClosed
	}
	text := reason.Error()
	if len(text) > maxControlReason {
		text = text[:maxControlReason]
	}
	code := closeCodeOf(reason)
	for {
		payload := wire.AppendConnectionClose(nil, wire.ConnectionCloseFrame{
			ErrorCode: code,
			Reason:    text,
		})
		if len(payload) <= cap {
			return payload, true
		}
		if len(text) == 0 {
			return nil, false
		}
		text = text[:len(text)/2]
	}
}

func (c *Conn) handleWriteResult(res writeResult, now time.Time) {
	c.writeBusy = false
	c.releaseBatchPackets(res.batch.packets)
	written := res.written
	if written < 0 {
		written = 0
	}
	if written > len(res.batch.sent) {
		written = len(res.batch.sent)
	}
	if written > 0 {
		count := min(written, len(res.batch.packets))
		c.statsPacketsSent.Add(uint64(count))
	}
	current := c.path.Load()
	stalePath := res.batch.path != nil && current != nil && res.batch.path.Generation != current.Generation
	err := res.err
	if written < len(res.batch.packets) {
		c.statsPartialWrites.Add(1)
		if err == nil {
			err = io.ErrShortWrite
		}
	}
	if written < len(res.batch.sent) {
		c.requeueUnsent(res.batch.sent[written:], now)
	}
	c.traceWriteResult(res.batch.sent, written, err)
	if err == nil {
		c.statsWriteBatches.Add(1)
		c.unblockPath()
		return
	}
	if stalePath {
		return
	}
	c.statsWriteErrors.Add(1)
	if c.closing {
		return
	}
	if isMessageTooLong(err) {
		c.statsMessageTooLong.Add(1)
		if c.handleMTURefused(res.batch, res.written, now) {
			return
		}
		cause, notify := c.decideClose(err, false)
		c.beginClose(cause, notify, now)
		return
	}
	if isPathFailure(err) {
		if c.deps.NewPath == nil {
			c.pausePath(now)
			return
		}
		if !c.canRecoverPath() {
			cause, notify := c.decideClose(err, false)
			c.beginClose(cause, notify, now)
			return
		}
		if c.recoverPath(res.batch.path, now) {
			return
		}
	}
	if errors.Is(err, io.ErrShortWrite) {
		c.pausePath(now)
		return
	}
	cause, notify := c.decideClose(err, false)
	c.beginClose(cause, notify, now)
}

// pathSendBlocked reports whether the send path is paused after a write
// failure and the retry deadline has not been reached yet. A retry attempt
// unlocks the writer for that flush; the pause is lifted once a write
// succeeds or the path changes.
func (c *Conn) pathSendBlocked(now time.Time) bool {
	if !c.pathBlocked {
		return false
	}
	return now.Before(c.pathRetryAt)
}

func (c *Conn) pausePath(now time.Time) {
	if !c.pathBlocked {
		c.pathRetryAttempts = 0
	}
	c.pathBlocked = true
	c.pathRetryAttempts++
	backoff := pathRetryInitial << min(c.pathRetryAttempts-1, pathRetryMaxShift)
	if backoff > pathRetryMax {
		backoff = pathRetryMax
	}
	c.pathRetryAt = now.Add(backoff)
}

func (c *Conn) unblockPath() {
	c.pathBlocked = false
	c.pathRetryAt = time.Time{}
	c.pathRetryAttempts = 0
}

func (c *Conn) handleReadError(ev readError, now time.Time) {
	c.statsReadErrors.Add(1)
	if c.closing {
		return
	}
	entry := ev.entry
	if entry == nil || !c.entryAlive(entry) {
		return
	}
	current := c.path.Load()
	if current == nil || !sameSocket(current.socket, entry.socket) {
		if ev.probe && !isPathFailure(ev.err) {
			return
		}
		c.logDebug("path candidate failed: ", ev.err)
		c.dropEntry(entry, "io_error")
		return
	}
	if ev.probe && !isPathFailure(ev.err) {
		return
	}
	if isPathFailure(ev.err) {
		if c.deps.NewPath == nil {
			return
		}
		if !c.canRecoverPath() {
			cause, notify := c.decideClose(ev.err, false)
			c.beginClose(cause, notify, now)
			return
		}
		if c.recoverPath(current, now) {
			return
		}
	}
	cause, notify := c.decideClose(ev.err, false)
	c.beginClose(cause, notify, now)
}

func (c *Conn) handleRequest(req request, now time.Time) {
	if c.closing {
		req.respond(net.ErrClosed)
		return
	}
	switch req.kind {
	case requestPing:
		c.pingPending = true
		req.respond(nil)
	case requestSetPath:
		err := c.applySetPath(req.socket, req.remote, true, now)
		req.respond(err)
	case requestOpenStream:
		c.handleOpenStreamRequest(req, now)
	default:
		req.respond(errors.New("udpx: unknown engine request"))
	}
}

func (c *Conn) handleInboundBatch(batch *inboundBatch, now time.Time) {
	for index := range batch.packets {
		packet := &batch.packets[index]
		if !c.closing {
			c.handleInbound(packet, now)
		}
		c.releaseRecvBuffer(packet.buffer)
		packet.buffer = nil
	}
	releaseInboundBatch(batch)
}

func (c *Conn) handleInbound(packet *inboundPacket, now time.Time) {
	if c.closing {
		return
	}
	path := c.path.Load()
	if path == nil || packet.generation != path.Generation {
		c.statsGenerationDrops.Add(1)
		c.tracePacketDropped(0, len(packet.raw), "generation")
		return
	}
	if packet.header.CID != c.localID {
		c.statsUnknownCID.Add(1)
		c.tracePacketDropped(0, len(packet.raw), "unknown_cid")
		return
	}
	packetNumber, err := c.recvPN.Reconstruct(packet.header.PacketNumber, packet.header.PNLength)
	if err != nil {
		c.statsMalformed.Add(1)
		c.tracePacketDropped(0, len(packet.raw), "malformed")
		return
	}
	if !c.rx.acceptable(packetNumber) {
		c.statsReplayDropped.Add(1)
		c.tracePacketDropped(packetNumber, len(packet.raw), "replay")
		return
	}
	if len(packet.raw) < packet.headerLen {
		c.statsMalformed.Add(1)
		c.tracePacketDropped(packetNumber, len(packet.raw), "malformed")
		return
	}
	cipher := c.recvCipher.Load()
	if cipher == nil {
		c.tracePacketDropped(packetNumber, len(packet.raw), "no_cipher")
		return
	}
	payload, err := cipher.Open(c.payloadScratch[:0], packet.raw[:packet.headerLen], packetNumber, packet.raw[packet.headerLen:])
	if err != nil {
		c.statsAuthFailures.Add(1)
		c.tracePacketDropped(packetNumber, len(packet.raw), "auth_failed")
		return
	}
	c.handlePayload(packet, payload, packetNumber, now)
}

func (c *Conn) handlePayload(packet *inboundPacket, payload []byte, packetNumber uint64, now time.Time) {
	if c.tracer == nil {
		c.processPayload(nil, packet, payload, packetNumber, now)
		return
	}
	var traceFrames []trace.Frame
	c.processPayload(&traceFrames, packet, payload, packetNumber, now)
	source := ""
	if packet.source != nil {
		source = packet.source.String()
	}
	c.tracer.Record("transport:packet_received", trace.Packet{
		PacketNumber: packetNumber,
		Source:       source,
		Length:       len(packet.raw),
		Frames:       traceFrames,
	})
}

func (c *Conn) processPayload(traceFrames *[]trace.Frame, packet *inboundPacket, payload []byte, packetNumber uint64, now time.Time) {
	c.recvPN.Update(packetNumber)
	outOfOrder := c.rx.accept(packetNumber, now)
	c.statsPacketsReceived.Add(1)
	c.lastHeard = now
	c.notePathAlive()
	if c.fec != nil {
		c.fec.receiver.onPacket(packetNumber, now, false)
	}
	ackEliciting, hasData, closeFrame, aborted := c.processFrames(traceFrames, payload, packetNumber, now)
	if aborted || c.closing {
		return
	}
	if c.fec != nil && hasData {
		c.queueFECRecovered(c.fec.receiver.onSourceSymbol(packetNumber, payload, now))
	}
	if packet.source != nil && !sameAddr(c.path.Load().Remote, packet.source) {
		c.updateRemote(packet.source, now)
	}
	if closeFrame != nil {
		cause := closeErrorOfFrame(*closeFrame)
		chosen, notify := c.decideClose(cause, false)
		c.beginClose(chosen, notify, now)
		return
	}
	if ackEliciting {
		c.rx.noteAckEliciting(outOfOrder, now, c.delayedAck())
	}
	c.drainFECRecovered(now)
}

func (c *Conn) processFrames(traceFrames *[]trace.Frame, payload []byte, packetNumber uint64, now time.Time) (ackEliciting bool, hasData bool, closeFrame *wire.ConnectionCloseFrame, aborted bool) {
	decoder := wire.Decoder{}
	decoder.Reset(payload)
	for decoder.Next() {
		frame := decoder.Frame()
		if traceFrames != nil {
			*traceFrames = trace.AppendFrame(*traceFrames, frame)
		}
		info := wire.FrameInfo(frame.Type)
		if !info.Known {
			c.statsUnknownFrames.Add(1)
			continue
		}
		if info.AckEliciting {
			ackEliciting = true
		}
		switch frame.Type {
		case wire.FrameTypePadding:
		case wire.FrameTypePing:
			if len(frame.Body) != 0 {
				c.handleProtocolError(errors.New("ping frame has a body"), now)
				return ackEliciting, hasData, closeFrame, true
			}
			c.statsPingsReceived.Add(1)
		case wire.FrameTypeConnectionClose:
			parsed, parseErr := wire.ParseConnectionCloseBody(frame.Body)
			if parseErr != nil {
				c.handleProtocolError(fmt.Errorf("parse connection close: %w", parseErr), now)
				return ackEliciting, hasData, closeFrame, true
			}
			closeFrame = &parsed
		case wire.FrameTypeAck:
			var ackFrame wire.AckFrame
			if parseErr := wire.ParseAckBody(&ackFrame, frame.Body); parseErr != nil {
				c.handleProtocolError(fmt.Errorf("parse ack: %w", parseErr), now)
				return ackEliciting, hasData, closeFrame, true
			}
			c.handlePeerAck(&ackFrame, now)
		case wire.FrameTypeStream:
			streamFrame, parseErr := wire.ParseStreamBody(frame.Body, frame.Flags&wire.FrameFlagStreamFin != 0)
			if parseErr != nil {
				c.handleProtocolError(fmt.Errorf("parse stream: %w", parseErr), now)
				return ackEliciting, hasData, closeFrame, true
			}
			hasData = true
			if streamErr := c.handleStreamFrame(&streamFrame, now); streamErr != nil {
				c.handleStreamError(streamErr, now)
				return ackEliciting, hasData, closeFrame, true
			}
		case wire.FrameTypeMaxData:
			limit, parseErr := wire.ParseMaxDataBody(frame.Body)
			if parseErr != nil {
				c.handleProtocolError(fmt.Errorf("parse max data: %w", parseErr), now)
				return ackEliciting, hasData, closeFrame, true
			}
			c.handleMaxData(limit)
		case wire.FrameTypeMaxStreamData:
			streamID, limit, parseErr := wire.ParseMaxStreamDataBody(frame.Body)
			if parseErr != nil {
				c.handleProtocolError(fmt.Errorf("parse max stream data: %w", parseErr), now)
				return ackEliciting, hasData, closeFrame, true
			}
			c.handleMaxStreamData(streamID, limit)
		case wire.FrameTypeResetStream:
			resetFrame, parseErr := wire.ParseResetStreamBody(frame.Body)
			if parseErr != nil {
				c.handleProtocolError(fmt.Errorf("parse reset stream: %w", parseErr), now)
				return ackEliciting, hasData, closeFrame, true
			}
			if resetErr := c.handleResetStreamFrame(&resetFrame, now); resetErr != nil {
				c.handleStreamError(resetErr, now)
				return ackEliciting, hasData, closeFrame, true
			}
		case wire.FrameTypeMaxStreams:
			limit, parseErr := wire.ParseMaxStreamsBody(frame.Body)
			if parseErr != nil {
				c.handleProtocolError(fmt.Errorf("parse max streams: %w", parseErr), now)
				return ackEliciting, hasData, closeFrame, true
			}
			c.handleMaxStreams(limit)
		case wire.FrameTypeDatagram:
			datagramFrame, parseErr := wire.ParseDatagramBody(frame.Body)
			if parseErr != nil {
				c.handleProtocolError(fmt.Errorf("parse datagram: %w", parseErr), now)
				return ackEliciting, hasData, closeFrame, true
			}
			hasData = true
			c.handleDatagramFrame(&datagramFrame, now)
		case wire.FrameTypePathChallenge:
			token, parseErr := wire.ParsePathTokenBody(frame.Body)
			if parseErr != nil {
				c.handleProtocolError(fmt.Errorf("parse path challenge: %w", parseErr), now)
				return ackEliciting, hasData, closeFrame, true
			}
			c.handlePathChallenge(token)
		case wire.FrameTypePathResponse:
			token, parseErr := wire.ParsePathTokenBody(frame.Body)
			if parseErr != nil {
				c.handleProtocolError(fmt.Errorf("parse path response: %w", parseErr), now)
				return ackEliciting, hasData, closeFrame, true
			}
			c.handlePathResponse(token, now)
		case wire.FrameTypeRepair:
			repairFrame, parseErr := wire.ParseRepairBody(frame.Body)
			if parseErr != nil {
				c.handleProtocolError(fmt.Errorf("parse repair: %w", parseErr), now)
				return ackEliciting, hasData, closeFrame, true
			}
			if c.fec != nil {
				recovered, repairErr := c.fec.receiver.onRepair(packetNumber, &repairFrame, now)
				if repairErr != nil {
					c.handleProtocolError(fmt.Errorf("repair frame: %w", repairErr), now)
					return ackEliciting, hasData, closeFrame, true
				}
				c.statsFECRepairsReceived.Add(1)
				c.queueFECRecovered(recovered)
			}
		case wire.FrameTypeFECFeedback:
			loss, parseErr := wire.ParseFECFeedbackBody(frame.Body)
			if parseErr != nil {
				c.handleProtocolError(fmt.Errorf("parse fec feedback: %w", parseErr), now)
				return ackEliciting, hasData, closeFrame, true
			}
			if c.fec != nil {
				previous := c.fec.sender.alpha
				c.fec.sender.onFeedback(float64(loss) / 65535)
				c.statsFECFeedbacksReceived.Add(1)
				if c.fec.sender.alpha != previous {
					c.traceFECState(c.fec.sender.loss, c.fec.sender.alpha, c.fec.sender.rate)
				}
			}
		default:
			c.statsUnimplementedFrames.Add(1)
		}
		if closeFrame != nil {
			break
		}
	}
	if err := decoder.Err(); err != nil {
		c.handleProtocolError(fmt.Errorf("decode frames: %w", err), now)
		return ackEliciting, hasData, closeFrame, true
	}
	return ackEliciting, hasData, closeFrame, false
}

func (c *Conn) handleProtocolError(err error, now time.Time) {
	c.statsProtocolErrors.Add(1)
	cause := fmt.Errorf("%w: %v", ErrProtocolError, err)
	chosen, notify := c.decideClose(cause, true)
	c.beginClose(chosen, notify, now)
}

func (c *Conn) releaseBatchPackets(packets []udpio.Packet) {
	for index := range packets {
		if buffer, loaded := packets[index].Owner.(*packetBuffer); loaded {
			c.releaseSendBuffer(buffer)
		}
		packets[index].Owner = nil
		packets[index].Data = nil
	}
}

func (c *Conn) drainInbound() {
	for {
		select {
		case batch := <-c.inbound:
			for index := range batch.packets {
				c.releaseRecvBuffer(batch.packets[index].buffer)
			}
			releaseInboundBatch(batch)
		default:
			return
		}
	}
}

func (c *Conn) finalize() {
	c.drainInbound()
	cause, _ := c.closeRequest()
	if cause == nil {
		cause = net.ErrClosed
	}
	if c.ctx.Err() == nil {
		c.cancel(cause)
	}
	c.cancelOpenWaiters(net.ErrClosed)
	c.terminateStreams(cause)
	c.resetDatagramState()
	c.releaseSentPackets(c.inFlight.clear())
	c.controlRetransmit = nil
	c.spurious = nil
	if c.fec != nil {
		c.fec.queue = nil
		c.fec.receiver.symbols = nil
		c.fec.receiver.rows = nil
	}
	path := c.path.Load()
	if path != nil {
		path.closeOwnedSockets()
	}
	for _, entry := range c.entries {
		if entry.socket != nil {
			_ = entry.socket.Close()
		}
	}
	c.entries = nil
	c.pendingProbes = nil
	c.offerMu.Lock()
	c.offersClosed = true
	c.offerMu.Unlock()
	c.pendingOffers = 0
	for {
		select {
		case offer := <-c.probeOffers:
			if offer.socket != nil {
				_ = offer.socket.Close()
			}
			continue
		default:
		}
		break
	}
	close(c.writeCh)
	close(c.writerAbort)
	c.readersWG.Wait()
	<-c.writerDone
	c.sendCipher.Store(nil)
	c.recvCipher.Store(nil)
	c.traceConnectionClosed(cause)
	c.logDebug("connection closed: ", cause)
	c.tracer.Close()
	if c.onClose != nil {
		c.onClose()
	}
	if c.handler != nil {
		c.handler.OnClose(c, cause)
	}
	close(c.done)
}

func (c *Conn) closingByLocal() bool {
	var peerClose *PeerCloseError
	return !errors.As(c.closingCause, &peerClose)
}

func closeTriggerOf(cause error) string {
	switch {
	case errors.Is(cause, ErrIdleTimeout):
		return "idle_timeout"
	case errors.Is(cause, ErrProtocolError):
		return "protocol_error"
	case IsNormalClose(cause):
		return "normal"
	default:
		return "error"
	}
}
