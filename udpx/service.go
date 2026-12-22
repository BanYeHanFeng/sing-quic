package udpx

import (
	"context"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/sagernet/sing-quic/udpx/engine"
	"github.com/sagernet/sing-quic/udpx/handshake"
	"github.com/sagernet/sing/common"
	"github.com/sagernet/sing/common/auth"
	"github.com/sagernet/sing/common/canceler"
	E "github.com/sagernet/sing/common/exceptions"
	"github.com/sagernet/sing/common/logger"
	M "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
)

type ServiceOptions struct {
	Context    context.Context
	UDPTimeout time.Duration
	Handler    ServiceHandler
	TransportOptions
}

type ServiceHandler interface {
	N.TCPConnectionHandlerEx
	N.UDPConnectionHandlerEx
}

type Service[U comparable] struct {
	ctx         context.Context
	logger      logger.Logger
	handler     ServiceHandler
	udpTimeout  time.Duration
	config      engine.Config
	deps        engine.Dependencies
	usersAccess sync.RWMutex
	userMap     map[[handshake.KeyIDLen]byte]userRecord[U]
	syn         *synGate
	listener    *engine.Listener
}

type userRecord[U comparable] struct {
	credential handshake.Credential
	user       U
}

type UserEntry[U comparable] struct {
	User     U
	Password string
}

func NewService[U comparable](options ServiceOptions) (*Service[U], error) {
	if options.Context == nil {
		options.Context = context.Background()
	}
	if options.Logger == nil {
		options.Logger = logger.NOP()
	}
	if options.Handler == nil {
		return nil, E.New("missing handler")
	}
	if options.UDPTimeout == 0 {
		options.UDPTimeout = 5 * time.Minute
	}
	return &Service[U]{
		ctx:        options.Context,
		logger:     options.Logger,
		handler:    options.Handler,
		udpTimeout: options.UDPTimeout,
		config:     options.engineConfig(),
		deps:       options.engineDependencies(),
		userMap:    make(map[[handshake.KeyIDLen]byte]userRecord[U]),
		syn:        newSynGate(),
	}, nil
}

func (s *Service[U]) UpdateUsers(userList []UserEntry[U]) {
	userMap := make(map[[handshake.KeyIDLen]byte]userRecord[U], len(userList))
	credentials := make([]handshake.Credential, 0, len(userList))
	for _, user := range userList {
		credential := handshake.NewCredential(user.Password)
		userMap[credential.KeyID()] = userRecord[U]{
			credential: credential,
			user:       user.User,
		}
		credentials = append(credentials, credential)
	}
	s.usersAccess.Lock()
	s.userMap = userMap
	s.usersAccess.Unlock()
	s.syn.setCredentials(credentials)
}

func (s *Service[U]) AdmitSyn(isn uint32, from netip.AddrPort) bool {
	return s.syn.admit(isn, from, time.Now())
}

func (s *Service[U]) Lookup(keyID [handshake.KeyIDLen]byte) (handshake.Credential, bool) {
	entry, loaded := s.lookup(keyID)
	return entry.credential, loaded
}

func (s *Service[U]) lookup(keyID [handshake.KeyIDLen]byte) (userRecord[U], bool) {
	s.usersAccess.RLock()
	entry, loaded := s.userMap[keyID]
	s.usersAccess.RUnlock()
	return entry, loaded
}

// Start serves sessions received on recvSocket and sends replies over
// sendSocket. When sendSocket is nil the receive socket is used for both
// directions.
func (s *Service[U]) Start(recvSocket net.PacketConn, sendSocket net.PacketConn) error {
	deps := s.deps
	deps.NewHandler = s.newHandler()
	listener, err := engine.Listen(recvSocket, sendSocket, s, s.config, deps)
	if err != nil {
		return err
	}
	s.listener = listener
	return nil
}

func (s *Service[U]) Close() error {
	return common.Close(common.PtrOrNil(s.listener))
}

func (s *Service[U]) newHandler() func(conn *engine.Conn) engine.Handler {
	return func(conn *engine.Conn) engine.Handler {
		entry, loaded := s.lookup(conn.KeyID())
		if !loaded {
			return nil
		}
		current := &serverSession[U]{
			service:    s,
			requestCtx: auth.ContextWithUser(conn.Context(), entry.user),
		}
		current.session = newSession(conn, s.logger, func() string { return "from " + sessionSource(conn).String() }, nil, current.onUnknownChannel)
		return current
	}
}

func sessionSource(conn *engine.Conn) M.Socksaddr {
	return M.SocksaddrFromNet(conn.RemoteAddr())
}

type serverSession[U comparable] struct {
	*session
	service    *Service[U]
	requestCtx context.Context
}

func (s *serverSession[U]) OnStream(conn *engine.Conn, stream *engine.Stream) {
	if err := s.handleStream(stream); err != nil {
		_ = stream.Close()
		s.service.logger.Debug(E.Cause(err, "handle stream request"))
	}
}

func (s *serverSession[U]) handleStream(stream *engine.Stream) error {
	destination, err := readStreamRequest(stream)
	if err != nil {
		return err
	}
	s.service.handler.NewConnectionEx(s.requestCtx, &streamConn{
		stream:      stream,
		destination: destination,
	}, sessionSource(s.conn).Unwrap(), destination, nil)
	return nil
}

func (s *serverSession[U]) onUnknownChannel(channel uint32, message udpMessage) {
	if !message.destination.IsValid() {
		return
	}
	if s.buried(channel) {
		traceChannel(s.conn, channelEvent{
			Channel:     channel,
			Action:      "dropped",
			Destination: message.destination.String(),
			Length:      len(message.data),
			Reason:      "dissociated",
		})
		return
	}
	conn := newChannelConn(s.requestCtx, s.session, channel)
	if !s.addChannel(conn) {
		conn.closeWithError(E.New("channel is unavailable"))
		return
	}
	traceChannel(s.conn, channelEvent{Channel: channel, Action: "opened", Destination: message.destination.String()})
	conn.input(message)
	ctx, packetConn := canceler.NewPacketConn(conn.context, conn, s.service.udpTimeout)
	go s.service.handler.NewPacketConnectionEx(ctx, packetConn, sessionSource(s.conn).Unwrap(), message.destination, nil)
}
