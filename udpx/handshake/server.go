package handshake

import (
	"crypto/ecdh"
	"crypto/rand"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-quic/udpx/wire"
)

type ServerOptions struct {
	Verifier          Verifier
	Features          Features
	Random            io.Reader
	Now               func() time.Time
	ResponseTTL       time.Duration
	ResponseCacheSize int
	ReplayTTL         time.Duration
	ReplayCacheSize   int
	MaxConcurrent     int
}

type ServerStats struct {
	Accepted           uint64
	CacheHits          uint64
	CacheEvictions     uint64
	Replays            uint64
	ReplayEvictions    uint64
	AuthFailures       uint64
	Malformed          uint64
	UnsupportedVersion uint64
	Busy               uint64
}

type cachedResponse struct {
	packet   []byte
	expires  time.Time
	sequence uint64
}

type replayEntry struct {
	expires  time.Time
	sequence uint64
}

type replayKey struct {
	clientID wire.CID
	random   [RandomLen]byte
}

type Server struct {
	verifier                Verifier
	features                Features
	now                     func() time.Time
	responseTTL             time.Duration
	responseCacheSize       int
	replayTTL               time.Duration
	replayCacheSize         int
	sem                     chan struct{}
	randomMu                sync.Mutex
	random                  io.Reader
	mu                      sync.Mutex
	sequence                uint64
	responses               map[wire.CID]cachedResponse
	replays                 map[replayKey]replayEntry
	acceptedCount           atomic.Uint64
	cacheHitsCount          atomic.Uint64
	cacheEvictionsCount     atomic.Uint64
	replaysCount            atomic.Uint64
	replayEvictionsCount    atomic.Uint64
	authFailuresCount       atomic.Uint64
	malformedCount          atomic.Uint64
	unsupportedVersionCount atomic.Uint64
	busyCount               atomic.Uint64
}

func NewServer(options ServerOptions) *Server {
	server := &Server{
		verifier:          options.Verifier,
		features:          options.Features,
		now:               options.Now,
		responseTTL:       options.ResponseTTL,
		responseCacheSize: options.ResponseCacheSize,
		replayTTL:         options.ReplayTTL,
		replayCacheSize:   options.ReplayCacheSize,
		random:            options.Random,
		responses:         make(map[wire.CID]cachedResponse),
		replays:           make(map[replayKey]replayEntry),
	}
	if server.verifier == nil {
		server.verifier = NewMemoryVerifier()
	}
	if server.now == nil {
		server.now = time.Now
	}
	if server.responseTTL <= 0 {
		server.responseTTL = DefaultResponseTTL
	}
	if server.responseCacheSize <= 0 {
		server.responseCacheSize = DefaultResponseCacheSize
	}
	if server.replayTTL < server.responseTTL {
		server.replayTTL = DefaultReplayTTL
		if server.replayTTL < server.responseTTL {
			server.replayTTL = server.responseTTL
		}
	}
	if server.replayCacheSize <= 0 {
		server.replayCacheSize = DefaultReplayCacheSize
	}
	if server.random == nil {
		server.random = rand.Reader
	}
	maxConcurrent := options.MaxConcurrent
	if maxConcurrent <= 0 {
		maxConcurrent = DefaultMaxConcurrentHandshakes
	}
	server.sem = make(chan struct{}, maxConcurrent)
	return server
}

func (s *Server) Stats() ServerStats {
	return ServerStats{
		Accepted:           s.acceptedCount.Load(),
		CacheHits:          s.cacheHitsCount.Load(),
		CacheEvictions:     s.cacheEvictionsCount.Load(),
		Replays:            s.replaysCount.Load(),
		ReplayEvictions:    s.replayEvictionsCount.Load(),
		AuthFailures:       s.authFailuresCount.Load(),
		Malformed:          s.malformedCount.Load(),
		UnsupportedVersion: s.unsupportedVersionCount.Load(),
		Busy:               s.busyCount.Load(),
	}
}

type ServerHandshake struct {
	server          *Server
	clientID        wire.CID
	clientRandom    [RandomLen]byte
	clientPublicKey *ecdh.PublicKey
	offered         Features
	keyID           [KeyIDLen]byte
	credential      Credential
	mu              sync.Mutex
	clientHello     []byte
	finished        bool
	closed          bool
	releaseOnce     sync.Once
}

func (s *Server) Accept(packet []byte) (*ServerHandshake, []byte, error) {
	header, headerLen, err := wire.ParseLongHeader(packet)
	if err != nil {
		if mapWireError(err) == ErrUnsupportedVersion {
			s.unsupportedVersionCount.Add(1)
			return nil, nil, ErrUnsupportedVersion
		}
		s.malformedCount.Add(1)
		return nil, nil, ErrMalformed
	}
	if header.Type != wire.HandshakeClientHello || header.CID.Len != CIDLen {
		s.malformedCount.Add(1)
		return nil, nil, ErrMalformed
	}
	body := packet[headerLen:]
	clientRandom, keyID, offered, bodyLen, err := parseClientHelloBody(body)
	if err != nil {
		s.malformedCount.Add(1)
		return nil, nil, ErrMalformed
	}
	bodyPrefix := packet[:headerLen+bodyLen-MACLen]
	credential, loaded := s.verifier.Lookup(keyID)
	if !loaded {
		s.authFailuresCount.Add(1)
		return nil, nil, ErrAuthentication
	}
	if !credential.Verify(bodyPrefix, body[bodyLen-MACLen:]) {
		s.authFailuresCount.Add(1)
		return nil, nil, ErrAuthentication
	}
	publicKey, err := ecdh.X25519().NewPublicKey(body[clientPublicKeyStart : clientPublicKeyStart+PublicKeyLen])
	if err != nil {
		s.malformedCount.Add(1)
		return nil, nil, ErrMalformed
	}
	clientID := header.CID
	now := s.now()
	s.mu.Lock()
	if cached, exists := s.responses[clientID]; exists {
		if now.Before(cached.expires) {
			s.mu.Unlock()
			s.cacheHitsCount.Add(1)
			return nil, append([]byte(nil), cached.packet...), nil
		}
		delete(s.responses, clientID)
	}
	s.mu.Unlock()
	select {
	case s.sem <- struct{}{}:
	default:
		s.busyCount.Add(1)
		return nil, nil, ErrBusy
	}
	fingerprint := replayKey{clientID: clientID, random: clientRandom}
	s.mu.Lock()
	if entry, exists := s.replays[fingerprint]; exists {
		if now.Before(entry.expires) {
			s.mu.Unlock()
			<-s.sem
			s.replaysCount.Add(1)
			return nil, nil, ErrReplay
		}
		delete(s.replays, fingerprint)
	}
	s.sequence++
	s.replays[fingerprint] = replayEntry{expires: now.Add(s.replayTTL), sequence: s.sequence}
	s.evictReplaysLocked(now)
	s.mu.Unlock()
	return &ServerHandshake{
		server:          s,
		clientID:        clientID,
		clientRandom:    clientRandom,
		clientPublicKey: publicKey,
		offered:         offered,
		keyID:           keyID,
		credential:      credential,
		clientHello:     append([]byte(nil), packet...),
	}, nil, nil
}

func (s *Server) Handle(packet []byte) ([]byte, *Result, error) {
	handshake, cached, err := s.Accept(packet)
	if err != nil {
		return nil, nil, err
	}
	if handshake == nil {
		return cached, nil, nil
	}
	return handshake.Respond()
}

func (h *ServerHandshake) Respond() ([]byte, *Result, error) {
	h.mu.Lock()
	if h.finished || h.closed {
		h.mu.Unlock()
		return nil, nil, ErrHandshakeClosed
	}
	h.finished = true
	clientHello := h.clientHello
	h.clientHello = nil
	h.mu.Unlock()
	defer h.release()
	server := h.server
	var localIDBytes [CIDLen]byte
	var serverRandom [RandomLen]byte
	server.randomMu.Lock()
	_, err := io.ReadFull(server.random, localIDBytes[:])
	if err == nil {
		_, err = io.ReadFull(server.random, serverRandom[:])
	}
	var privateKey *ecdh.PrivateKey
	if err == nil {
		privateKey, err = generateX25519Key(server.random)
	}
	server.randomMu.Unlock()
	if err != nil {
		return nil, nil, fmt.Errorf("udpx: read server randomness: %w", err)
	}
	localID := wire.CID{Bytes: localIDBytes, Len: CIDLen}
	header, err := wire.AppendLongHeader(nil, wire.LongHeader{
		Type:    wire.HandshakeServerHello,
		Version: wire.Version,
		CID:     localID,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("udpx: build server hello header: %w", err)
	}
	negotiated := h.offered & server.features
	bodyPrefix := make([]byte, 0, serverHelloFixedLen+9)
	bodyPrefix = append(bodyPrefix, serverRandom[:]...)
	bodyPrefix = append(bodyPrefix, privateKey.PublicKey().Bytes()...)
	bodyPrefix = wire.AppendVarint(bodyPrefix, uint64(negotiated))
	transcript := make([]byte, 0, len(clientHello)+len(header)+len(bodyPrefix))
	transcript = append(transcript, clientHello...)
	transcript = append(transcript, header...)
	transcript = append(transcript, bodyPrefix...)
	response := make([]byte, 0, len(header)+len(bodyPrefix)+MACLen)
	response = append(response, header...)
	response = append(response, bodyPrefix...)
	response = append(response, h.credential.Sign(transcript)...)
	sharedSecret, err := privateKey.ECDH(h.clientPublicKey)
	if err != nil {
		return nil, nil, ErrAuthentication
	}
	clientToServer, serverToClient, err := deriveTrafficKeys(sharedSecret, h.clientRandom, serverRandom, transcript)
	clear(sharedSecret)
	if err != nil {
		return nil, nil, err
	}
	suite := negotiated.Suite()
	send, recv, err := newDirectionalCiphers(clientToServer, serverToClient, false, suite)
	if err != nil {
		return nil, nil, err
	}
	server.storeResponse(h.clientID, response, server.now())
	server.acceptedCount.Add(1)
	return response, &Result{
		LocalID:  localID,
		PeerID:   h.clientID,
		KeyID:    h.keyID,
		Features: negotiated,
		Suite:    suite,
		Send:     send,
		Recv:     recv,
	}, nil
}

func (h *ServerHandshake) Close() {
	h.mu.Lock()
	if h.finished {
		h.mu.Unlock()
		return
	}
	h.closed = true
	h.clientHello = nil
	h.clientPublicKey = nil
	h.mu.Unlock()
	h.release()
}

func (h *ServerHandshake) release() {
	h.releaseOnce.Do(func() {
		<-h.server.sem
		h.credential.Zero()
	})
}

func (s *Server) storeResponse(clientID wire.CID, packet []byte, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for key, cached := range s.responses {
		if !now.Before(cached.expires) {
			delete(s.responses, key)
			s.cacheEvictionsCount.Add(1)
		}
	}
	for len(s.responses) >= s.responseCacheSize {
		var oldestKey wire.CID
		var oldestSequence uint64
		first := true
		for key, cached := range s.responses {
			if first || cached.sequence < oldestSequence {
				oldestKey, oldestSequence, first = key, cached.sequence, false
			}
		}
		delete(s.responses, oldestKey)
		s.cacheEvictionsCount.Add(1)
	}
	s.sequence++
	s.responses[clientID] = cachedResponse{
		packet:   append([]byte(nil), packet...),
		expires:  now.Add(s.responseTTL),
		sequence: s.sequence,
	}
}

func (s *Server) evictReplaysLocked(now time.Time) {
	if len(s.replays) <= s.replayCacheSize {
		return
	}
	for key, entry := range s.replays {
		if !now.Before(entry.expires) {
			delete(s.replays, key)
			s.replayEvictionsCount.Add(1)
		}
	}
	for len(s.replays) > s.replayCacheSize {
		var oldestKey replayKey
		var oldestSequence uint64
		first := true
		for key, entry := range s.replays {
			if first || entry.sequence < oldestSequence {
				oldestKey, oldestSequence, first = key, entry.sequence, false
			}
		}
		delete(s.replays, oldestKey)
		s.replayEvictionsCount.Add(1)
	}
}
