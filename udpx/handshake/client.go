package handshake

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/sagernet/sing-quic/udpx/wire"
)

type ClientOptions struct {
	Credential        Credential
	Features          Features
	Random            io.Reader
	Timeout           time.Duration
	InitialRetransmit time.Duration
	MaxRetransmit     time.Duration
}

type ClientHandshake struct {
	credential        Credential
	offered           Features
	localID           wire.CID
	random            [RandomLen]byte
	keyID             [KeyIDLen]byte
	privateKey        *ecdh.PrivateKey
	hello             []byte
	timeout           time.Duration
	initialRetransmit time.Duration
	maxRetransmit     time.Duration
	closed            bool
}

func NewClientHandshake(options ClientOptions) (*ClientHandshake, error) {
	randomSource := options.Random
	if randomSource == nil {
		randomSource = rand.Reader
	}
	var localIDBytes [CIDLen]byte
	if _, err := io.ReadFull(randomSource, localIDBytes[:]); err != nil {
		return nil, fmt.Errorf("udpx: read local connection id: %w", err)
	}
	handshake := &ClientHandshake{
		credential:        options.Credential,
		offered:           options.Features,
		localID:           wire.CID{Bytes: localIDBytes, Len: CIDLen},
		keyID:             options.Credential.KeyID(),
		timeout:           options.Timeout,
		initialRetransmit: options.InitialRetransmit,
		maxRetransmit:     options.MaxRetransmit,
	}
	if _, err := io.ReadFull(randomSource, handshake.random[:]); err != nil {
		return nil, fmt.Errorf("udpx: read client random: %w", err)
	}
	privateKey, err := generateX25519Key(randomSource)
	if err != nil {
		return nil, fmt.Errorf("udpx: generate ephemeral key: %w", err)
	}
	handshake.privateKey = privateKey
	header, err := wire.AppendLongHeader(nil, wire.LongHeader{
		Type:    wire.HandshakeClientHello,
		Version: wire.Version,
		CID:     handshake.localID,
	})
	if err != nil {
		handshake.Close()
		return nil, fmt.Errorf("udpx: build client hello header: %w", err)
	}
	packet := make([]byte, 0, len(header)+clientHelloFixedLen+9+MACLen)
	packet = append(packet, header...)
	packet = append(packet, handshake.random[:]...)
	packet = append(packet, privateKey.PublicKey().Bytes()...)
	packet = append(packet, handshake.keyID[:]...)
	packet = wire.AppendVarint(packet, uint64(handshake.offered))
	packet = append(packet, handshake.credential.Sign(packet)...)
	handshake.hello = packet
	return handshake, nil
}

func (h *ClientHandshake) Hello() []byte {
	return h.hello
}

func (h *ClientHandshake) LocalID() wire.CID {
	return h.localID
}

func (h *ClientHandshake) HandleResponse(packet []byte) (*Result, error) {
	if h.closed {
		return nil, ErrHandshakeClosed
	}
	header, headerLen, err := wire.ParseLongHeader(packet)
	if err != nil {
		return nil, mapWireError(err)
	}
	if header.Type != wire.HandshakeServerHello || header.CID.Len != CIDLen {
		return nil, ErrMalformed
	}
	body := packet[headerLen:]
	serverRandom, negotiated, bodyLen, err := parseServerHelloBody(body)
	if err != nil {
		return nil, err
	}
	if negotiated&^h.offered != 0 {
		return nil, ErrUnofferedFeatures
	}
	publicKey, err := ecdh.X25519().NewPublicKey(body[serverPublicKeyStart : serverPublicKeyStart+PublicKeyLen])
	if err != nil {
		return nil, ErrMalformed
	}
	bodyPrefix := body[:bodyLen-MACLen]
	transcript := make([]byte, 0, len(h.hello)+headerLen+len(bodyPrefix))
	transcript = append(transcript, h.hello...)
	transcript = append(transcript, packet[:headerLen]...)
	transcript = append(transcript, bodyPrefix...)
	if !h.credential.Verify(transcript, body[bodyLen-MACLen:bodyLen]) {
		return nil, ErrAuthentication
	}
	sharedSecret, err := h.privateKey.ECDH(publicKey)
	if err != nil {
		return nil, ErrAuthentication
	}
	clientToServer, serverToClient, err := deriveTrafficKeys(sharedSecret, h.random, serverRandom, transcript)
	clear(sharedSecret)
	if err != nil {
		return nil, err
	}
	suite := negotiated.Suite()
	send, recv, err := newDirectionalCiphers(clientToServer, serverToClient, true, suite)
	if err != nil {
		return nil, err
	}
	result := &Result{
		LocalID:  h.localID,
		PeerID:   header.CID,
		KeyID:    h.keyID,
		Features: negotiated,
		Suite:    suite,
		Send:     send,
		Recv:     recv,
	}
	h.privateKey = nil
	h.hello = nil
	h.closed = true
	return result, nil
}

func (h *ClientHandshake) Run(ctx context.Context, send func(packet []byte) error, recv <-chan []byte) (*Result, error) {
	if h.closed {
		return nil, ErrHandshakeClosed
	}
	if send == nil {
		return nil, errors.New("udpx: handshake send function is nil")
	}
	timeout := h.timeout
	if timeout <= 0 {
		timeout = DefaultHandshakeTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if err := send(h.hello); err != nil {
		return nil, err
	}
	interval := h.initialRetransmit
	if interval <= 0 {
		interval = DefaultInitialRetransmit
	}
	maximum := h.maxRetransmit
	if maximum <= 0 {
		maximum = DefaultMaxRetransmit
	}
	if maximum < interval {
		maximum = interval
	}
	timer := time.NewTimer(interval)
	defer timer.Stop()
	var lastErr error
	for {
		select {
		case <-ctx.Done():
			if errors.Is(ctx.Err(), context.DeadlineExceeded) {
				if lastErr != nil {
					return nil, errors.Join(ErrHandshakeTimeout, lastErr)
				}
				return nil, ErrHandshakeTimeout
			}
			return nil, ctx.Err()
		case <-timer.C:
			if err := send(h.hello); err != nil {
				return nil, err
			}
			interval *= 2
			if interval > maximum {
				interval = maximum
			}
			timer.Reset(interval)
		case packet, ok := <-recv:
			if !ok {
				if lastErr != nil {
					return nil, lastErr
				}
				return nil, ErrHandshakeClosed
			}
			result, err := h.HandleResponse(packet)
			if err == nil {
				return result, nil
			}
			lastErr = err
		}
	}
}

func (h *ClientHandshake) Close() {
	h.closed = true
	h.privateKey = nil
	h.hello = nil
	h.credential.Zero()
}
