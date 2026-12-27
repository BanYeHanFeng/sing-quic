package handshake

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"time"

	"github.com/sagernet/sing-quic/udpx/wire"
)

const (
	RandomLen                      = 16
	PublicKeyLen                   = 32
	KeyIDLen                       = 8
	MACLen                         = sha256.Size
	CIDLen                         = wire.MaxCIDLen
	DefaultHandshakeTimeout        = 10 * time.Second
	DefaultInitialRetransmit       = 500 * time.Millisecond
	DefaultMaxRetransmit           = time.Second
	DefaultResponseTTL             = 10 * time.Second
	DefaultReplayTTL               = 30 * time.Second
	DefaultResponseCacheSize       = 1024
	DefaultReplayCacheSize         = 4096
	DefaultMaxConcurrentHandshakes = 8
	clientHelloFixedLen            = RandomLen + PublicKeyLen + KeyIDLen
	serverHelloFixedLen            = RandomLen + PublicKeyLen
	clientHelloMinLen              = clientHelloFixedLen + 1 + MACLen
	serverHelloMinLen              = serverHelloFixedLen + 1 + MACLen
	clientPublicKeyStart           = RandomLen
	clientKeyIDStart               = RandomLen + PublicKeyLen
	clientFeaturesStart            = clientHelloFixedLen
	serverPublicKeyStart           = RandomLen
	serverFeaturesStart            = serverHelloFixedLen
	labelClientToServer            = "udpx client to server"
	labelServerToClient            = "udpx server to client"
)

var (
	ErrUnsupportedVersion = errors.New("udpx: unsupported handshake version")
	ErrMalformed          = errors.New("udpx: malformed handshake packet")
	ErrAuthentication     = errors.New("udpx: handshake authentication failed")
	ErrUnofferedFeatures  = errors.New("udpx: handshake negotiated unoffered features")
	ErrReplay             = errors.New("udpx: replayed handshake")
	ErrBusy               = errors.New("udpx: too many concurrent handshakes")
	ErrHandshakeTimeout   = errors.New("udpx: handshake timed out")
	ErrHandshakeClosed    = errors.New("udpx: handshake closed")
)

type Result struct {
	LocalID  wire.CID
	PeerID   wire.CID
	KeyID    [KeyIDLen]byte
	Features Features
	Suite    wire.Suite
	Send     *wire.Cipher
	Recv     *wire.Cipher
}

func mapWireError(err error) error {
	if errors.Is(err, wire.ErrUnsupportedVersion) {
		return ErrUnsupportedVersion
	}
	return ErrMalformed
}

func deriveTrafficKeys(sharedSecret []byte, clientRandom, serverRandom [RandomLen]byte, transcript []byte) (clientToServer, serverToClient []byte, err error) {
	transcriptHash := sha256.Sum256(transcript)
	salt := make([]byte, 0, RandomLen*2)
	salt = append(salt, clientRandom[:]...)
	salt = append(salt, serverRandom[:]...)
	masterPRK, err := hkdf.Extract(sha256.New, sharedSecret, salt)
	if err != nil {
		return nil, nil, fmt.Errorf("udpx: derive master key: %w", err)
	}
	master, err := hkdf.Expand(sha256.New, masterPRK, string(transcriptHash[:]), wire.KeyLen)
	clear(masterPRK)
	if err != nil {
		return nil, nil, fmt.Errorf("udpx: derive master key: %w", err)
	}
	defer clear(master)
	clientToServer, err = hkdf.Expand(sha256.New, master, labelClientToServer, wire.KeyLen)
	if err != nil {
		return nil, nil, fmt.Errorf("udpx: derive client to server key: %w", err)
	}
	serverToClient, err = hkdf.Expand(sha256.New, master, labelServerToClient, wire.KeyLen)
	if err != nil {
		clear(clientToServer)
		return nil, nil, fmt.Errorf("udpx: derive server to client key: %w", err)
	}
	return clientToServer, serverToClient, nil
}

func newDirectionalCiphers(clientToServer, serverToClient []byte, initiator bool, suite wire.Suite) (send, recv *wire.Cipher, err error) {
	defer func() {
		clear(clientToServer)
		clear(serverToClient)
	}()
	toServer, err := wire.NewCipher(clientToServer, suite)
	if err != nil {
		return nil, nil, err
	}
	toClient, err := wire.NewCipher(serverToClient, suite)
	if err != nil {
		return nil, nil, err
	}
	if initiator {
		return toServer, toClient, nil
	}
	return toClient, toServer, nil
}

func generateX25519Key(randomSource io.Reader) (*ecdh.PrivateKey, error) {
	var seed [PublicKeyLen]byte
	if _, err := io.ReadFull(randomSource, seed[:]); err != nil {
		return nil, err
	}
	return ecdh.X25519().NewPrivateKey(seed[:])
}

func parseServerHelloBody(body []byte) (serverRandom [RandomLen]byte, features Features, bodyLen int, err error) {
	if len(body) < serverHelloMinLen {
		return serverRandom, 0, 0, ErrMalformed
	}
	featuresValue, featuresLen, parseErr := wire.ParseVarint(body[serverFeaturesStart:])
	if parseErr != nil {
		return serverRandom, 0, 0, ErrMalformed
	}
	bodyLen = serverFeaturesStart + featuresLen + MACLen
	if len(body) != bodyLen {
		return serverRandom, 0, 0, ErrMalformed
	}
	copy(serverRandom[:], body[:RandomLen])
	return serverRandom, Features(featuresValue), bodyLen, nil
}

func parseClientHelloBody(body []byte) (clientRandom [RandomLen]byte, keyID [KeyIDLen]byte, features Features, bodyLen int, err error) {
	if len(body) < clientHelloMinLen {
		return clientRandom, keyID, 0, 0, ErrMalformed
	}
	featuresValue, featuresLen, parseErr := wire.ParseVarint(body[clientFeaturesStart:])
	if parseErr != nil {
		return clientRandom, keyID, 0, 0, ErrMalformed
	}
	bodyLen = clientFeaturesStart + featuresLen + MACLen
	if len(body) != bodyLen {
		return clientRandom, keyID, 0, 0, ErrMalformed
	}
	copy(clientRandom[:], body[:RandomLen])
	copy(keyID[:], body[clientKeyIDStart:clientFeaturesStart])
	return clientRandom, keyID, Features(featuresValue), bodyLen, nil
}
