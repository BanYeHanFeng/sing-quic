package udpx

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"

	E "github.com/sagernet/sing/common/exceptions"
)

const (
	version = 11

	randomLen = 16

	keyIDLen = 8

	publicKeyLen = 32

	macLen = sha256.Size

	handshakeTagClient = 1
	handshakeTagServer = 2

	clientHelloFixedLen = 1 + 2 + keyIDLen + randomLen + publicKeyLen

	serverHelloFixedLen = 1 + 2 + randomLen + publicKeyLen
)

type Features uint64

const supportedFeatures Features = 0

var (
	errUnsupportedVersion = E.New("unsupported handshake version")
	errUnknownKeyID       = E.New("handshake with unknown key id")
	errHandshakeMAC       = E.New("handshake failed authentication")
	errHandshakePacket    = E.New("malformed handshake packet")
	errHandshakeFeatures  = E.New("handshake negotiated unoffered features")
)

type handshakeResult struct {
	localID  connectionID
	peerID   connectionID
	keyID    [keyIDLen]byte
	features Features
	send     packetCipher
	recv     packetCipher
}

type clientHandshake struct {
	connID     connectionID
	keyID      [keyIDLen]byte
	random     [randomLen]byte
	features   Features
	privateKey *ecdh.PrivateKey
	credential Credential
	transcript []byte
	packet     []byte
}

func newClientHandshake(credential Credential, features Features) (*clientHandshake, error) {
	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, E.Cause(err, "generate key")
	}
	h := &clientHandshake{privateKey: privateKey, credential: credential, features: features}
	err = fillRandom(h.connID[:])
	if err != nil {
		return nil, err
	}
	err = fillRandom(h.random[:])
	if err != nil {
		return nil, err
	}
	h.keyID = credential.KeyID()
	h.packet = header{ConnectionID: h.connID, Type: packetTypeHandshake}.appendTo(nil)
	h.transcript = make([]byte, 0, headerLen+clientHelloFixedLen+8+macLen)
	h.transcript = append(h.transcript, h.packet...)
	h.transcript = append(h.transcript, handshakeTagClient)
	h.transcript = append(h.transcript, versionBytes()...)
	h.transcript = append(h.transcript, h.keyID[:]...)
	h.transcript = append(h.transcript, h.random[:]...)
	h.transcript = append(h.transcript, privateKey.PublicKey().Bytes()...)
	h.transcript = appendVarint(h.transcript, uint64(features))
	h.packet = append(h.packet, h.transcript[headerLen:]...)
	h.packet = append(h.packet, credential.Sign(h.transcript)...)
	return h, nil
}

func (h *clientHandshake) hello() []byte {
	return h.packet
}

func (h *clientHandshake) handleResponse(packet []byte, packetHeader header) (handshakeResult, error) {
	body := packet[headerLen:]
	if len(body) < serverHelloFixedLen+1+macLen || body[0] != handshakeTagServer {
		return handshakeResult{}, errHandshakePacket
	}
	if binary.BigEndian.Uint16(body[1:3]) != version {
		return handshakeResult{}, errUnsupportedVersion
	}
	publicKeyOffset := 1 + 2 + randomLen
	featuresOffset := publicKeyOffset + publicKeyLen
	negotiated, featuresLen, err := parseVarint(body[featuresOffset:])
	if err != nil {
		return handshakeResult{}, errHandshakePacket
	}
	bodyLength := featuresOffset + featuresLen + macLen
	if len(body) != bodyLength {
		return handshakeResult{}, errHandshakePacket
	}
	if Features(negotiated)&^h.features != 0 {
		return handshakeResult{}, errHandshakeFeatures
	}
	publicKey, err := ecdh.X25519().NewPublicKey(body[publicKeyOffset : publicKeyOffset+publicKeyLen])
	if err != nil {
		return handshakeResult{}, E.Cause(err, "parse public key")
	}
	transcript := make([]byte, 0, len(h.packet)+headerLen+bodyLength-macLen)
	transcript = append(transcript, h.packet...)
	transcript = append(transcript, packet[:headerLen]...)
	transcript = append(transcript, body[:bodyLength-macLen]...)
	if !h.credential.Verify(transcript, body[bodyLength-macLen:bodyLength]) {
		return handshakeResult{}, errHandshakeMAC
	}
	sharedSecret, err := h.privateKey.ECDH(publicKey)
	if err != nil {
		return handshakeResult{}, E.Cause(err, "derive shared secret")
	}
	clientToServer, serverToClient, err := trafficKeys(sharedSecret, h.random[:], body[3:3+randomLen], transcript)
	if err != nil {
		return handshakeResult{}, err
	}
	send, recv, err := directionalCiphers(clientToServer, serverToClient, true)
	if err != nil {
		return handshakeResult{}, err
	}
	return handshakeResult{
		localID:  h.connID,
		peerID:   packetHeader.ConnectionID,
		keyID:    h.keyID,
		features: Features(negotiated),
		send:     send,
		recv:     recv,
	}, nil
}

type serverHandshake struct {
	clientConnID    connectionID
	connID          connectionID
	keyID           [keyIDLen]byte
	features        Features
	clientRandom    []byte
	serverRandom    [randomLen]byte
	clientPublicKey *ecdh.PublicKey
	privateKey      *ecdh.PrivateKey
	transcript      []byte
	packet          []byte
}

func newServerHandshake(clientHello []byte, verifier Verifier, features Features) (*serverHandshake, error) {
	packetHeader, err := parseHeader(clientHello)
	if err != nil {
		return nil, err
	}
	if packetHeader.Type != packetTypeHandshake {
		return nil, E.New("handshake request has type ", int(packetHeader.Type))
	}
	body := clientHello[headerLen:]
	if len(body) < clientHelloFixedLen+1+macLen || body[0] != handshakeTagClient {
		return nil, errHandshakePacket
	}
	if binary.BigEndian.Uint16(body[1:3]) != version {
		return nil, errUnsupportedVersion
	}
	offered, featureLen, err := parseVarint(body[clientHelloFixedLen:])
	if err != nil {
		return nil, errHandshakePacket
	}
	bodyLength := clientHelloFixedLen + featureLen + macLen
	if len(body) != bodyLength {
		return nil, errHandshakePacket
	}
	var keyID [keyIDLen]byte
	copy(keyID[:], body[3:3+keyIDLen])
	credential, loaded := verifier.Lookup(keyID)
	if !loaded {
		return nil, errUnknownKeyID
	}
	clientTranscript := clientHello[:headerLen+bodyLength-macLen]
	if !credential.Verify(clientTranscript, body[bodyLength-macLen:bodyLength]) {
		return nil, errHandshakeMAC
	}
	publicKeyOffset := headerLen + 3 + keyIDLen + randomLen
	clientPublicKey, err := ecdh.X25519().NewPublicKey(clientHello[publicKeyOffset : publicKeyOffset+publicKeyLen])
	if err != nil {
		return nil, E.Cause(err, "parse public key")
	}
	privateKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, E.Cause(err, "generate key")
	}
	h := &serverHandshake{
		clientConnID:    packetHeader.ConnectionID,
		keyID:           keyID,
		features:        Features(offered) & features,
		clientRandom:    clientHello[headerLen+3+keyIDLen : headerLen+3+keyIDLen+randomLen],
		clientPublicKey: clientPublicKey,
		privateKey:      privateKey,
	}
	err = fillRandom(h.connID[:])
	if err != nil {
		return nil, err
	}
	err = fillRandom(h.serverRandom[:])
	if err != nil {
		return nil, err
	}
	h.packet = header{ConnectionID: h.connID, Type: packetTypeHandshake}.appendTo(nil)
	h.transcript = make([]byte, 0, len(clientHello)+headerLen+serverHelloFixedLen+8)
	h.transcript = append(h.transcript, clientHello...)
	h.transcript = append(h.transcript, h.packet...)
	h.transcript = append(h.transcript, handshakeTagServer)
	h.transcript = append(h.transcript, versionBytes()...)
	h.transcript = append(h.transcript, h.serverRandom[:]...)
	h.transcript = append(h.transcript, privateKey.PublicKey().Bytes()...)
	h.transcript = appendVarint(h.transcript, uint64(h.features))
	h.packet = append(h.packet, h.transcript[len(clientHello)+headerLen:]...)
	h.packet = append(h.packet, credential.Sign(h.transcript)...)
	return h, nil
}

func (h *serverHandshake) hello() []byte {
	return h.packet
}

func (h *serverHandshake) keys() (handshakeResult, error) {
	sharedSecret, err := h.privateKey.ECDH(h.clientPublicKey)
	if err != nil {
		return handshakeResult{}, E.Cause(err, "derive shared secret")
	}
	clientToServer, serverToClient, err := trafficKeys(sharedSecret, h.clientRandom, h.serverRandom[:], h.transcript)
	if err != nil {
		return handshakeResult{}, err
	}
	send, recv, err := directionalCiphers(clientToServer, serverToClient, false)
	if err != nil {
		return handshakeResult{}, err
	}
	return handshakeResult{
		localID:  h.connID,
		peerID:   h.clientConnID,
		keyID:    h.keyID,
		features: h.features,
		send:     send,
		recv:     recv,
	}, nil
}

func trafficKeys(sharedSecret, clientRandom, serverRandom, transcript []byte) (clientToServer, serverToClient []byte, err error) {
	salt := make([]byte, 0, randomLen*2)
	salt = append(salt, clientRandom...)
	salt = append(salt, serverRandom...)
	master, err := hkdf.Key(sha256.New, sharedSecret, salt, string(transcript), keyLen)
	if err != nil {
		return nil, nil, E.Cause(err, "derive master key")
	}
	clientToServer, err = hkdf.Key(sha256.New, master, nil, "udpx client to server", keyLen)
	if err != nil {
		return nil, nil, E.Cause(err, "derive client to server key")
	}
	serverToClient, err = hkdf.Key(sha256.New, master, nil, "udpx server to client", keyLen)
	if err != nil {
		return nil, nil, E.Cause(err, "derive server to client key")
	}
	return clientToServer, serverToClient, nil
}

func directionalCiphers(clientToServer, serverToClient []byte, initiator bool) (send, recv packetCipher, err error) {
	toServer, err := newPacketCipher(clientToServer)
	if err != nil {
		return packetCipher{}, packetCipher{}, err
	}
	toClient, err := newPacketCipher(serverToClient)
	if err != nil {
		return packetCipher{}, packetCipher{}, err
	}
	if initiator {
		return toServer, toClient, nil
	}
	return toClient, toServer, nil
}

func versionBytes() []byte {
	return []byte{byte(version >> 8), byte(version)}
}

func fillRandom(b []byte) error {
	_, err := rand.Read(b)
	if err != nil {
		return E.Cause(err, "read random")
	}
	return nil
}
