package handshake

import (
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/sagernet/sing-quic/udpx/wire"
)

const goldenPassword = "udpx golden password"

func TestGoldenVector(t *testing.T) {
	credential := NewCredential(goldenPassword)
	if got := credential.KeyID(); string(got[:]) != string(decodeHex(t, "d22bfed7fbda8072")) {
		t.Fatalf("key id = %x", got)
	}
	if string(credential.prk[:]) != string(decodeHex(t, "5f26bd6f529bb977b455fea65b47f7def857f42c88ef4b92d79a3b193599043a")) {
		t.Fatalf("prk = %x", credential.prk[:])
	}
	client, err := NewClientHandshake(ClientOptions{
		Credential: credential,
		Features:   FeatureAESGCM,
		Random:     newPatternReader(0x10),
	})
	if err != nil {
		t.Fatal(err)
	}
	expectedClientHello := decodeHex(t, "c00001101112131415161718191a1b1c1d1e1f2021222324252627"+
		"492f1cb85847ffc7bb427865f64c5e8041ec0499b37a1da945a15b4102af027e"+
		"d22bfed7fbda8072"+
		"01"+
		"b214b108802f76f4986ce7bc841580065b8f44ad6073cd3c82c3e41cbc63d86f")
	if string(client.Hello()) != string(expectedClientHello) {
		t.Fatalf("client hello = %x", client.Hello())
	}
	server := NewServer(ServerOptions{
		Verifier: NewMemoryVerifier(credential),
		Features: FeatureAESGCM,
		Random:   newPatternReader(0x80),
	})
	handshake, cached, err := server.Accept(client.Hello())
	if err != nil {
		t.Fatal(err)
	}
	if handshake == nil {
		t.Fatalf("cached response = %x", cached)
	}
	response, serverResult, err := handshake.Respond()
	if err != nil {
		t.Fatal(err)
	}
	expectedServerHello := decodeHex(t, "c10001808182838485868788898a8b8c8d8e8f9091929394959697"+
		"a10eafb0a4fb54b97ec8c0bf34dc8f4c2182453eac5c62e08ece8878f68aa20d"+
		"01"+
		"a3adc4a047d8ad750d143077fd8e69cc49b75f931720033aff159cbd7d923c69")
	if string(response) != string(expectedServerHello) {
		t.Fatalf("server hello = %x", response)
	}
	clientResult, err := client.HandleResponse(response)
	if err != nil {
		t.Fatal(err)
	}

	headerLen := 1 + 2 + CIDLen
	transcript := make([]byte, 0, len(expectedClientHello)+len(expectedServerHello))
	transcript = append(transcript, expectedClientHello...)
	transcript = append(transcript, expectedServerHello[:headerLen]...)
	transcript = append(transcript, expectedServerHello[headerLen:len(expectedServerHello)-MACLen]...)
	transcriptHash := sha256.Sum256(transcript)
	if string(transcriptHash[:]) != string(decodeHex(t, "77e072a2ecdd4b75031cc77baae055b73697c1333996ca1ee1ec7fc8d4a08cf4")) {
		t.Fatalf("transcript hash = %x", transcriptHash)
	}
	clientPrivate, err := ecdh.X25519().NewPrivateKey(decodeHex(t, "28292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f4041424344454647"))
	if err != nil {
		t.Fatal(err)
	}
	serverPrivate, err := ecdh.X25519().NewPrivateKey(decodeHex(t, "98999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7"))
	if err != nil {
		t.Fatal(err)
	}
	sharedSecret, err := clientPrivate.ECDH(serverPrivate.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	salt := append(append([]byte(nil), expectedClientHello[headerLen:headerLen+RandomLen]...), expectedServerHello[headerLen:headerLen+RandomLen]...)
	masterPRK, err := hkdf.Extract(sha256.New, sharedSecret, salt)
	if err != nil {
		t.Fatal(err)
	}
	master, err := hkdf.Expand(sha256.New, masterPRK, string(transcriptHash[:]), wire.KeyLen)
	if err != nil {
		t.Fatal(err)
	}
	clientToServer, err := hkdf.Expand(sha256.New, master, labelClientToServer, wire.KeyLen)
	if err != nil {
		t.Fatal(err)
	}
	serverToClient, err := hkdf.Expand(sha256.New, master, labelServerToClient, wire.KeyLen)
	if err != nil {
		t.Fatal(err)
	}
	if string(clientToServer) != string(decodeHex(t, "63db88ab8c666c337c163d6256976cac44cb54aacb0b654f00211adb79a3d42e")) {
		t.Fatalf("client to server key = %x", clientToServer)
	}
	if string(serverToClient) != string(decodeHex(t, "de568f46af54fbb597ec4e969e78af912692dec2bea197effdfec3c501b869a1")) {
		t.Fatalf("server to client key = %x", serverToClient)
	}

	clientSend, err := wire.NewCipher(clientToServer, wire.SuiteAES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	clientRecv, err := wire.NewCipher(serverToClient, wire.SuiteAES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	header := []byte{0x00, 0x04, 1, 2, 3, 4, 0x01}
	sealed := clientResult.Send.Seal(nil, header, 7, []byte("golden"))
	opened, err := clientSend.Open(nil, header, 7, sealed)
	if err != nil || string(opened) != "golden" {
		t.Fatalf("client send cipher mismatch: %v %q", err, opened)
	}
	serverSealed := clientRecv.Seal(nil, header, 9, []byte("golden reverse"))
	reverse, err := clientResult.Recv.Open(nil, header, 9, serverSealed)
	if err != nil || string(reverse) != "golden reverse" {
		t.Fatalf("client recv cipher mismatch: %v %q", err, reverse)
	}
	if clientResult.Suite != wire.SuiteAES256GCM {
		t.Fatalf("suite = %v", clientResult.Suite)
	}
	if serverResult.Features != FeatureAESGCM || clientResult.Features != FeatureAESGCM {
		t.Fatalf("features = %v / %v", clientResult.Features, serverResult.Features)
	}
	if clientResult.LocalID != serverResult.PeerID || clientResult.PeerID != serverResult.LocalID {
		t.Fatal("connection ids mismatch")
	}
	if clientResult.KeyID != credential.KeyID() || serverResult.KeyID != credential.KeyID() {
		t.Fatal("key id mismatch")
	}
	serverOpened, err := serverResult.Recv.Open(nil, header, 7, clientResult.Send.Seal(nil, header, 7, []byte("golden")))
	if err != nil || string(serverOpened) != "golden" {
		t.Fatalf("server recv mismatch: %v %q", err, serverOpened)
	}
}

func TestHandshakeFeaturesAndCiphers(t *testing.T) {
	credential := NewCredential("password")
	for _, testCase := range []struct {
		name           string
		clientFeatures Features
		serverFeatures Features
		negotiated     Features
		suite          wire.Suite
	}{
		{name: "chacha only", clientFeatures: 0, serverFeatures: FeatureAESGCM, negotiated: 0, suite: wire.SuiteChaCha20Poly1305},
		{name: "both aes", clientFeatures: FeatureAESGCM, serverFeatures: FeatureAESGCM, negotiated: FeatureAESGCM, suite: wire.SuiteAES256GCM},
		{name: "server fallback", clientFeatures: FeatureAESGCM, serverFeatures: 0, negotiated: 0, suite: wire.SuiteChaCha20Poly1305},
		{name: "client no aes", clientFeatures: 0, serverFeatures: 0, negotiated: 0, suite: wire.SuiteChaCha20Poly1305},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			pair := runHandshake(t, credential, testCase.clientFeatures, testCase.serverFeatures, ServerOptions{})
			if pair.clientResult.Features != testCase.negotiated {
				t.Fatalf("client negotiated %b, want %b", pair.clientResult.Features, testCase.negotiated)
			}
			if pair.serverResult.Features != testCase.negotiated {
				t.Fatalf("server negotiated %b, want %b", pair.serverResult.Features, testCase.negotiated)
			}
			if pair.clientResult.Suite != testCase.suite || pair.serverResult.Suite != testCase.suite {
				t.Fatalf("suite = %v / %v, want %v", pair.clientResult.Suite, pair.serverResult.Suite, testCase.suite)
			}
			if pair.clientResult.LocalID != pair.serverResult.PeerID || pair.clientResult.PeerID != pair.serverResult.LocalID {
				t.Fatal("connection ids mismatch")
			}
			verifyCiphers(t, pair)
		})
	}
}

func TestHandshakeIgnoresTransportAddress(t *testing.T) {
	credential := NewCredential("password")
	first := runHandshake(t, credential, FeatureAESGCM, FeatureAESGCM, ServerOptions{})
	second := runHandshake(t, credential, FeatureAESGCM, FeatureAESGCM, ServerOptions{})
	if string(first.response) != string(second.response) {
		t.Fatal("handshake is not deterministic given identical randomness")
	}
	if first.clientResult.LocalID != second.clientResult.LocalID || first.clientResult.PeerID != second.clientResult.PeerID {
		t.Fatal("connection ids changed between identical runs")
	}
}

func TestServerRejectsBadClientHello(t *testing.T) {
	credential := NewCredential("password")
	otherCredential := NewCredential("other password")
	server := NewServer(ServerOptions{
		Verifier: NewMemoryVerifier(credential),
		Features: FeatureAESGCM,
		Random:   newPatternReader(0x80),
	})
	newHello := func(t *testing.T, cred Credential) []byte {
		t.Helper()
		client, err := NewClientHandshake(ClientOptions{Credential: cred, Features: FeatureAESGCM, Random: newPatternReader(0x10)})
		if err != nil {
			t.Fatal(err)
		}
		return append([]byte(nil), client.Hello()...)
	}
	t.Run("unsupported version", func(t *testing.T) {
		packet := newHello(t, credential)
		binary.BigEndian.PutUint16(packet[1:3], 3)
		_, _, err := server.Accept(packet)
		if !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("err = %v", err)
		}
		if server.Stats().UnsupportedVersion != 1 {
			t.Fatalf("stats = %+v", server.Stats())
		}
	})
	t.Run("wrong message type", func(t *testing.T) {
		packet := newHello(t, credential)
		packet[0] = byte(wire.HandshakeServerHello) | 0xc0
		_, _, err := server.Accept(packet)
		if !errors.Is(err, ErrMalformed) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("tampered mac", func(t *testing.T) {
		packet := newHello(t, credential)
		packet[len(packet)-1] ^= 0xff
		_, _, err := server.Accept(packet)
		if !errors.Is(err, ErrAuthentication) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("unknown key id matches mac error", func(t *testing.T) {
		packet := newHello(t, otherCredential)
		_, _, err := server.Accept(packet)
		if !errors.Is(err, ErrAuthentication) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("tampered public key", func(t *testing.T) {
		packet := newHello(t, credential)
		headerLen := 1 + 2 + CIDLen
		packet[headerLen+RandomLen] ^= 0x01
		_, _, err := server.Accept(packet)
		if !errors.Is(err, ErrAuthentication) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("tampered features", func(t *testing.T) {
		packet := newHello(t, credential)
		headerLen := 1 + 2 + CIDLen
		packet[headerLen+clientFeaturesStart] ^= 0x01
		_, _, err := server.Accept(packet)
		if !errors.Is(err, ErrAuthentication) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("truncated", func(t *testing.T) {
		packet := newHello(t, credential)
		for _, length := range []int{0, 1, 3, 10, 11, 30, len(packet) - 1} {
			_, _, err := server.Accept(packet[:length])
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("length %d err = %v", length, err)
			}
		}
	})
	t.Run("trailing byte", func(t *testing.T) {
		packet := append(newHello(t, credential), 0)
		_, _, err := server.Accept(packet)
		if !errors.Is(err, ErrMalformed) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("reserved cid length", func(t *testing.T) {
		packet := newHello(t, credential)
		packet[0] |= 0x60
		_, _, err := server.Accept(packet)
		if !errors.Is(err, ErrMalformed) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("short cid", func(t *testing.T) {
		packet := newHello(t, credential)
		flags := byte(0x80) | byte(1)<<5 | byte(wire.HandshakeClientHello)
		shortened := []byte{flags, packet[1], packet[2], packet[3], packet[4], packet[5], packet[6]}
		shortened = append(shortened, packet[1+2+CIDLen:]...)
		_, _, err := server.Accept(shortened)
		if !errors.Is(err, ErrMalformed) {
			t.Fatalf("err = %v", err)
		}
	})
	stats := server.Stats()
	if stats.AuthFailures != 4 {
		t.Fatalf("auth failures = %d, stats = %+v", stats.AuthFailures, stats)
	}
	if stats.Accepted != 0 || stats.CacheHits != 0 || stats.Replays != 0 {
		t.Fatalf("unexpected stats = %+v", stats)
	}
}

func TestClientRejectsBadServerHello(t *testing.T) {
	credential := NewCredential("password")
	client := func(t *testing.T) (*ClientHandshake, []byte) {
		t.Helper()
		client, err := NewClientHandshake(ClientOptions{Credential: credential, Features: FeatureAESGCM, Random: newPatternReader(0x10)})
		if err != nil {
			t.Fatal(err)
		}
		server := NewServer(ServerOptions{Verifier: NewMemoryVerifier(credential), Features: FeatureAESGCM, Random: newPatternReader(0x80)})
		hs, _, err := server.Accept(client.Hello())
		if err != nil {
			t.Fatal(err)
		}
		response, _, err := hs.Respond()
		if err != nil {
			t.Fatal(err)
		}
		return client, response
	}
	t.Run("unsupported version", func(t *testing.T) {
		client, response := client(t)
		binary.BigEndian.PutUint16(response[1:3], 3)
		_, err := client.HandleResponse(response)
		if !errors.Is(err, ErrUnsupportedVersion) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("wrong message type", func(t *testing.T) {
		client, response := client(t)
		response[0] = 0xc0 | byte(wire.HandshakeClientHello)
		_, err := client.HandleResponse(response)
		if !errors.Is(err, ErrMalformed) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("tampered mac", func(t *testing.T) {
		client, response := client(t)
		response[len(response)-1] ^= 0x40
		_, err := client.HandleResponse(response)
		if !errors.Is(err, ErrAuthentication) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("tampered public key", func(t *testing.T) {
		client, response := client(t)
		headerLen := 1 + 2 + CIDLen
		response[headerLen+RandomLen+4] ^= 0x20
		_, err := client.HandleResponse(response)
		if !errors.Is(err, ErrAuthentication) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("tampered features", func(t *testing.T) {
		client, response := client(t)
		headerLen := 1 + 2 + CIDLen
		response[headerLen+serverFeaturesStart] = 0x00
		_, err := client.HandleResponse(response)
		if !errors.Is(err, ErrAuthentication) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("truncated", func(t *testing.T) {
		client, response := client(t)
		for _, length := range []int{0, 1, 5, 11, 40, len(response) - 1} {
			_, err := client.HandleResponse(response[:length])
			if !errors.Is(err, ErrMalformed) {
				t.Fatalf("length %d err = %v", length, err)
			}
		}
	})
	t.Run("trailing byte", func(t *testing.T) {
		client, response := client(t)
		_, err := client.HandleResponse(append(append([]byte(nil), response...), 0))
		if !errors.Is(err, ErrMalformed) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("unoffered feature", func(t *testing.T) {
		client, err := NewClientHandshake(ClientOptions{Credential: credential, Features: 0, Random: newPatternReader(0x10)})
		if err != nil {
			t.Fatal(err)
		}
		server := NewServer(ServerOptions{Verifier: NewMemoryVerifier(credential), Features: 0, Random: newPatternReader(0x80)})
		hs, _, err := server.Accept(client.Hello())
		if err != nil {
			t.Fatal(err)
		}
		response, _, err := hs.Respond()
		if err != nil {
			t.Fatal(err)
		}
		headerLen := 1 + 2 + CIDLen
		bodyPrefix := append([]byte(nil), response[headerLen:len(response)-MACLen]...)
		bodyPrefix[serverFeaturesStart] = byte(FeatureAESGCM)
		transcript := append(append(append([]byte(nil), client.Hello()...), response[:headerLen]...), bodyPrefix...)
		tampered := append(append(append([]byte(nil), response[:headerLen]...), bodyPrefix...), credential.Sign(transcript)...)
		_, err = client.HandleResponse(tampered)
		if !errors.Is(err, ErrUnofferedFeatures) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("low order public key", func(t *testing.T) {
		client, response := client(t)
		headerLen := 1 + 2 + CIDLen
		bodyPrefix := append([]byte(nil), response[headerLen:len(response)-MACLen]...)
		clear(bodyPrefix[serverPublicKeyStart : serverPublicKeyStart+PublicKeyLen])
		transcript := append(append(append([]byte(nil), client.Hello()...), response[:headerLen]...), bodyPrefix...)
		tampered := append(append(append([]byte(nil), response[:headerLen]...), bodyPrefix...), credential.Sign(transcript)...)
		_, err := client.HandleResponse(tampered)
		if !errors.Is(err, ErrAuthentication) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("closed handshake", func(t *testing.T) {
		client, response := client(t)
		client.Close()
		_, err := client.HandleResponse(response)
		if !errors.Is(err, ErrHandshakeClosed) {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestSupportedFeaturesMatchesHardware(t *testing.T) {
	expected := Features(0)
	if aesGCMHardwareAvailable() {
		expected = FeatureAESGCM
	}
	if got := SupportedFeatures(); got != expected {
		t.Fatalf("supported features = %b, want %b", got, expected)
	}
}
