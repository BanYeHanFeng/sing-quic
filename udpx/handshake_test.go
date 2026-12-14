package udpx

import (
	"encoding/binary"
	"testing"
)

func testHandshake(t *testing.T, credential Credential, clientFeatures, serverFeatures Features) (handshakeResult, handshakeResult) {
	t.Helper()
	client, err := newClientHandshake(credential, clientFeatures)
	if err != nil {
		t.Fatal(err)
	}
	server, err := newServerHandshake(client.hello(), testVerifier{credential: credential}, serverFeatures)
	if err != nil {
		t.Fatal(err)
	}
	packetHeader, err := parseHeader(server.hello())
	if err != nil {
		t.Fatal(err)
	}
	clientResult, err := client.handleResponse(server.hello(), packetHeader)
	if err != nil {
		t.Fatal(err)
	}
	serverResult, err := server.keys()
	if err != nil {
		t.Fatal(err)
	}
	return clientResult, serverResult
}

func TestHandshakeNegotiatesFeatures(t *testing.T) {
	credential := NewCredential("password")
	const feature Features = 1 << 0
	const other Features = 1 << 3
	for _, testCase := range []struct {
		name       string
		client     Features
		server     Features
		negotiated Features
	}{
		{name: "both sides", client: feature | other, server: feature, negotiated: feature},
		{name: "client only", client: feature, server: 0, negotiated: 0},
		{name: "server only", client: 0, server: feature, negotiated: 0},
		{name: "neither side", client: 0, server: 0, negotiated: 0},
	} {
		t.Run(testCase.name, func(t *testing.T) {
			clientResult, serverResult := testHandshake(t, credential, testCase.client, testCase.server)
			if clientResult.features != testCase.negotiated {
				t.Fatalf("the client negotiated %b, want %b", clientResult.features, testCase.negotiated)
			}
			if serverResult.features != testCase.negotiated {
				t.Fatalf("the server negotiated %b, want %b", serverResult.features, testCase.negotiated)
			}
			if clientResult.peerID != serverResult.localID || serverResult.peerID != clientResult.localID {
				t.Fatal("the handshake mixed up the connection ids")
			}
		})
	}
}

func TestClientRejectsUnofferedFeatures(t *testing.T) {
	credential := NewCredential("password")
	const feature Features = 1 << 0
	offerer, err := newClientHandshake(credential, feature)
	if err != nil {
		t.Fatal(err)
	}
	server, err := newServerHandshake(offerer.hello(), testVerifier{credential: credential}, feature)
	if err != nil {
		t.Fatal(err)
	}
	packetHeader, err := parseHeader(server.hello())
	if err != nil {
		t.Fatal(err)
	}
	client, err := newClientHandshake(credential, 0)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.handleResponse(server.hello(), packetHeader)
	if err != errHandshakeFeatures {
		t.Fatalf("a client that offered nothing accepted the answer with %v", err)
	}
}

func TestHandshakeRejectsOtherVersions(t *testing.T) {
	credential := NewCredential("password")
	client, err := newClientHandshake(credential, 0)
	if err != nil {
		t.Fatal(err)
	}
	hello := append([]byte(nil), client.hello()...)
	binary.BigEndian.PutUint16(hello[headerLen+1:], version+1)
	_, err = newServerHandshake(hello, testVerifier{credential: credential}, 0)
	if err != errUnsupportedVersion {
		t.Fatalf("the server accepted a hello of version %d: %v", version+1, err)
	}
	server, err := newServerHandshake(client.hello(), testVerifier{credential: credential}, 0)
	if err != nil {
		t.Fatal(err)
	}
	response := append([]byte(nil), server.hello()...)
	binary.BigEndian.PutUint16(response[headerLen+1:], version+1)
	packetHeader, err := parseHeader(response)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.handleResponse(response, packetHeader)
	if err != errUnsupportedVersion {
		t.Fatalf("the client accepted an answer of version %d: %v", version+1, err)
	}
}
