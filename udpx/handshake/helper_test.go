package handshake

import (
	"encoding/hex"
	"io"
	"testing"
)

type patternReader struct {
	next byte
}

func newPatternReader(start byte) io.Reader {
	return &patternReader{next: start}
}

func (r *patternReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = r.next
		r.next++
	}
	return len(p), nil
}

func decodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("decode hex: %v", err)
	}
	return b
}

type handshakePair struct {
	clientResult *Result
	serverResult *Result
	response     []byte
}

func runHandshake(t *testing.T, credential Credential, clientFeatures, serverFeatures Features, serverOptions ServerOptions) handshakePair {
	t.Helper()
	client, err := NewClientHandshake(ClientOptions{
		Credential: credential,
		Features:   clientFeatures,
		Random:     newPatternReader(0x10),
	})
	if err != nil {
		t.Fatalf("new client handshake: %v", err)
	}
	if serverOptions.Verifier == nil {
		serverOptions.Verifier = NewMemoryVerifier(credential)
	}
	if serverOptions.Features == 0 {
		serverOptions.Features = serverFeatures
	}
	if serverOptions.Random == nil {
		serverOptions.Random = newPatternReader(0x80)
	}
	server := NewServer(serverOptions)
	handshake, cached, err := server.Accept(client.Hello())
	if err != nil {
		t.Fatalf("accept client hello: %v", err)
	}
	if handshake == nil {
		t.Fatalf("unexpected cached response: %x", cached)
	}
	response, serverResult, err := handshake.Respond()
	if err != nil {
		t.Fatalf("respond: %v", err)
	}
	clientResult, err := client.HandleResponse(response)
	if err != nil {
		t.Fatalf("handle server hello: %v", err)
	}
	return handshakePair{clientResult: clientResult, serverResult: serverResult, response: response}
}

func verifyCiphers(t *testing.T, pair handshakePair) {
	t.Helper()
	header := []byte{0x00, 0x04, 1, 2, 3, 4, 0x01}
	for packetNumber := uint64(0); packetNumber < 3; packetNumber++ {
		clientSealed := pair.clientResult.Send.Seal(nil, header, packetNumber, []byte("client to server"))
		serverPlain, err := pair.serverResult.Recv.Open(nil, header, packetNumber, clientSealed)
		if err != nil {
			t.Fatalf("server open client packet: %v", err)
		}
		if string(serverPlain) != "client to server" {
			t.Fatalf("client plaintext = %q", serverPlain)
		}
		if _, err := pair.serverResult.Send.Open(nil, header, packetNumber, clientSealed); err == nil {
			t.Fatal("the reverse direction accepted the client packet")
		}
		serverSealed := pair.serverResult.Send.Seal(nil, header, packetNumber, []byte("server to client"))
		clientPlain, err := pair.clientResult.Recv.Open(nil, header, packetNumber, serverSealed)
		if err != nil {
			t.Fatalf("client open server packet: %v", err)
		}
		if string(clientPlain) != "server to client" {
			t.Fatalf("server plaintext = %q", clientPlain)
		}
	}
}
