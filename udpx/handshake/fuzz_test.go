package handshake

import (
	"testing"
)

func FuzzClientHello(f *testing.F) {
	credential := NewCredential("fuzz password")
	server := NewServer(ServerOptions{
		Verifier:          NewMemoryVerifier(credential),
		Features:          FeatureAESGCM,
		Random:            newPatternReader(0x80),
		ResponseCacheSize: 16,
		ReplayCacheSize:   64,
	})
	validClient, err := NewClientHandshake(ClientOptions{
		Credential: credential,
		Features:   FeatureAESGCM,
		Random:     newPatternReader(0x10),
	})
	if err != nil {
		f.Fatal(err)
	}
	f.Add(validClient.Hello())
	f.Add([]byte{})
	f.Add([]byte{0xc0, 0x00, 0x02})
	f.Fuzz(func(t *testing.T, data []byte) {
		handshake, cached, err := server.Accept(data)
		if err != nil {
			if handshake != nil || cached != nil {
				t.Fatalf("error %v returned with state", err)
			}
			return
		}
		if handshake != nil {
			handshake.Close()
		}
		if cached != nil && len(cached) > 1+2+CIDLen+serverHelloMinLen+8 {
			t.Fatalf("cached response too large: %d", len(cached))
		}
	})
}

func FuzzServerHello(f *testing.F) {
	credential := NewCredential("fuzz password")
	server := NewServer(ServerOptions{
		Verifier: NewMemoryVerifier(credential),
		Features: FeatureAESGCM,
		Random:   newPatternReader(0x80),
	})
	newClient := func() *ClientHandshake {
		client, err := NewClientHandshake(ClientOptions{
			Credential: credential,
			Features:   FeatureAESGCM,
			Random:     newPatternReader(0x10),
		})
		if err != nil {
			f.Fatal(err)
		}
		return client
	}
	client := newClient()
	response, _, err := server.Handle(client.Hello())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(response)
	f.Add([]byte{})
	f.Add([]byte{0xc1, 0x00, 0x02})
	f.Fuzz(func(t *testing.T, data []byte) {
		result, err := client.HandleResponse(data)
		if err == nil {
			if result == nil || result.Send == nil || result.Recv == nil {
				t.Fatal("nil result")
			}
			client = newClient()
		}
	})
}
