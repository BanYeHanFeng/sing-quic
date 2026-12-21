package handshake

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"testing"
	"time"
)

func TestClientRunSuccess(t *testing.T) {
	credential := NewCredential("password")
	server := NewServer(ServerOptions{
		Verifier: NewMemoryVerifier(credential),
		Features: FeatureAESGCM,
		Random:   newPatternReader(0x80),
	})
	client, err := NewClientHandshake(ClientOptions{
		Credential: credential,
		Features:   FeatureAESGCM,
		Random:     newPatternReader(0x10),
	})
	if err != nil {
		t.Fatal(err)
	}
	responses := make(chan []byte, 4)
	sends := 0
	var serverResult *Result
	send := func(packet []byte) error {
		sends++
		hs, _, err := server.Accept(packet)
		if err != nil {
			return err
		}
		if hs == nil {
			return nil
		}
		response, result, err := hs.Respond()
		if err != nil {
			return err
		}
		serverResult = result
		responses <- response
		return nil
	}
	result, err := client.Run(context.Background(), send, responses)
	if err != nil {
		t.Fatal(err)
	}
	if sends != 1 {
		t.Fatalf("sends = %d", sends)
	}
	if serverResult == nil {
		t.Fatal("server result missing")
	}
	pair := handshakePair{clientResult: result, serverResult: serverResult}
	verifyCiphers(t, pair)
}

func TestClientRunIgnoresInvalidResponse(t *testing.T) {
	credential := NewCredential("password")
	server := NewServer(ServerOptions{
		Verifier: NewMemoryVerifier(credential),
		Features: FeatureAESGCM,
		Random:   newPatternReader(0x80),
	})
	client, err := NewClientHandshake(ClientOptions{
		Credential:        credential,
		Features:          FeatureAESGCM,
		Random:            newPatternReader(0x10),
		InitialRetransmit: 20 * time.Millisecond,
		MaxRetransmit:     40 * time.Millisecond,
		Timeout:           time.Second,
	})
	if err != nil {
		t.Fatal(err)
	}
	responses := make(chan []byte, 4)
	responses <- []byte{0xc0, 0x00, 0x02, 1, 2}
	send := func(packet []byte) error {
		hs, _, err := server.Accept(packet)
		if err != nil {
			return err
		}
		if hs == nil {
			return nil
		}
		response, _, err := hs.Respond()
		if err != nil {
			return err
		}
		go func() {
			time.Sleep(10 * time.Millisecond)
			responses <- response
		}()
		return nil
	}
	result, err := client.Run(context.Background(), send, responses)
	if err != nil {
		t.Fatal(err)
	}
	if result == nil {
		t.Fatal("nil result")
	}
}

func TestClientRunTimeoutAndRetransmit(t *testing.T) {
	credential := NewCredential("password")
	client, err := NewClientHandshake(ClientOptions{
		Credential:        credential,
		Features:          FeatureAESGCM,
		Random:            newPatternReader(0x10),
		Timeout:           260 * time.Millisecond,
		InitialRetransmit: 40 * time.Millisecond,
		MaxRetransmit:     80 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	var sendTimes []time.Time
	send := func(packet []byte) error {
		if string(packet) != string(client.hello) {
			t.Errorf("retransmitted packet changed")
		}
		mu.Lock()
		sendTimes = append(sendTimes, time.Now())
		mu.Unlock()
		return nil
	}
	recv := make(chan []byte)
	start := time.Now()
	result, err := client.Run(context.Background(), send, recv)
	elapsed := time.Since(start)
	if result != nil {
		t.Fatal("unexpected result")
	}
	if !errors.Is(err, ErrHandshakeTimeout) {
		t.Fatalf("err = %v", err)
	}
	if elapsed < 240*time.Millisecond || elapsed > 2*time.Second {
		t.Fatalf("elapsed = %v", elapsed)
	}
	mu.Lock()
	times := append([]time.Time(nil), sendTimes...)
	mu.Unlock()
	if len(times) < 4 {
		t.Fatalf("sends = %d, want retransmits", len(times))
	}
	firstInterval := times[1].Sub(times[0])
	if firstInterval < 30*time.Millisecond {
		t.Fatalf("first retransmit interval = %v", firstInterval)
	}
	secondInterval := times[2].Sub(times[1])
	if secondInterval < 70*time.Millisecond {
		t.Fatalf("second retransmit interval = %v, want backoff", secondInterval)
	}
	thirdInterval := times[3].Sub(times[2])
	if thirdInterval < 70*time.Millisecond || thirdInterval > 200*time.Millisecond {
		t.Fatalf("third retransmit interval = %v, want capped backoff", thirdInterval)
	}
}

func TestClientRunCancel(t *testing.T) {
	credential := NewCredential("password")
	client, err := NewClientHandshake(ClientOptions{
		Credential: credential,
		Features:   FeatureAESGCM,
		Random:     newPatternReader(0x10),
		Timeout:    time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	start := time.Now()
	_, err = client.Run(ctx, func([]byte) error { return nil }, make(chan []byte))
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("cancel did not stop the handshake promptly")
	}
}

func TestClientRunClosedChannel(t *testing.T) {
	credential := NewCredential("password")
	client, err := NewClientHandshake(ClientOptions{
		Credential: credential,
		Features:   FeatureAESGCM,
		Random:     newPatternReader(0x10),
		Timeout:    time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	recv := make(chan []byte)
	close(recv)
	_, err = client.Run(context.Background(), func([]byte) error { return nil }, recv)
	if !errors.Is(err, ErrHandshakeClosed) {
		t.Fatalf("err = %v", err)
	}
}

func TestClientRunNilSend(t *testing.T) {
	credential := NewCredential("password")
	client, err := NewClientHandshake(ClientOptions{Credential: credential, Random: newPatternReader(0x10)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.Run(context.Background(), nil, nil); err == nil {
		t.Fatal("nil send function accepted")
	}
}

func TestClientRunReleasesGoroutines(t *testing.T) {
	credential := NewCredential("password")
	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	before := runtime.NumGoroutine()
	for i := 0; i < 16; i++ {
		client, err := NewClientHandshake(ClientOptions{
			Credential:        credential,
			Features:          FeatureAESGCM,
			Random:            newPatternReader(byte(i)),
			Timeout:           15 * time.Millisecond,
			InitialRetransmit: 5 * time.Millisecond,
			MaxRetransmit:     10 * time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := client.Run(context.Background(), func([]byte) error { return nil }, make(chan []byte)); !errors.Is(err, ErrHandshakeTimeout) {
			t.Fatalf("err = %v", err)
		}
	}
	runtime.GC()
	time.Sleep(50 * time.Millisecond)
	after := runtime.NumGoroutine()
	if after > before+2 {
		t.Fatalf("goroutines leaked: before %d, after %d", before, after)
	}
}
