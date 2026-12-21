package handshake

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeClock struct {
	mu  sync.Mutex
	now time.Time
}

func newFakeClock() *fakeClock {
	return &fakeClock{now: time.Unix(1700000000, 0)}
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func newTestHello(t *testing.T, credential Credential, start byte) ([]byte, *ClientHandshake) {
	t.Helper()
	client, err := NewClientHandshake(ClientOptions{
		Credential: credential,
		Features:   FeatureAESGCM,
		Random:     newPatternReader(start),
	})
	if err != nil {
		t.Fatal(err)
	}
	return client.Hello(), client
}

func TestServerResponseCacheAndReplay(t *testing.T) {
	credential := NewCredential("password")
	clock := newFakeClock()
	server := NewServer(ServerOptions{
		Verifier:          NewMemoryVerifier(credential),
		Features:          FeatureAESGCM,
		Random:            newPatternReader(0x80),
		Now:               clock.Now,
		ResponseTTL:       10 * time.Second,
		ReplayTTL:         30 * time.Second,
		ResponseCacheSize: 16,
		ReplayCacheSize:   16,
	})
	hello, client := newTestHello(t, credential, 0x10)
	handshake, cached, err := server.Accept(hello)
	if err != nil || handshake == nil || cached != nil {
		t.Fatalf("accept: %v %v %v", handshake, cached, err)
	}
	response, serverResult, err := handshake.Respond()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := client.HandleResponse(response); err != nil {
		t.Fatal(err)
	}
	stats := server.Stats()
	if stats.Accepted != 1 {
		t.Fatalf("stats = %+v", stats)
	}
	handshake, cached, err = server.Accept(hello)
	if err != nil || handshake != nil || cached == nil {
		t.Fatalf("duplicate accept: %v %v %v", handshake, cached, err)
	}
	if string(cached) != string(response) {
		t.Fatal("cached response differs from the original")
	}
	if stats := server.Stats(); stats.CacheHits != 1 || stats.Accepted != 1 {
		t.Fatalf("stats = %+v", stats)
	}
	cached[0] ^= 0xff
	_, cachedAgain, err := server.Accept(hello)
	if err != nil || cachedAgain == nil || string(cachedAgain) != string(response) {
		t.Fatal("cache entry was corrupted by the returned copy")
	}
	clock.Advance(11 * time.Second)
	handshake, cached, err = server.Accept(hello)
	if !errors.Is(err, ErrReplay) || handshake != nil || cached != nil {
		t.Fatalf("replay accept: %v %v %v", handshake, cached, err)
	}
	stats = server.Stats()
	if stats.Replays != 1 || stats.Accepted != 1 {
		t.Fatalf("stats after replay = %+v", stats)
	}
	clock.Advance(20 * time.Second)
	handshake, _, err = server.Accept(hello)
	if err != nil || handshake == nil {
		t.Fatalf("accept after replay ttl: %v %v", handshake, err)
	}
	if _, serverResult2, err := handshake.Respond(); err != nil || serverResult2 == nil {
		t.Fatalf("respond after replay ttl: %v", err)
	}
	if stats := server.Stats(); stats.Accepted != 2 {
		t.Fatalf("stats = %+v", stats)
	}
	_ = serverResult
}

func TestServerResponseCacheCapacity(t *testing.T) {
	credential := NewCredential("password")
	clock := newFakeClock()
	server := NewServer(ServerOptions{
		Verifier:          NewMemoryVerifier(credential),
		Features:          FeatureAESGCM,
		Random:            newPatternReader(0x80),
		Now:               clock.Now,
		ResponseTTL:       10 * time.Second,
		ReplayTTL:         30 * time.Second,
		ResponseCacheSize: 2,
		ReplayCacheSize:   16,
	})
	hellos := make([][]byte, 0, 3)
	for i := byte(0); i < 3; i++ {
		hello, _ := newTestHello(t, credential, 0x10+i*0x40)
		hellos = append(hellos, hello)
		response, result, err := server.Handle(hello)
		if err != nil || result == nil || response == nil {
			t.Fatalf("handle %d: %v", i, err)
		}
		server.mu.Lock()
		cached := len(server.responses)
		server.mu.Unlock()
		if cached > 2 {
			t.Fatalf("response cache grew to %d", cached)
		}
	}
	if stats := server.Stats(); stats.CacheEvictions == 0 {
		t.Fatalf("stats = %+v", stats)
	}
	hs, cached, err := server.Accept(hellos[2])
	if err != nil || hs != nil || cached == nil {
		t.Fatalf("newest cache entry missing: %v %v %v", hs, cached, err)
	}
	_, _, err = server.Accept(hellos[0])
	if !errors.Is(err, ErrReplay) {
		t.Fatalf("evicted entry err = %v", err)
	}
}

func TestServerReplayCacheCapacity(t *testing.T) {
	credential := NewCredential("password")
	clock := newFakeClock()
	server := NewServer(ServerOptions{
		Verifier:          NewMemoryVerifier(credential),
		Features:          FeatureAESGCM,
		Random:            newPatternReader(0x80),
		Now:               clock.Now,
		ResponseTTL:       10 * time.Second,
		ReplayTTL:         30 * time.Second,
		ResponseCacheSize: 16,
		ReplayCacheSize:   2,
	})
	for i := byte(0); i < 3; i++ {
		hello, _ := newTestHello(t, credential, 0x10+i*0x40)
		hs, _, err := server.Accept(hello)
		if err != nil || hs == nil {
			t.Fatalf("accept %d: %v", i, err)
		}
		hs.Close()
		server.mu.Lock()
		entries := len(server.replays)
		server.mu.Unlock()
		if entries > 2 {
			t.Fatalf("replay cache grew to %d", entries)
		}
	}
	if stats := server.Stats(); stats.ReplayEvictions == 0 {
		t.Fatalf("stats = %+v", stats)
	}
	if stats := server.Stats(); stats.Accepted != 0 {
		t.Fatalf("aborted handshakes counted as accepted: %+v", stats)
	}
}

func TestServerConcurrentLimit(t *testing.T) {
	credential := NewCredential("password")
	server := NewServer(ServerOptions{
		Verifier:      NewMemoryVerifier(credential),
		Features:      FeatureAESGCM,
		Random:        newPatternReader(0x80),
		MaxConcurrent: 1,
	})
	hello1, _ := newTestHello(t, credential, 0x10)
	hello2, _ := newTestHello(t, credential, 0x50)
	slot, cached, err := server.Accept(hello1)
	if err != nil || slot == nil || cached != nil {
		t.Fatalf("accept 1: %v %v %v", slot, cached, err)
	}
	if hs, cached, err := server.Accept(hello2); !errors.Is(err, ErrBusy) || hs != nil || cached != nil {
		t.Fatalf("accept 2: %v %v %v", hs, cached, err)
	}
	if stats := server.Stats(); stats.Busy != 1 || stats.Accepted != 0 {
		t.Fatalf("stats = %+v", stats)
	}
	slot.Close()
	slot.Close()
	if _, _, err := slot.Respond(); !errors.Is(err, ErrHandshakeClosed) {
		t.Fatalf("respond after close = %v", err)
	}
	slot2, _, err := server.Accept(hello2)
	if err != nil || slot2 == nil {
		t.Fatalf("accept after close: %v %v", slot2, err)
	}
	response, result, err := slot2.Respond()
	if err != nil || result == nil || response == nil {
		t.Fatalf("respond 2: %v", err)
	}
	if _, _, err := slot2.Respond(); !errors.Is(err, ErrHandshakeClosed) {
		t.Fatalf("second respond = %v", err)
	}
	slot2.Close()
	hello3, _ := newTestHello(t, credential, 0x90)
	slot3, _, err := server.Accept(hello3)
	if err != nil || slot3 == nil {
		t.Fatalf("accept 3: %v %v", slot3, err)
	}
	slot3.Close()
}

func TestServerConcurrentHandshakes(t *testing.T) {
	credential := NewCredential("password")
	server := NewServer(ServerOptions{
		Verifier:      NewMemoryVerifier(credential),
		Features:      FeatureAESGCM,
		Random:        newPatternReader(0x80),
		MaxConcurrent: 8,
	})
	var accepted, busy atomic.Uint64
	var wg sync.WaitGroup
	for i := 0; i < 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			client, err := NewClientHandshake(ClientOptions{
				Credential: credential,
				Features:   FeatureAESGCM,
				Random:     newPatternReader(byte(i)),
			})
			if err != nil {
				t.Errorf("new client: %v", err)
				return
			}
			hs, cached, err := server.Accept(client.Hello())
			if err != nil {
				if !errors.Is(err, ErrBusy) {
					t.Errorf("accept: %v", err)
					return
				}
				busy.Add(1)
				return
			}
			if hs == nil {
				response := cached
				if _, err := client.HandleResponse(response); err != nil {
					t.Errorf("cached response: %v", err)
				}
				return
			}
			response, _, err := hs.Respond()
			if err != nil {
				t.Errorf("respond: %v", err)
				return
			}
			if _, err := client.HandleResponse(response); err != nil {
				t.Errorf("client response: %v", err)
				return
			}
			accepted.Add(1)
		}(i)
	}
	wg.Wait()
	if accepted.Load() == 0 {
		t.Fatal("no concurrent handshake succeeded")
	}
	hello, _ := newTestHello(t, credential, 0xfe)
	slot, _, err := server.Accept(hello)
	if err != nil || slot == nil {
		t.Fatalf("accept after concurrent load: %v %v", slot, err)
	}
	slot.Close()
	stats := server.Stats()
	if stats.Accepted != accepted.Load() {
		t.Fatalf("accepted counter = %d, want %d", stats.Accepted, accepted.Load())
	}
	if stats.Busy != busy.Load() {
		t.Fatalf("busy counter = %d, want %d", stats.Busy, busy.Load())
	}
}

func TestMemoryVerifierHotUpdate(t *testing.T) {
	credentialA := NewCredential("user a")
	credentialB := NewCredential("user b")
	credentialC := NewCredential("user c")
	verifier := NewMemoryVerifier(credentialA, credentialB)
	stop := make(chan struct{})
	var writer sync.WaitGroup
	writer.Add(1)
	go func() {
		defer writer.Done()
		for {
			select {
			case <-stop:
				return
			default:
			}
			verifier.Replace(credentialA, credentialB, credentialC)
			verifier.Replace(credentialB, credentialA)
		}
	}()
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			credential := credentialA
			if i%2 == 1 {
				credential = credentialB
			}
			for iteration := 0; iteration < 8; iteration++ {
				client, err := NewClientHandshake(ClientOptions{
					Credential: credential,
					Features:   FeatureAESGCM,
					Random:     newPatternReader(byte(i*16 + iteration)),
				})
				if err != nil {
					t.Errorf("new client: %v", err)
					return
				}
				server := NewServer(ServerOptions{Verifier: verifier, Features: FeatureAESGCM, Random: newPatternReader(0x80)})
				response, result, err := server.Handle(client.Hello())
				if err != nil || result == nil {
					t.Errorf("handle: %v", err)
					return
				}
				if _, err := client.HandleResponse(response); err != nil {
					t.Errorf("client response: %v", err)
					return
				}
			}
		}(i)
	}
	wg.Wait()
	close(stop)
	writer.Wait()
	verifier.Replace(credentialC)
	client, err := NewClientHandshake(ClientOptions{Credential: credentialA, Features: FeatureAESGCM, Random: newPatternReader(0x11)})
	if err != nil {
		t.Fatal(err)
	}
	server := NewServer(ServerOptions{Verifier: verifier, Features: FeatureAESGCM, Random: newPatternReader(0x80)})
	if _, _, err := server.Accept(client.Hello()); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("removed user err = %v", err)
	}
}
