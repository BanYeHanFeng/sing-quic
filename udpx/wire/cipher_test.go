package wire

import (
	"bytes"
	"errors"
	"sync"
	"testing"
)

func testKey(seed byte) []byte {
	key := make([]byte, KeyLen)
	for index := range key {
		key[index] = seed + byte(index)
	}
	return key
}

func TestCipherSuites(t *testing.T) {
	for _, suite := range []Suite{SuiteChaCha20Poly1305, SuiteAES256GCM} {
		cipher, err := NewCipher(testKey(1), suite)
		if err != nil {
			t.Fatal(err)
		}
		if cipher.Overhead() != TagLen {
			t.Fatalf("suite %d overhead %d", suite, cipher.Overhead())
		}
		header := []byte{0x58, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0x2a}
		payload := []byte("hello udpx")
		for _, packetNumber := range []uint64{0, 1, 0x0102030405060708} {
			sealed := cipher.Seal(nil, header, packetNumber, payload)
			if len(sealed) != len(payload)+TagLen {
				t.Fatalf("sealed %d bytes", len(sealed))
			}
			opened, err := cipher.Open(nil, header, packetNumber, sealed)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(opened, payload) {
				t.Fatal("the payload changed")
			}
		}
	}
}

func TestCipherRejects(t *testing.T) {
	cipher, err := NewCipher(testKey(1), SuiteChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	header := []byte{0x58, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0x2a}
	payload := []byte("hello udpx")
	sealed := cipher.Seal(nil, header, 7, payload)

	tamperedPayload := bytes.Clone(sealed)
	tamperedPayload[0] ^= 0xff
	if _, err := cipher.Open(nil, header, 7, tamperedPayload); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("tampered payload: %v", err)
	}

	tamperedHeader := bytes.Clone(header)
	tamperedHeader[len(tamperedHeader)-1] ^= 0x01
	if _, err := cipher.Open(nil, tamperedHeader, 7, sealed); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("tampered header: %v", err)
	}

	if _, err := cipher.Open(nil, header, 8, sealed); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("wrong packet number: %v", err)
	}

	truncated := sealed[:TagLen-1]
	if _, err := cipher.Open(nil, header, 7, truncated); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("truncated ciphertext: %v", err)
	}
	if _, err := cipher.Open(nil, header, 7, nil); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("empty ciphertext: %v", err)
	}

	otherKeyCipher, err := NewCipher(testKey(2), SuiteChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := otherKeyCipher.Open(nil, header, 7, sealed); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("wrong key: %v", err)
	}

	aesCipher, err := NewCipher(testKey(1), SuiteAES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := aesCipher.Open(nil, header, 7, sealed); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("wrong suite: %v", err)
	}
}

func TestCipherRejectsInvalidInput(t *testing.T) {
	for _, length := range []int{0, 16, 31, 33} {
		if _, err := NewCipher(make([]byte, length), SuiteChaCha20Poly1305); !errors.Is(err, ErrInvalidKeyLength) {
			t.Fatalf("key of %d bytes: %v", length, err)
		}
	}
	if _, err := NewCipher(testKey(1), Suite(99)); !errors.Is(err, ErrUnknownSuite) {
		t.Fatal("unknown suite accepted")
	}
	key, err := GenerateKey()
	if err != nil {
		t.Fatal(err)
	}
	if len(key) != KeyLen {
		t.Fatalf("generated key of %d bytes", len(key))
	}
}

func TestCipherAppendsAndUsesHeaderAsAAD(t *testing.T) {
	cipher, err := NewCipher(testKey(3), SuiteChaCha20Poly1305)
	if err != nil {
		t.Fatal(err)
	}
	header := []byte{0x00, 0x07}
	prefix := []byte("prefix")
	sealed := cipher.Seal(append([]byte(nil), prefix...), header, 1, []byte{0x01, 0x00})
	if !bytes.HasPrefix(sealed, prefix) {
		t.Fatal("Seal did not append to dst")
	}
	if len(sealed) != len(prefix)+2+TagLen {
		t.Fatalf("sealed %d bytes", len(sealed))
	}
	payload, err := cipher.Open(append([]byte(nil), prefix...), header, 1, sealed[len(prefix):])
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(payload, prefix) || !bytes.Equal(payload[len(prefix):], []byte{0x01, 0x00}) {
		t.Fatalf("opened %x", payload)
	}
}

func TestCipherConcurrent(t *testing.T) {
	cipher, err := NewCipher(testKey(4), SuiteAES256GCM)
	if err != nil {
		t.Fatal(err)
	}
	header := []byte{0x58, 1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0x2a}
	payload := bytes.Repeat([]byte("x"), 64)
	sealed := cipher.Seal(nil, header, 42, payload)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 100 {
				opened, err := cipher.Open(nil, header, 42, sealed)
				if err != nil {
					errs <- err
					return
				}
				if !bytes.Equal(opened, payload) {
					errs <- errors.New("payload changed")
					return
				}
				resealed := cipher.Seal(nil, header, 42, opened)
				if !bytes.Equal(resealed, sealed) {
					errs <- errors.New("ciphertext changed")
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
}
