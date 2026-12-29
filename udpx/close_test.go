package udpx

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/udpx/engine"
	E "github.com/sagernet/sing/common/exceptions"
	M "github.com/sagernet/sing/common/metadata"
)

func TestNormalizeCloseError(t *testing.T) {
	testCases := []struct {
		name string
		err  error
		want error
	}{
		{"nil", nil, nil},
		{"probe timeout", engine.ErrProbeTimeout, net.ErrClosed},
		{"session reset", engine.ErrSessionReset, net.ErrClosed},
		{"idle timeout", engine.ErrIdleTimeout, net.ErrClosed},
		{"peer idle timeout", &engine.PeerCloseError{Code: engine.CloseCodeIdleTimeout}, net.ErrClosed},
		{"peer normal close", &engine.PeerCloseError{Code: engine.CloseCodeNormal}, net.ErrClosed},
		{"wrapped probe timeout", E.Cause(engine.ErrProbeTimeout, "write request"), net.ErrClosed},
		{"protocol error", engine.ErrProtocolError, engine.ErrProtocolError},
		{"deadline exceeded", os.ErrDeadlineExceeded, os.ErrDeadlineExceeded},
		{"context canceled", context.Canceled, context.Canceled},
		{"context deadline", context.DeadlineExceeded, context.DeadlineExceeded},
	}
	for _, testCase := range testCases {
		if got := normalizeCloseError(testCase.err); got != testCase.want {
			t.Fatalf("%s: got %v, want %v", testCase.name, got, testCase.want)
		}
	}
}

func TestConnectionCloseCauseIsNormalized(t *testing.T) {
	client, handler := testSetup(t, "password")
	ctx := testContext(t, 20*time.Second)
	conn, err := client.DialConn(ctx, M.ParseSocksaddr("example.com:80"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = handler.connection(t, ctx)
	client.access.Lock()
	current := client.session
	client.access.Unlock()
	if current == nil {
		t.Fatal("the client has no session")
	}
	current.closeWithError(engine.ErrProbeTimeout)
	_, err = conn.Read(make([]byte, 1))
	if !errors.Is(err, net.ErrClosed) {
		t.Fatalf("read after probe timeout: %v", err)
	}
	if errors.Is(err, engine.ErrProbeTimeout) {
		t.Fatalf("probe timeout leaked to the connection: %v", err)
	}
}
