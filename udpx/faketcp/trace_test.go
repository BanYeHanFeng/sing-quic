//go:build linux

package faketcp

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/sagernet/sing-quic/udpx/engine"
	"github.com/sagernet/sing-quic/udpx/handshake"
	"github.com/sagernet/sing-quic/udpx/internal/trace"
	"github.com/sagernet/sing-quic/udpx/udpio"
	"github.com/sagernet/sing/common/logger"
)

type recordedEvent struct {
	name  string
	event traceEvent
}

type recordingTracer struct {
	mu     sync.Mutex
	events []recordedEvent
}

func (r *recordingTracer) Record(name string, data any) {
	event, _ := data.(traceEvent)
	r.mu.Lock()
	r.events = append(r.events, recordedEvent{name: name, event: event})
	r.mu.Unlock()
}

func (r *recordingTracer) count(name string, trigger string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	count := 0
	for _, recorded := range r.events {
		if recorded.name == name && (trigger == "" || recorded.event.Trigger == trigger) {
			count++
		}
	}
	return count
}

func TestClientTraceRecordsDrops(t *testing.T) {
	server := netip.MustParseAddrPort("127.0.0.1:1080")
	local := netip.MustParseAddrPort("127.0.0.1:40000")
	newClient := func(queue *packetQueue, state clientState) (*clientConn, *recordingTracer) {
		conn := &clientConn{
			local:         local,
			remote:        server,
			remoteAddr:    HostUDPAddr(server),
			localAddr:     HostUDPAddr(local),
			queue:         queue,
			mss:           1460,
			pathMTU:       1500,
			maxPayload:    1448,
			state:         state,
			localISN:      1000,
			sndNext:       1001,
			handshakeDone: make(chan struct{}),
		}
		conn.sequence.next = 1001
		conn.window = newTCPWindow(linuxStackProfile, conn.localISN, conn.mss)
		conn.window.negotiate(synOffer{scale: linuxWindowScale, sack: true, ts: true, tsVal: 1})
		tracer := &recordingTracer{}
		conn.SetTracer(tracer)
		return conn, tracer
	}
	header := segmentHeader{ttl: linuxTTL, window: uint16(linuxWindow >> linuxWindowScale)}
	build := func(from, to netip.AddrPort, seq, ack uint32, flags uint8, payload []byte) []byte {
		return buildSegment(from, to, seq, ack, flags, header, payload)
	}

	conn, tracer := newClient(newPacketQueue(clientQueueLimit), clientStateEstablished)
	conn.handlePacket([]byte{1, 2, 3})
	if tracer.count("faketcp:segment_dropped", "malformed") != 1 {
		t.Fatalf("malformed packet was not traced: %+v", tracer.events)
	}
	conn.handlePacket(build(netip.MustParseAddrPort("127.0.0.1:9999"), local, 1001, 0, tcpFlagACK, nil))
	if tracer.count("faketcp:segment_dropped", "address_mismatch") != 1 {
		t.Fatalf("address mismatch was not traced: %+v", tracer.events)
	}
	conn.handlePacket(build(server, local, 1001+(2<<20), 1001, tcpFlagSYN, nil))
	if tracer.count("faketcp:segment_dropped", "syn_out_of_window") != 1 {
		t.Fatalf("out-of-window SYN was not traced: %+v", tracer.events)
	}
	conn.handlePacket(build(server, local, 1001+(2<<20), 1001, tcpFlagRST|tcpFlagACK, nil))
	if tracer.count("faketcp:segment_dropped", "reset_out_of_window") != 1 {
		t.Fatalf("out-of-window RST was not traced: %+v", tracer.events)
	}
	if tracer.count("faketcp:segment_received", "") != 2 {
		t.Fatalf("received segments were not traced: %+v", tracer.events)
	}

	handshakeConn, handshakeTracer := newClient(newPacketQueue(clientQueueLimit), clientStateHandshaking)
	handshakeConn.handlePacket(build(server, local, 5000, 1, tcpFlagACK, nil))
	if handshakeTracer.count("faketcp:segment_dropped", "unexpected_handshake") != 1 {
		t.Fatalf("unexpected handshake segment was not traced: %+v", handshakeTracer.events)
	}

	closedConn, closedTracer := newClient(newPacketQueue(clientQueueLimit), clientStateClosed)
	closedConn.handlePacket(build(server, local, 1001, 0, tcpFlagACK, nil))
	if closedTracer.count("faketcp:segment_dropped", "closed") != 1 {
		t.Fatalf("segment on closed connection was not traced: %+v", closedTracer.events)
	}

	queueConn, queueTracer := newClient(newPacketQueue(0), clientStateEstablished)
	queueConn.handlePacket(build(server, local, 1001, 1001, tcpFlagACK|tcpFlagPSH, []byte("dropped")))
	if queueTracer.count("faketcp:segment_dropped", "queue_full") != 1 {
		t.Fatalf("queue drop was not traced: %+v", queueTracer.events)
	}
}

func TestListenerTraceRecordsDrops(t *testing.T) {
	listenIP := netip.MustParseAddr("127.0.0.1")
	source := netip.MustParseAddrPort("127.0.0.1:40000")
	listenAddr := netip.AddrPortFrom(listenIP, 1080)
	newListener := func() (*Listener, *recordingTracer) {
		listener := &Listener{
			port:       1080,
			logger:     logger.NOP(),
			queue:      newPacketQueue(listenerQueueLimit),
			localAddr:  &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 1080},
			streams:    make(map[streamKey]*serverStream),
			halfOpen:   make(map[streamKey]*serverStream),
			synRates:   make(map[netip.Addr]*synBucket),
			tracers:    make(map[streamKey]udpio.Tracer),
			mtuCache:   make(map[netip.Addr]int),
			closeCh:    make(chan struct{}),
			listenAddr: listenIP,
		}
		tracer := &recordingTracer{}
		listener.SetListenerTracer(tracer)
		return listener, tracer
	}
	header := segmentHeader{ttl: linuxTTL, window: uint16(linuxWindow >> linuxWindowScale)}
	build := func(from, to netip.AddrPort, seq, ack uint32, flags uint8, payload []byte) []byte {
		return buildSegment(from, to, seq, ack, flags, header, payload)
	}

	listener, tracer := newListener()
	if tracer.count("faketcp:listener_started", "") != 1 {
		t.Fatalf("listener start was not traced: %+v", tracer.events)
	}
	listener.admit = func(uint32, netip.AddrPort) bool { return false }
	listener.handleRawPacket(build(source, listenAddr, 1000, 0, tcpFlagSYN, nil), nil, 0, time.Now())
	if tracer.count("faketcp:segment_dropped", "syn_not_admitted") != 1 {
		t.Fatalf("unadmitted SYN was not traced: %+v", tracer.events)
	}
	if tracer.count("faketcp:segment_dropped", "") != 1 {
		t.Fatalf("dropped SYN was not counted: %+v", tracer.events)
	}

	listener.admit = nil
	for range synBurstSize + 1 {
		port := uint16(40000 + len(listener.halfOpen))
		from := netip.AddrPortFrom(listenIP, port)
		listener.handleRawPacket(build(from, listenAddr, 1000, 0, tcpFlagSYN, nil), nil, 0, time.Now())
	}
	if tracer.count("faketcp:segment_dropped", "syn_rate_limited") != 1 {
		t.Fatalf("rate-limited SYN was not traced: %+v", tracer.events)
	}

	unknownSource := netip.MustParseAddrPort("127.0.0.1:41000")
	listener.handleRawPacket(build(unknownSource, listenAddr, 1000, 0, tcpFlagACK, nil), nil, 0, time.Now())
	if tracer.count("faketcp:segment_dropped", "unknown_stream") != 1 {
		t.Fatalf("unknown stream segment was not traced: %+v", tracer.events)
	}

	// A per-connection tracer takes over once the udpx connection is attached.
	connectionListener, listenerTracer := newListener()
	connectionListener.synRates = make(map[netip.Addr]*synBucket)
	key := streamKey{addr: source.Addr().Unmap().WithZone(""), port: source.Port()}
	stream := &serverStream{
		key:         key,
		remote:      source,
		remoteAddr:  HostUDPAddr(source),
		localIP:     listenIP,
		mss:         1460,
		maxPayload:  1448,
		localISN:    5000,
		peerISN:     1001,
		established: true,
	}
	stream.window = newTCPWindow(linuxStackProfile, stream.localISN, stream.mss)
	stream.window.negotiate(synOffer{scale: linuxWindowScale, sack: true, ts: true, tsVal: 1})
	stream.sequence.next = 1001
	connectionListener.streams[key] = stream
	connectionTracer := &recordingTracer{}
	connectionListener.SetRemoteTracer(HostUDPAddr(source), connectionTracer)
	connectionListener.handleRawPacket(build(source, listenAddr, 1001+(2<<20), 5001, tcpFlagRST|tcpFlagACK, nil), nil, 0, time.Now())
	connectionListener.handleRawPacket(build(source, listenAddr, 1001+(2<<20), 5001, tcpFlagSYN, nil), nil, 0, time.Now())
	if connectionTracer.count("faketcp:segment_dropped", "reset_out_of_window") != 1 {
		t.Fatalf("connection RST drop was not traced: %+v", connectionTracer.events)
	}
	if connectionTracer.count("faketcp:segment_dropped", "syn_out_of_window") != 1 {
		t.Fatalf("connection SYN drop was not traced: %+v", connectionTracer.events)
	}
	if listenerTracer.count("faketcp:segment_dropped", "reset_out_of_window") != 0 {
		t.Fatal("connection drop leaked into the listener trace")
	}

	listener.Close()
	if tracer.count("faketcp:listener_closed", "") != 1 {
		t.Fatalf("listener close was not traced: %+v", tracer.events)
	}
}

//nolint:paralleltest // raw socket tests share process-wide port state
func TestUDPXTracingEndToEnd(t *testing.T) {
	requireRoot(t)
	traceDir := t.TempDir()
	serverPort := pickFreePort(t)
	listenerConn, err := Listen(ListenOptions{
		ListenAddr: netip.MustParseAddr("127.0.0.1"),
		Port:       serverPort,
	})
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	listenerConn.(*Listener).ignoreReset.Store(true)
	credential := handshake.NewCredential("password")
	serverHandler := newUDPXTestHandler()
	udpxListener, err := engine.Listen(listenerConn, nil, udpxTestVerifier{credential: credential}, engine.Config{}, engine.Dependencies{
		Trace:      engine.TraceOptions{Path: traceDir},
		NewHandler: func(*engine.Conn) engine.Handler { return serverHandler },
	})
	if err != nil {
		t.Fatalf("udpx listen: %v", err)
	}
	fakeClient, err := Dial(context.Background(), ClientOptions{
		Server:        netip.MustParseAddrPort("127.0.0.1:" + strconv.Itoa(int(serverPort))),
		Local:         netip.MustParseAddr("127.0.0.1"),
		SourcePortMin: 20080,
		SourcePortMax: 20099,
	})
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	fakeClient.(*clientConn).ignoreReset.Store(true)
	clientHandler := newUDPXTestHandler()
	client, err := engine.Dial(context.Background(), fakeClient, nil, fakeClient.(*clientConn).RemoteAddr(), credential, engine.Config{}, engine.Dependencies{
		Trace:      engine.TraceOptions{Path: traceDir},
		NewHandler: func(*engine.Conn) engine.Handler { return clientHandler },
	})
	if err != nil {
		t.Fatalf("udpx dial: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err = client.SendDatagram([]byte("trace")); err != nil {
		t.Fatalf("send datagram: %v", err)
	}
	select {
	case data := <-serverHandler.datagrams:
		if string(data) != "trace" {
			t.Fatalf("server datagram %q", data)
		}
	case <-ctx.Done():
		t.Fatal("server did not receive the datagram")
	}
	if err = client.CloseWithError(nil); err != nil {
		t.Fatal(err)
	}
	waitTestChannel(t, clientHandler.closed, "client close")
	waitTestChannel(t, serverHandler.closed, "server close")
	if err = listenerConn.Close(); err != nil {
		t.Fatal(err)
	}
	if err = udpxListener.Close(); err != nil {
		t.Fatal(err)
	}

	entries, err := os.ReadDir(traceDir)
	if err != nil {
		t.Fatal(err)
	}
	var combined strings.Builder
	for _, entry := range entries {
		if entry.IsDir() || !trace.IsFile(entry.Name()) {
			continue
		}
		content, err := trace.ReadFile(filepath.Join(traceDir, entry.Name()))
		if err != nil {
			t.Fatal(err)
		}
		combined.Write(content)
	}
	content := combined.String()
	if strings.Contains(content, "qlog") {
		t.Fatal("the trace still carries qlog markers")
	}
	for _, event := range []string{
		"udpx:trace_started", "udpx:listener_started", "udpx:listener_closed",
		"faketcp:listener_started", "faketcp:listener_closed",
		"faketcp:stream_created", "faketcp:stream_established", "faketcp:stream_closed",
		"faketcp:segment_sent", "faketcp:segment_received", "faketcp:state",
		"udpx:handshake_started", "udpx:handshake_packet",
		"udpx:handshake_received", "udpx:handshake_completed",
		"transport:connection_started", "transport:connection_closed",
		"transport:packet_sent", "transport:packet_received",
	} {
		if !strings.Contains(content, `"event":"`+event+`"`) {
			t.Fatalf("the trace has no %s event:\n%s", event, content)
		}
	}
}

func waitTestChannel(t *testing.T, channel <-chan error, what string) {
	t.Helper()
	select {
	case <-channel:
	case <-time.After(5 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
	}
}
