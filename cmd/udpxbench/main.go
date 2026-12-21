// udpxbench measures udpx throughput between two processes over one of the
// supported transports.
//
// Server:
//
//	udpxbench -mode server -transport udp -listen 127.0.0.1:30021 -direction download -size 256
//
// Client:
//
//	udpxbench -mode client -transport udp -server 127.0.0.1:30021 -direction download -size 256 -conns 1
//
// download means the server writes -size MiB on every accepted stream and the
// client reads it; upload is the reverse; dgram sends datagrams of -size bytes
// at -pps for -duration and measures the echo. Both sides print one
// "BENCH ..." line per transfer with the throughput and the CPU time the
// process spent on it, so a pair of logs yields client and server CPU%.
package main

import (
	"context"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"runtime"
	"runtime/pprof"
	"sort"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sagernet/sing-quic/udpx/engine"
	"github.com/sagernet/sing-quic/udpx/faketcp"
	"github.com/sagernet/sing-quic/udpx/handshake"
	"github.com/sagernet/sing/common/logger"
)

type config struct {
	mode          string
	transport     string
	direction     string
	listen        string
	server        string
	password      string
	size          int
	conns         int
	pps           int
	duration      time.Duration
	mtu           int
	sourcePort    int
	trace         string
	traceCapacity int
	cpuProfile    string
	debug         bool
	serverHandler *benchHandler
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "udpxbench:", err)
		os.Exit(1)
	}
}

func parseFlags(flags *config) {
	flag.StringVar(&flags.mode, "mode", "server", "server or client")
	flag.StringVar(&flags.transport, "transport", "udp", "udp or fake_tcp")
	flag.StringVar(&flags.direction, "direction", "download", "download, upload or dgram")
	flag.StringVar(&flags.listen, "listen", "127.0.0.1:30021", "server listen address")
	flag.StringVar(&flags.server, "server", "127.0.0.1:30021", "server address the client dials")
	flag.StringVar(&flags.password, "password", "udpxbench", "shared password")
	flag.IntVar(&flags.size, "size", 256, "stream size in MiB, or datagram payload size in bytes")
	flag.IntVar(&flags.conns, "conns", 1, "number of independent connections")
	flag.IntVar(&flags.pps, "pps", 1000, "datagrams per second in dgram mode")
	flag.DurationVar(&flags.duration, "duration", 10*time.Second, "how long the client sends in dgram mode")
	flag.IntVar(&flags.mtu, "mtu", 0, "packet size limit, zero to discover it")
	flag.IntVar(&flags.sourcePort, "source-port", 0, "fake TCP source port of the first connection, zero for 41000 + 100 per connection")
	flag.StringVar(&flags.trace, "trace", "", "directory for qlog files")
	flag.IntVar(&flags.traceCapacity, "trace-capacity", 0, "qlog directory size limit in MB")
	flag.StringVar(&flags.cpuProfile, "cpuprofile", "", "write a CPU profile to this file")
	flag.BoolVar(&flags.debug, "debug", false, "print the transport's own log")
	flag.Parse()
}

func (c *config) validate() error {
	switch c.mode {
	case "server", "client":
	default:
		return fmt.Errorf("unknown mode %q", c.mode)
	}
	switch c.transport {
	case "udp", "fake_tcp":
	default:
		return fmt.Errorf("unknown transport %q", c.transport)
	}
	switch c.direction {
	case "download", "upload", "dgram":
	default:
		return fmt.Errorf("unknown direction %q", c.direction)
	}
	if c.conns < 1 {
		return fmt.Errorf("conns must be at least one")
	}
	return nil
}

func run() error {
	var flags config
	parseFlags(&flags)
	if err := flags.validate(); err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	if flags.mode == "server" {
		return runServer(ctx, &flags)
	}
	return runClient(ctx, &flags)
}

func depsFor(flags *config, handler engine.Handler) engine.Dependencies {
	deps := engine.Dependencies{
		MTUCache: engine.NewMTUCache(),
		Trace:    engine.TraceOptions{Path: flags.trace, Capacity: flags.traceCapacity},
	}
	if flags.debug {
		deps.Logger = stdLogger{}
	}
	if handler != nil {
		deps.NewHandler = func(*engine.Conn) engine.Handler { return handler }
	}
	return deps
}

func udpxConfig(flags *config) engine.Config {
	return engine.Config{
		IdleTimeout:     2 * time.Minute,
		KeepAlivePeriod: 10 * time.Second,
		MTU:             flags.mtu,
	}
}

type passwordVerifier struct {
	credential handshake.Credential
}

func (v passwordVerifier) Lookup(keyID [handshake.KeyIDLen]byte) (handshake.Credential, bool) {
	if keyID != v.credential.KeyID() {
		return handshake.Credential{}, false
	}
	return v.credential, true
}

func listen(flags *config, handler engine.Handler) (*engine.Listener, net.PacketConn, error) {
	var socket net.PacketConn
	if flags.transport == "fake_tcp" {
		addr, err := netip.ParseAddrPort(flags.listen)
		if err != nil {
			return nil, nil, err
		}
		listenAddr := addr.Addr().Unmap()
		if listenAddr.IsUnspecified() {
			listenAddr = netip.MustParseAddr("0.0.0.0")
			if addr.Addr().Is6() {
				listenAddr = netip.MustParseAddr("::")
			}
		}
		var fakeLogger logger.Logger
		if flags.debug {
			fakeLogger = stdLogger{}
		}
		socket, err = faketcp.Listen(faketcp.ListenOptions{
			ListenAddr: listenAddr,
			Port:       addr.Port(),
			Logger:     fakeLogger,
		})
		if err != nil {
			return nil, nil, err
		}
	} else {
		packetConn, err := net.ListenPacket("udp", flags.listen)
		if err != nil {
			return nil, nil, err
		}
		socket = packetConn
	}
	listener, err := engine.Listen(socket, passwordVerifier{credential: handshake.NewCredential(flags.password)}, udpxConfig(flags), depsFor(flags, handler))
	if err != nil {
		_ = socket.Close()
		return nil, nil, err
	}
	return listener, socket, nil
}

func dial(ctx context.Context, flags *config, handler engine.Handler, index int) (*engine.Conn, net.PacketConn, error) {
	var socket net.PacketConn
	remote, err := net.ResolveUDPAddr("udp", flags.server)
	if err != nil {
		return nil, nil, err
	}
	if flags.transport == "fake_tcp" {
		addrPort, err := netip.ParseAddrPort(remote.String())
		if err != nil {
			return nil, nil, err
		}
		portMin := uint16(41000 + index*100)
		if flags.sourcePort > 0 {
			portMin = uint16(flags.sourcePort + index*100)
		}
		var fakeLogger logger.Logger
		if flags.debug {
			fakeLogger = stdLogger{}
		}
		socket, err = faketcp.Dial(ctx, faketcp.ClientOptions{
			Server:        netip.AddrPortFrom(addrPort.Addr().Unmap(), addrPort.Port()),
			SourcePortMin: portMin,
			SourcePortMax: portMin + 99,
			Logger:        fakeLogger,
		})
		if err != nil {
			return nil, nil, err
		}
	} else {
		packetConn, err := net.ListenPacket("udp", "")
		if err != nil {
			return nil, nil, err
		}
		socket = packetConn
	}
	conn, err := engine.Dial(ctx, socket, remote, handshake.NewCredential(flags.password), udpxConfig(flags), depsFor(flags, handler))
	if err != nil {
		_ = socket.Close()
		return nil, nil, err
	}
	return conn, socket, nil
}

func runServer(ctx context.Context, flags *config) error {
	stopProfile, err := startCPUProfile(flags.cpuProfile)
	if err != nil {
		return err
	}
	defer stopProfile()
	flags.serverHandler = &benchHandler{flags: flags}
	listener, socket, err := listen(flags, flags.serverHandler)
	if err != nil {
		return err
	}
	defer listener.Close()
	defer socket.Close()
	fmt.Println("listening on", socket.LocalAddr())
	<-ctx.Done()
	return nil
}

type benchHandler struct {
	flags    *config
	mu       sync.Mutex
	active   int
	total    int64
	started  time.Time
	usedBase time.Duration
}

func (h *benchHandler) OnStream(conn *engine.Conn, stream *engine.Stream) {
	go serveStream(h.flags, stream)
}

func (h *benchHandler) OnDatagram(conn *engine.Conn, data []byte) {
	if h.flags.direction != "dgram" {
		return
	}
	_ = conn.SendDatagram(data)
}

func (h *benchHandler) OnClose(conn *engine.Conn, cause error) {}

func (h *benchHandler) begin() {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.active == 0 {
		h.total = 0
		h.started = time.Now()
		h.usedBase = cpuTime()
	}
	h.active++
}

func (h *benchHandler) end(bytes int64, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.total += bytes
	h.active--
	if h.active == 0 {
		report("server", h.total, h.started, h.usedBase, err)
	}
}

func serveStream(flags *config, stream *engine.Stream) {
	h := flags.serverHandler
	h.begin()
	defer stream.Close()
	started := time.Now()
	usedBefore := cpuTime()
	var bytes int64
	var err error
	if flags.direction == "upload" {
		bytes, err = io.Copy(io.Discard, stream)
		if err == nil {
			err = stream.CloseWrite()
		}
	} else {
		request := make([]byte, downloadRequestLen)
		if _, err = io.ReadFull(stream, request); err == nil {
			bytes, err = writeStream(stream, int64(flags.size)<<20)
		}
		if err == nil {
			err = stream.CloseWrite()
		}
		if err == nil {
			_, _ = io.Copy(io.Discard, stream)
		}
	}
	report("server stream", bytes, started, usedBefore, err)
	h.end(bytes, err)
}

const downloadRequestLen = 8

func waitPeerClose(stream *engine.Stream) error {
	_, err := io.Copy(io.Discard, stream)
	if errors.Is(err, engine.ErrStreamReset) {
		return nil
	}
	return err
}

func writeStream(stream *engine.Stream, total int64) (int64, error) {
	buffer := make([]byte, 64<<10)
	rand.New(rand.NewSource(1)).Read(buffer)
	var written int64
	for written < total {
		chunk := buffer
		if remaining := total - written; remaining < int64(len(chunk)) {
			chunk = chunk[:remaining]
		}
		n, err := stream.Write(chunk)
		written += int64(n)
		if err != nil {
			return written, err
		}
	}
	return written, nil
}

func runClient(ctx context.Context, flags *config) error {
	if flags.direction == "dgram" {
		return runDatagrams(ctx, flags)
	}
	stopProfile, err := startCPUProfile(flags.cpuProfile)
	if err != nil {
		return err
	}
	defer stopProfile()
	conns := make([]*engine.Conn, 0, flags.conns)
	sockets := make([]net.PacketConn, 0, flags.conns)
	defer func() {
		for _, conn := range conns {
			_ = conn.CloseWithError(nil)
		}
		for _, socket := range sockets {
			_ = socket.Close()
		}
	}()
	for index := 0; index < flags.conns; index++ {
		conn, socket, dialErr := dial(ctx, flags, &benchHandler{flags: flags}, index)
		if dialErr != nil {
			return dialErr
		}
		conns = append(conns, conn)
		sockets = append(sockets, socket)
	}
	streams := make([]*engine.Stream, 0, flags.conns)
	for _, conn := range conns {
		stream, openErr := conn.OpenStream(ctx)
		if openErr != nil {
			return openErr
		}
		streams = append(streams, stream)
	}
	started := time.Now()
	usedBefore := cpuTime()
	var total atomic.Int64
	errs := make([]error, flags.conns)
	var group sync.WaitGroup
	for index, stream := range streams {
		group.Add(1)
		go func(index int, stream *engine.Stream) {
			defer group.Done()
			if flags.direction == "upload" {
				written, writeErr := writeStream(stream, int64(flags.size)<<20)
				total.Add(written)
				errs[index] = writeErr
				if writeErr != nil {
					return
				}
				if closeErr := stream.CloseWrite(); closeErr != nil {
					errs[index] = closeErr
					return
				}
				errs[index] = waitPeerClose(stream)
				return
			}
			if _, writeErr := stream.Write(make([]byte, downloadRequestLen)); writeErr != nil {
				errs[index] = writeErr
				return
			}
			read, readErr := io.Copy(io.Discard, stream)
			total.Add(read)
			errs[index] = readErr
			if readErr != nil {
				return
			}
			errs[index] = stream.Close()
		}(index, stream)
	}
	group.Wait()
	for _, transferErr := range errs {
		if transferErr != nil {
			return transferErr
		}
	}
	report(fmt.Sprintf("client conns=%d", flags.conns), total.Load(), started, usedBefore, nil)
	return nil
}

func report(role string, bytes int64, started time.Time, usedBefore time.Duration, err error) {
	elapsed := time.Since(started)
	used := cpuTime() - usedBefore
	rate := 0.0
	if elapsed > 0 {
		rate = float64(bytes) / elapsed.Seconds() / (1 << 20)
	}
	cpuPercent := 0.0
	if elapsed > 0 {
		cpuPercent = 100 * used.Seconds() / elapsed.Seconds()
	}
	var memStats runtime.MemStats
	runtime.ReadMemStats(&memStats)
	fmt.Printf("BENCH role=%q bytes=%d elapsed=%v rate=%.2fMiB/s cpu=%.1f%% alloc=%dMiB gc=%d err=%v\n",
		role, bytes, elapsed.Round(time.Millisecond), rate, cpuPercent, memStats.TotalAlloc>>20, memStats.NumGC, err)
}

const datagramHeaderLen = 8 + 8

func runDatagrams(ctx context.Context, flags *config) error {
	sink := &datagramSink{arrived: make(chan []byte, 4096)}
	stopProfile, err := startCPUProfile(flags.cpuProfile)
	if err != nil {
		return err
	}
	defer stopProfile()
	conn, socket, err := dial(ctx, flags, sink, 0)
	if err != nil {
		return err
	}
	defer conn.CloseWithError(nil)
	defer socket.Close()
	fmt.Println("connected to", flags.server)
	if flags.size < datagramHeaderLen {
		return fmt.Errorf("datagram size %d is below the %d byte header", flags.size, datagramHeaderLen)
	}
	payload := make([]byte, flags.size)
	interval := time.Second / time.Duration(max(flags.pps, 1))
	measure := &measurement{}
	go func() {
		for datagram := range sink.arrived {
			if len(datagram) < datagramHeaderLen {
				continue
			}
			at := time.Unix(0, int64(binary.BigEndian.Uint64(datagram[8:])))
			measure.record(at)
		}
	}()
	started := time.Now()
	deadline := started.Add(flags.duration)
	next := started
	var sequence uint64
	for time.Now().Before(deadline) {
		binary.BigEndian.PutUint64(payload[:8], sequence)
		binary.BigEndian.PutUint64(payload[8:], uint64(time.Now().UnixNano()))
		sequence++
		if err = conn.SendDatagram(payload); err != nil {
			return err
		}
		measure.sent.Add(1)
		next = next.Add(interval)
		if wait := time.Until(next); wait > 0 {
			time.Sleep(wait)
		} else {
			next = time.Now()
		}
	}
	time.Sleep(time.Second)
	fmt.Println(measure.summary(time.Since(started)))
	return nil
}

type datagramSink struct {
	arrived chan []byte
}

func (s *datagramSink) OnDatagram(conn *engine.Conn, data []byte) {
	select {
	case s.arrived <- data:
	default:
	}
}

func (s *datagramSink) OnStream(conn *engine.Conn, stream *engine.Stream) {
	_ = stream.Close()
}

func (s *datagramSink) OnClose(conn *engine.Conn, cause error) {
	close(s.arrived)
}

type measurement struct {
	sent     atomic.Int64
	received atomic.Int64
	mu       sync.Mutex
	latency  []time.Duration
}

func (m *measurement) record(sentAt time.Time) {
	m.received.Add(1)
	m.mu.Lock()
	m.latency = append(m.latency, time.Since(sentAt))
	m.mu.Unlock()
}

func (m *measurement) summary(elapsed time.Duration) string {
	sent := m.sent.Load()
	received := m.received.Load()
	loss := 0.0
	if sent > 0 {
		loss = 100 * float64(sent-received) / float64(sent)
	}
	m.mu.Lock()
	latency := append([]time.Duration(nil), m.latency...)
	m.mu.Unlock()
	sort.Slice(latency, func(i, j int) bool { return latency[i] < latency[j] })
	pick := func(fraction float64) time.Duration {
		if len(latency) == 0 {
			return 0
		}
		index := int(fraction * float64(len(latency)-1))
		return latency[index]
	}
	average := time.Duration(0)
	if len(latency) > 0 {
		var total time.Duration
		for _, value := range latency {
			total += value
		}
		average = total / time.Duration(len(latency))
	}
	return fmt.Sprintf("sent=%d received=%d loss=%.2f%% rtt min/avg/p99=%v/%v/%v",
		sent, received, loss, pick(0).Round(time.Microsecond),
		average.Round(time.Microsecond), pick(0.99).Round(time.Microsecond))
}

func startCPUProfile(path string) (func(), error) {
	if path == "" {
		return func() {}, nil
	}
	file, err := os.Create(path)
	if err != nil {
		return nil, err
	}
	if err = pprof.StartCPUProfile(file); err != nil {
		_ = file.Close()
		return nil, err
	}
	return func() {
		pprof.StopCPUProfile()
		_ = file.Close()
	}, nil
}

type stdLogger struct{}

func (stdLogger) Trace(args ...any) {}
func (stdLogger) Debug(args ...any) { fmt.Println(append([]any{"[debug]"}, args...)...) }
func (stdLogger) Info(args ...any)  { fmt.Println(append([]any{"[info]"}, args...)...) }
func (stdLogger) Warn(args ...any)  { fmt.Println(append([]any{"[warn]"}, args...)...) }
func (stdLogger) Error(args ...any) { fmt.Println(append([]any{"[error]"}, args...)...) }
func (stdLogger) Fatal(args ...any) { fmt.Println(append([]any{"[fatal]"}, args...)...) }
func (stdLogger) Panic(args ...any) { fmt.Println(append([]any{"[panic]"}, args...)...) }
