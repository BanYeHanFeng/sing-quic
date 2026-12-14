package udpx

import (
	"bytes"
	"io"
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	E "github.com/sagernet/sing/common/exceptions"
)

type simulatedLink struct {
	front   net.PacketConn
	back    net.PacketConn
	server  net.Addr
	options linkOptions

	randomMu sync.Mutex
	random   *rand.Rand
	stagger  bool

	mu        sync.Mutex
	client    net.Addr
	closeOnce sync.Once
	closing   chan struct{}

	sentFromClient atomic.Int64
	largest        [2]atomic.Int64
}

type linkOptions struct {
	loss       float64
	lossReturn float64
	duplicate  float64
	delay      time.Duration
	jitter     time.Duration
	rate       float64
	queueLimit float64
	stagger    time.Duration
	maxSize    int
}

func newSimulatedLink(t *testing.T, server net.Addr, options linkOptions) *simulatedLink {
	t.Helper()
	link := &simulatedLink{
		front:   udpConn(t),
		back:    udpConn(t),
		server:  server,
		options: options,
		random:  rand.New(rand.NewSource(1)),
		closing: make(chan struct{}),
	}
	t.Cleanup(link.close)
	go link.forward(link.front, link.back, func() net.Addr { return link.server }, false)
	go link.forward(link.back, link.front, func() net.Addr {
		link.mu.Lock()
		defer link.mu.Unlock()
		return link.client
	}, true)
	return link
}

func (l *simulatedLink) forward(from, to net.PacketConn, destination func() net.Addr, returning bool) {
	queue := make(chan simulatedPacket, 1<<14)
	go l.deliver(queue)
	buffer := make([]byte, maxPacketSize)
	var free time.Time
	for {
		n, source, err := from.ReadFrom(buffer)
		if err != nil {
			close(queue)
			return
		}
		if !returning {
			l.sentFromClient.Add(1)
			l.mu.Lock()
			l.client = source
			l.mu.Unlock()
		}
		packet := append([]byte(nil), buffer[:n]...)
		l.send(queue, packet, to, destination, &free, l.currentLoss(returning), returning)
		if l.roll(l.options.duplicate) {
			l.send(queue, packet, to, destination, &free, l.currentLoss(returning), returning)
		}
	}
}

func (l *simulatedLink) currentLoss(returning bool) float64 {
	l.mu.Lock()
	defer l.mu.Unlock()
	if returning {
		return l.options.lossReturn
	}
	return l.options.loss
}

func (l *simulatedLink) setLoss(loss float64) {
	l.mu.Lock()
	l.options.loss = loss
	l.options.lossReturn = loss
	l.mu.Unlock()
}

func (l *simulatedLink) setReturnLoss(loss float64) {
	l.mu.Lock()
	l.options.lossReturn = loss
	l.mu.Unlock()
}

func (l *simulatedLink) send(queue chan<- simulatedPacket, packet []byte, to net.PacketConn, destination func() net.Addr, free *time.Time, loss float64, returning bool) {
	if l.roll(loss) {
		return
	}
	if !returning && l.options.maxSize > 0 && len(packet) > l.options.maxSize {
		return
	}
	largest := &l.largest[boolIndex(returning)]
	if int64(len(packet)) > largest.Load() {
		largest.Store(int64(len(packet)))
	}
	arrival := time.Now()
	if l.options.rate > 0 {
		if free.After(arrival) {
			if l.options.queueLimit > 0 &&
				float64(free.Sub(arrival).Seconds())*l.options.rate+float64(len(packet)) > l.options.queueLimit {
				return
			}
			arrival = *free
		}
		*free = arrival.Add(time.Duration(float64(len(packet)) / l.options.rate * float64(time.Second)))
	}
	delay := l.options.delay
	if l.options.jitter > 0 {
		jitter := l.options.jitter
		delay += time.Duration(l.randomValue()*2-1) * jitter
		if delay < 0 {
			delay = 0
		}
	}
	if l.options.stagger > 0 && l.takeStagger() {
		delay += l.options.stagger
	}
	arrival = arrival.Add(delay)
	queue <- simulatedPacket{arrival: arrival, data: packet, to: to, destination: destination}
}

type simulatedPacket struct {
	arrival     time.Time
	data        []byte
	to          net.PacketConn
	destination func() net.Addr
}

func (l *simulatedLink) deliver(queue <-chan simulatedPacket) {
	var pending []simulatedPacket
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		wait := time.Hour
		if len(pending) > 0 {
			wait = time.Until(pending[0].arrival)
			if wait < 0 {
				wait = 0
			}
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(wait)
		select {
		case packet, ok := <-queue:
			if !ok {
				return
			}
			index := len(pending)
			for index > 0 && pending[index-1].arrival.After(packet.arrival) {
				index--
			}
			pending = append(pending, simulatedPacket{})
			copy(pending[index+1:], pending[index:])
			pending[index] = packet
		case <-timer.C:
			now := time.Now()
			for len(pending) > 0 && !pending[0].arrival.After(now) {
				l.write(pending[0].data, pending[0].to, pending[0].destination)
				pending = pending[1:]
			}
		case <-l.closing:
			return
		}
	}
}

func (l *simulatedLink) write(packet []byte, to net.PacketConn, destination func() net.Addr) {
	select {
	case <-l.closing:
		return
	default:
	}
	target := destination()
	if target == nil {
		return
	}
	_, _ = to.WriteTo(packet, target)
}

func (l *simulatedLink) roll(probability float64) bool {
	if probability <= 0 {
		return false
	}
	return l.randomValue() < probability
}

func (l *simulatedLink) randomValue() float64 {
	l.randomMu.Lock()
	defer l.randomMu.Unlock()
	return l.random.Float64()
}

func (l *simulatedLink) takeStagger() bool {
	l.randomMu.Lock()
	defer l.randomMu.Unlock()
	l.stagger = !l.stagger
	return l.stagger
}

func (l *simulatedLink) largestFromClient() int {
	return int(l.largest[0].Load())
}

func (l *simulatedLink) largestFromServer() int {
	return int(l.largest[1].Load())
}

func (l *simulatedLink) resetLargest() {
	l.largest[0].Store(0)
	l.largest[1].Store(0)
}

func boolIndex(value bool) int {
	if value {
		return 1
	}
	return 0
}

func (l *simulatedLink) clientAddr() net.Addr {
	return l.front.LocalAddr()
}

func (l *simulatedLink) close() {
	l.closeOnce.Do(func() {
		close(l.closing)
		_ = l.front.Close()
		_ = l.back.Close()
	})
}

func otherPayload(size int) []byte {
	payload := testPayload(size)
	for index := range payload {
		payload[index] ^= 0xa5
	}
	return payload
}

func readExactly(stream *Stream, size int) ([]byte, error) {
	read := make([]byte, 0, size)
	buffer := make([]byte, 32*1024)
	for len(read) < size {
		n, err := stream.Read(buffer)
		if err != nil {
			return read, err
		}
		read = append(read, buffer[:n]...)
	}
	return read, nil
}

func readToEnd(stream *Stream, size int) ([]byte, error) {
	read, err := readExactly(stream, size)
	if err != nil {
		return read, err
	}
	n, err := stream.Read(make([]byte, 1))
	if n != 0 || err != io.EOF {
		return read, E.New("the stream ended with ", n, " bytes and ", err)
	}
	if closeErr := stream.Close(); closeErr != nil {
		return read, closeErr
	}
	return read, nil
}

func waitGroup(t *testing.T, group *sync.WaitGroup, timeout time.Duration) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		group.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(timeout):
		t.Fatal("the transfer did not finish")
	}
}

func mustWrite(t *testing.T, stream *Stream, payload []byte) []byte {
	t.Helper()
	if _, err := stream.Write(payload); err != nil {
		t.Fatal(err)
	}
	return payload
}

func requirePayload(t *testing.T, read, expected []byte) {
	t.Helper()
	if !bytes.Equal(read, expected) {
		t.Fatalf("the payload changed on the way: %d of %d bytes", len(read), len(expected))
	}
}
