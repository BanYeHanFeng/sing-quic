// Package netem emulates an impaired UDP path between two endpoints.
//
// The link sits in front of a listener socket: the client dials Link.ClientAddr
// and every packet in both directions crosses the emulated path. Impairments
// use a seeded PRNG so a run is reproducible on the same schedule, and the same
// knobs cover loss, duplication, jitter, reordering (through jitter and
// Stagger), bandwidth and queue limits, and a size cap for MTU tests.
package netem

import (
	"math/rand"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const maxPacketSize = 64 << 10

type Options struct {
	Loss       float64
	LossReturn float64
	Duplicate  float64
	Delay      time.Duration
	Jitter     time.Duration
	Stagger    time.Duration
	Rate       float64
	QueueLimit float64
	MaxSize    int
	Seed       int64
	Drop       func(returning bool, index int) bool
}

type Link struct {
	front          net.PacketConn
	back           net.PacketConn
	server         net.Addr
	seed           int64
	mu             sync.Mutex
	opts           Options
	randomMu       sync.Mutex
	random         *rand.Rand
	stagger        bool
	addrMu         sync.Mutex
	client         net.Addr
	closeOnce      sync.Once
	closing        chan struct{}
	wg             sync.WaitGroup
	sentFromClient atomic.Int64
	dropped        atomic.Int64
	counter        [2]atomic.Int64
	largest        [2]atomic.Int64
}

func New(server net.Addr, options Options) (*Link, error) {
	front, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	back, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		_ = front.Close()
		return nil, err
	}
	seed := options.Seed
	if seed == 0 {
		seed = 1
	}
	link := &Link{
		front:   front,
		back:    back,
		server:  server,
		seed:    seed,
		opts:    options,
		random:  rand.New(rand.NewSource(seed)),
		closing: make(chan struct{}),
	}
	link.wg.Add(2)
	go link.forward(link.front, link.back, false)
	go link.forward(link.back, link.front, true)
	return link, nil
}

func (l *Link) ClientAddr() net.Addr {
	return l.front.LocalAddr()
}

func (l *Link) SentFromClient() int64 {
	return l.sentFromClient.Load()
}

func (l *Link) Dropped() int64 {
	return l.dropped.Load()
}

func (l *Link) LargestFromClient() int {
	return int(l.largest[0].Load())
}

func (l *Link) LargestFromServer() int {
	return int(l.largest[1].Load())
}

func (l *Link) ResetLargest() {
	l.largest[0].Store(0)
	l.largest[1].Store(0)
}

func (l *Link) SetLoss(loss float64) {
	l.mu.Lock()
	l.opts.Loss = loss
	l.opts.LossReturn = loss
	l.mu.Unlock()
}

func (l *Link) SetReturnLoss(loss float64) {
	l.mu.Lock()
	l.opts.LossReturn = loss
	l.mu.Unlock()
}

func (l *Link) SetDelay(delay time.Duration) {
	l.mu.Lock()
	l.opts.Delay = delay
	l.mu.Unlock()
}

func (l *Link) Options() Options {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.opts
}

func (l *Link) Close() {
	l.closeOnce.Do(func() {
		close(l.closing)
		_ = l.front.Close()
		_ = l.back.Close()
		l.wg.Wait()
	})
}

func (l *Link) forward(from, to net.PacketConn, returning bool) {
	defer l.wg.Done()
	queue := make(chan scheduled, 1<<14)
	delivered := make(chan struct{})
	go func() {
		defer close(delivered)
		l.deliver(queue)
	}()
	buffer := make([]byte, maxPacketSize)
	var free time.Time
	for {
		n, source, err := from.ReadFrom(buffer)
		if err != nil {
			close(queue)
			<-delivered
			return
		}
		if !returning {
			l.sentFromClient.Add(1)
			l.addrMu.Lock()
			l.client = source
			l.addrMu.Unlock()
		}
		packet := append([]byte(nil), buffer[:n]...)
		options := l.Options()
		l.send(queue, packet, to, returning, &free, options)
		if l.roll(options.Duplicate) {
			l.send(queue, packet, to, returning, &free, options)
		}
	}
}

func (l *Link) send(queue chan<- scheduled, packet []byte, to net.PacketConn, returning bool, free *time.Time, options Options) {
	index := int(l.counter[boolIndex(returning)].Add(1))
	loss := options.Loss
	if returning {
		loss = options.LossReturn
	}
	dropped := false
	if options.Drop != nil {
		dropped = options.Drop(returning, index)
	} else {
		dropped = l.roll(loss)
	}
	if dropped {
		l.dropped.Add(1)
		return
	}
	if !returning && options.MaxSize > 0 && len(packet) > options.MaxSize {
		l.dropped.Add(1)
		return
	}
	largest := &l.largest[boolIndex(returning)]
	if int64(len(packet)) > largest.Load() {
		largest.Store(int64(len(packet)))
	}
	arrival := time.Now()
	if options.Rate > 0 {
		if free.After(arrival) {
			if options.QueueLimit > 0 &&
				float64(free.Sub(arrival).Seconds())*options.Rate+float64(len(packet)) > options.QueueLimit {
				l.dropped.Add(1)
				return
			}
			arrival = *free
		}
		*free = arrival.Add(time.Duration(float64(len(packet)) / options.Rate * float64(time.Second)))
	}
	delay := options.Delay
	if options.Jitter > 0 {
		jitter := options.Jitter
		delay += time.Duration(l.randomValue()*2-1) * jitter
		if delay < 0 {
			delay = 0
		}
	}
	if options.Stagger > 0 && l.takeStagger() {
		delay += options.Stagger
	}
	arrival = arrival.Add(delay)
	queue <- scheduled{arrival: arrival, data: packet, to: to, returning: returning}
}

type scheduled struct {
	arrival   time.Time
	data      []byte
	to        net.PacketConn
	returning bool
}

func (l *Link) deliver(queue <-chan scheduled) {
	var pending []scheduled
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
			pending = append(pending, scheduled{})
			copy(pending[index+1:], pending[index:])
			pending[index] = packet
		case <-timer.C:
			now := time.Now()
			for len(pending) > 0 && !pending[0].arrival.After(now) {
				l.write(pending[0])
				pending = pending[1:]
			}
		case <-l.closing:
			return
		}
	}
}

func (l *Link) write(packet scheduled) {
	select {
	case <-l.closing:
		return
	default:
	}
	target := l.server
	if packet.returning {
		l.addrMu.Lock()
		target = l.client
		l.addrMu.Unlock()
	}
	if target == nil {
		return
	}
	_, _ = packet.to.WriteTo(packet.data, target)
}

func (l *Link) roll(probability float64) bool {
	if probability <= 0 {
		return false
	}
	return l.randomValue() < probability
}

func (l *Link) randomValue() float64 {
	l.randomMu.Lock()
	defer l.randomMu.Unlock()
	return l.random.Float64()
}

func (l *Link) takeStagger() bool {
	l.randomMu.Lock()
	defer l.randomMu.Unlock()
	l.stagger = !l.stagger
	return l.stagger
}

func boolIndex(value bool) int {
	if value {
		return 1
	}
	return 0
}
