package middle

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

// DefaultMaxStreamsPerConnection is the number of client streams
// multiplexed over one middle-proxy TCP connection by default. It
// mirrors mtg v1's multiplex-per-connection default (50): with the
// default, ~450 concurrent clients need ~9 middle-proxy TCP
// connections and ~9 RPC handshakes instead of ~450 of each.
const DefaultMaxStreamsPerConnection = 50

const (
	// sharedConnTTL is how long a shared middle-proxy connection
	// lives. mtg v1 closed its hub connections after an hour, which
	// bounds the damage of a slowly degrading middle connection and
	// rotates clients across middle proxies; clients reconnect
	// transparently.
	sharedConnTTL = time.Hour
	// poolGCInterval is how often the pool drops dead, expired or
	// empty shared connections, as in v1's mux (muxGCEvery).
	poolGCInterval = time.Minute
	// streamResponseBuffer is the per-stream response queue depth,
	// mirroring v1's proxyConnBackpressureAfter (10).
	streamResponseBuffer = 10
)

// ErrStreamClosed is returned by Stream operations after the stream
// ended: its client went away, the middle proxy closed it
// (CloseExt), or the shared connection underneath died.
var ErrStreamClosed = errors.New("middle proxy stream is closed")

// Pool multiplexes client streams over shared middle-proxy
// connections, one pool per Proxy. It mirrors mtg v1's hub:
//
//   - One shared connection per DC carries up to MaxStreams client
//     streams. A new client attaches to the least-loaded connection
//     with room; only when every connection is full is a new one
//     dialed (one RPC handshake per 50 clients instead of one per
//     client).
//   - Replies are routed back to their stream by the ConnID every
//     ProxyResponse carries (ProxyAns, SimpleAck and CloseExt all
//     include it), so streams are independent: one stream closing
//     never affects the others.
//   - A shared connection lives at most sharedConnTTL and is
//     dropped once empty, so the pool follows the client count
//     instead of holding idle TCP connections to Telegram.
//
// The pool is safe for concurrent use.
type Pool struct {
	dialer     Dialer
	discovery  *Discovery
	logger     Logger
	maxStreams int

	mu     sync.Mutex
	conns  map[int][]*sharedConn // DC -> shared connections
	closed bool

	done chan struct{}
	wg   sync.WaitGroup
}

// NewPool creates a Pool. maxStreams <= 0 selects
// DefaultMaxStreamsPerConnection. The pool's GC goroutine runs
// until Close.
func NewPool(dialer Dialer, discovery *Discovery, logger Logger, maxStreams int) *Pool {
	if maxStreams <= 0 {
		maxStreams = DefaultMaxStreamsPerConnection
	}

	if logger == nil {
		logger = noopLogger{}
	}

	p := &Pool{
		dialer:     dialer,
		discovery:  discovery,
		logger:     logger,
		maxStreams: maxStreams,
		conns:      map[int][]*sharedConn{},
		done:       make(chan struct{}),
	}

	p.wg.Add(1)

	go p.gcLoop()

	return p
}

// Get attaches a new client stream to a shared middle-proxy
// connection for opts.DC, dialing a fresh one only when every
// existing connection is full. Dialing happens without holding
// the pool lock, so a reconnect burst does not serialize on the
// handshake.
func (p *Pool) Get(ctx context.Context, opts DialOptions) (*Stream, error) {
	p.mu.Lock()
	closed := p.closed
	p.mu.Unlock()

	if closed {
		return nil, ErrStreamClosed
	}

	if st := p.tryAttach(opts); st != nil {
		return st, nil
	}

	for attempt := 0; attempt < 2; attempt++ {
		// The per-stream fields of the dialed Conn are unused on
		// the shared path: streams write with WriteStreamPacket,
		// which carries their own ConnID and addresses.
		conn, err := Dial(ctx, p.dialer, p.discovery, DialOptions{DC: opts.DC})
		if err != nil {
			return nil, err
		}

		sc := newSharedConn(conn, opts.DC, p.logger)

		p.mu.Lock()

		if p.closed {
			p.mu.Unlock()
			sc.Close()

			return nil, ErrStreamClosed
		}

		// Another goroutine may have added a connection with room
		// while we were dialing: prefer it and drop the fresh one.
		if st := p.tryAttachLocked(opts); st != nil {
			p.mu.Unlock()
			sc.Close()

			return st, nil
		}

		p.conns[opts.DC] = append(p.conns[opts.DC], sc)

		st, ok := sc.attach(opts, p.maxStreams)

		p.mu.Unlock()

		if ok {
			return st, nil
		}

		// The fresh connection died before we could attach; drop
		// it and try once more with a new dial.
		sc.Close()
	}

	return nil, fmt.Errorf("cannot allocate a multiplexed middle proxy stream for DC %d", opts.DC)
}

// tryAttach attaches a stream to an existing shared connection
// with room, after dropping dead, expired and empty connections.
func (p *Pool) tryAttach(opts DialOptions) *Stream {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.gcLocked()

	return p.tryAttachLocked(opts)
}

// tryAttachLocked attaches to the first shared connection with
// room. The caller holds p.mu.
func (p *Pool) tryAttachLocked(opts DialOptions) *Stream {
	for _, sc := range p.conns[opts.DC] {
		if st, ok := sc.attach(opts, p.maxStreams); ok {
			return st
		}
	}

	return nil
}

// Close stops the pool: no new streams are handed out and every
// shared connection (and its streams) is closed.
func (p *Pool) Close() {
	p.mu.Lock()

	if p.closed {
		p.mu.Unlock()

		return
	}

	p.closed = true
	close(p.done)

	var all []*sharedConn

	for _, list := range p.conns {
		all = append(all, list...)
	}

	p.conns = map[int][]*sharedConn{}

	p.mu.Unlock()

	for _, sc := range all {
		sc.Close()
	}

	p.wg.Wait()
}

// gcLoop drops dead, expired and empty shared connections on a
// timer, as in v1's mux.
func (p *Pool) gcLoop() {
	defer p.wg.Done()

	ticker := time.NewTicker(poolGCInterval)
	defer ticker.Stop()

	for {
		select {
		case <-p.done:
			return
		case <-ticker.C:
			p.mu.Lock()
			p.gcLocked()
			p.mu.Unlock()
		}
	}
}

// gcLocked drops shared connections that are dead, older than
// sharedConnTTL, or have no streams left. The caller holds p.mu.
func (p *Pool) gcLocked() {
	for dc, list := range p.conns {
		kept := list[:0]

		for _, sc := range list {
			switch {
			case sc.isClosed():
				// Already dead: just forget it.
			case sc.expired():
				sc.Close()
			case sc.len() == 0:
				sc.Close()
			default:
				kept = append(kept, sc)
			}
		}

		if len(kept) == 0 {
			delete(p.conns, dc)
		} else {
			p.conns[dc] = kept
		}
	}
}

// sharedConn is one middle-proxy TCP connection shared by up to
// Pool.maxStreams client streams. One reader goroutine owns the
// frame reader and routes ProxyResponses to their stream by
// ConnID; writes from any stream are serialized by the frame's
// write lock. Pings are answered here, at the connection level,
// never per stream.
type sharedConn struct {
	conn    *Conn
	dc      int
	logger  Logger
	created time.Time

	mu        sync.Mutex
	streams   map[[8]byte]*Stream
	done      chan struct{}
	closeOnce sync.Once
}

func newSharedConn(conn *Conn, dc int, logger Logger) *sharedConn {
	sc := &sharedConn{
		conn:    conn,
		dc:      dc,
		logger:  logger,
		created: time.Now(),
		streams: map[[8]byte]*Stream{},
		done:    make(chan struct{}),
	}

	go sc.readLoop()

	return sc
}

// len returns the number of attached streams.
func (s *sharedConn) len() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.streams)
}

func (s *sharedConn) isClosed() bool {
	select {
	case <-s.done:
		return true
	default:
		return false
	}
}

func (s *sharedConn) expired() bool {
	return time.Since(s.created) > sharedConnTTL
}

func (s *sharedConn) stream(connID [8]byte) *Stream {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.streams[connID]
}

// attach registers a new stream on this connection. It fails if
// the connection is already closed or already carries maxStreams
// streams. The capacity check runs under the same lock as the
// registration, so the limit is never exceeded by a race.
func (s *sharedConn) attach(opts DialOptions, maxStreams int) (*Stream, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	select {
	case <-s.done:
		return nil, false
	default:
	}

	if len(s.streams) >= maxStreams {
		return nil, false
	}

	st := &Stream{
		connID:       NewConnID(),
		clientIPPort: opts.ClientIPPort,
		ourIPPort:    opts.OurIPPort,
		adTag:        opts.AdTag,
		shared:       s,
		responses:    make(chan *ProxyResponse, streamResponseBuffer),
		done:         make(chan struct{}),
	}

	s.streams[st.connID] = st

	return st, true
}

// detach unregisters a stream. It is called by Stream.Close and
// never closes the shared connection itself; the pool's GC drops
// the connection once it is empty.
func (s *sharedConn) detach(st *Stream) {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.streams, st.connID)
}

// readLoop routes ProxyResponses to their streams until the
// connection dies. A dead connection fails every stream on it;
// the pool dials fresh ones for new clients.
func (s *sharedConn) readLoop() {
	defer s.Close()

	for {
		resp, err := s.conn.ReadResponse()
		if err != nil {
			// An unknown tag means the frame itself parsed fine,
			// so the stream is still synchronized: skip it, as
			// the dedicated pump does (and as v1's hub did).
			if errors.Is(err, ErrUnknownProxyResponseTag) {
				continue
			}

			s.logger.Info("middle proxy: cannot read response from Telegram")

			return
		}

		switch resp.Type {
		case ProxyResponseTypePing:
			if err := s.conn.WritePong(resp.PingID); err != nil {
				return
			}
		case ProxyResponseTypeCloseExt:
			if st := s.stream(resp.ConnID); st != nil {
				st.closeRemote()
			}
		default:
			if st := s.stream(resp.ConnID); st != nil {
				st.put(resp)
			}
			// A response for an unknown ConnID belongs to a
			// stream that already went away: drop it.
		}
	}
}

// Close closes the shared connection and fails every stream on
// it. It is idempotent.
func (s *sharedConn) Close() {
	s.closeOnce.Do(func() {
		close(s.done)
		s.conn.Close() //nolint: errcheck

		s.mu.Lock()
		streams := make([]*Stream, 0, len(s.streams))

		for _, st := range s.streams {
			streams = append(streams, st)
		}
		s.mu.Unlock()

		for _, st := range streams {
			st.closeRemote()
		}
	})
}

// Stream is one client's logical connection over a shared
// middle-proxy TCP connection. It satisfies the same packet
// interface the pump uses for a dedicated *Conn, so Pump works
// unchanged: WritePacket wraps a client packet in a ProxyRequest
// with this stream's ConnID, ReadResponse returns the next reply
// routed to this stream, and Close only detaches the stream —
// the shared connection stays alive for the other streams.
type Stream struct {
	connID       [8]byte
	clientIPPort []byte
	ourIPPort    []byte
	adTag        []byte
	shared       *sharedConn

	responses chan *ProxyResponse
	done      chan struct{}
	closeOnce sync.Once
}

// Address returns the middle-proxy address of the shared
// connection this stream rides on.
func (s *Stream) Address() string {
	return s.shared.conn.Address()
}

// WritePacket wraps one client packet in a ProxyRequest and sends
// it over the shared connection. quick marks a quick-ack packet,
// as read from the client.
func (s *Stream) WritePacket(packet []byte, quick bool) error {
	select {
	case <-s.done:
		return ErrStreamClosed
	default:
	}

	return s.shared.conn.WriteStreamPacket(s.connID, s.clientIPPort, s.ourIPPort, s.adTag, packet, quick)
}

// ReadResponse returns the next ProxyResponse routed to this
// stream, or ErrStreamClosed once the stream has ended.
func (s *Stream) ReadResponse() (*ProxyResponse, error) {
	select {
	case <-s.done:
		return nil, ErrStreamClosed
	case resp := <-s.responses:
		return resp, nil
	}
}

// WritePong answers a ping from the middle proxy. Pings are
// answered by the shared connection's reader, so the pump never
// calls this on a stream; it exists only so Stream satisfies the
// pump's packet interface.
func (s *Stream) WritePong(pingID uint64) error {
	return s.shared.conn.WritePong(pingID)
}

// Close ends the stream and detaches it from the shared
// connection. The shared connection itself stays up for the other
// streams. It is idempotent.
func (s *Stream) Close() error {
	s.closeOnce.Do(func() {
		close(s.done)
		s.shared.detach(s)
	})

	return nil
}

// closeRemote ends the stream because the middle proxy closed it
// (CloseExt) or the shared connection died.
func (s *Stream) closeRemote() {
	s.Close() //nolint: errcheck
}

// put queues a response for the stream's reader. It blocks until
// the response is queued or the stream ends, as in v1's hub.
func (s *Stream) put(resp *ProxyResponse) {
	select {
	case <-s.done:
	case s.responses <- resp:
	}
}
