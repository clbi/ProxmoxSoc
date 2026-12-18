// Package ingest receives syslog over TCP, TLS and UDP and hands events to
// a batching writer.
package ingest

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"github.com/clbi/proxmoxsoc/internal/event"
	"github.com/clbi/proxmoxsoc/internal/syslog"
)

// Sink stores a batch of events.
type Sink interface {
	Insert(ctx context.Context, events []event.Event) error
}

// Config controls the server.
type Config struct {
	BatchSize     int           // flush after this many events (default 500)
	FlushInterval time.Duration // or after this long (default 1s)
	IdleTimeout   time.Duration // close silent TCP connections (default 15m)
	MaxConns      int           // concurrent TCP connections (default 256)
	QueueSize     int           // buffered events before senders block (default 10000)
}

func (c *Config) defaults() {
	if c.BatchSize <= 0 {
		c.BatchSize = 500
	}
	if c.FlushInterval <= 0 {
		c.FlushInterval = time.Second
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = 15 * time.Minute
	}
	if c.MaxConns <= 0 {
		c.MaxConns = 256
	}
	if c.QueueSize <= 0 {
		c.QueueSize = 10000
	}
}

// Server receives syslog and writes it to a Sink.
type Server struct {
	cfg   Config
	sink  Sink
	log   *slog.Logger
	queue chan event.Event
	conns chan struct{}
	now   func() time.Time

	received atomic.Int64
	stored   atomic.Int64
	dropped  atomic.Int64

	wg sync.WaitGroup
}

// New returns a Server.
func New(cfg Config, sink Sink, log *slog.Logger) *Server {
	cfg.defaults()
	return &Server{
		cfg:   cfg,
		sink:  sink,
		log:   log,
		queue: make(chan event.Event, cfg.QueueSize),
		conns: make(chan struct{}, cfg.MaxConns),
		now:   time.Now,
	}
}

// Stats are counters since start.
type Stats struct{ Received, Stored, Dropped int64 }

// Stats returns the counters.
func (s *Server) Stats() Stats {
	return Stats{s.received.Load(), s.stored.Load(), s.dropped.Load()}
}

// RunWriter batches queued events into the sink until ctx is done and the
// queue is drained. Call it once.
func (s *Server) RunWriter(ctx context.Context) {
	batch := make([]event.Event, 0, s.cfg.BatchSize)
	tick := time.NewTicker(s.cfg.FlushInterval)
	defer tick.Stop()
	flush := func() {
		if len(batch) == 0 {
			return
		}
		// Use a fresh context so the last flush survives shutdown.
		fctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		err := s.sink.Insert(fctx, batch)
		cancel()
		if err != nil {
			s.log.Error("store events", "count", len(batch), "err", err)
			s.dropped.Add(int64(len(batch)))
		} else {
			s.stored.Add(int64(len(batch)))
		}
		batch = batch[:0]
	}
	for {
		select {
		case ev, ok := <-s.queue:
			if !ok {
				flush()
				return
			}
			batch = append(batch, ev)
			if len(batch) >= s.cfg.BatchSize {
				flush()
			}
		case <-tick.C:
			flush()
		}
	}
}

// Close waits for listeners' connections to finish and closes the queue so
// RunWriter drains and returns. Cancel the serving context first.
func (s *Server) Close() {
	s.wg.Wait()
	close(s.queue)
}

func (s *Server) enqueue(raw string, source, transport string) {
	s.received.Add(1)
	ev := syslog.Parse(raw, s.now())
	ev.Source = source
	ev.Transport = transport
	s.queue <- ev // block rather than drop: TCP senders then back off
}

// Submit queues an event produced inside socd (e.g. a web login). It drops
// the event rather than block if the queue is full.
func (s *Server) Submit(ev event.Event) {
	s.received.Add(1)
	select {
	case s.queue <- ev:
	default:
		s.dropped.Add(1)
	}
}

// ServeStream accepts syslog streams on l until ctx is done. transport is
// recorded on each event ("tcp" or "tls").
func (s *Server) ServeStream(ctx context.Context, l net.Listener, transport string) error {
	s.wg.Add(1)
	defer s.wg.Done()
	go func() {
		<-ctx.Done()
		l.Close()
	}()
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				time.Sleep(100 * time.Millisecond)
				continue
			}
			return err
		}
		select {
		case s.conns <- struct{}{}:
		default:
			s.log.Warn("too many connections, refusing", "remote", c.RemoteAddr())
			c.Close()
			continue
		}
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer func() { <-s.conns }()
			s.handleConn(ctx, c, transport)
		}()
	}
}

func (s *Server) handleConn(ctx context.Context, c net.Conn, transport string) {
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()

	remote := c.RemoteAddr().String()
	if tc, ok := c.(*tls.Conn); ok {
		c.SetDeadline(s.now().Add(30 * time.Second))
		if err := tc.HandshakeContext(ctx); err != nil {
			s.log.Warn("tls handshake failed", "remote", remote, "err", err)
			return
		}
		if certs := tc.ConnectionState().PeerCertificates; len(certs) > 0 {
			remote += " cn=" + certs[0].Subject.CommonName
		}
	}
	s.log.Info("connection opened", "remote", remote, "transport", transport)
	r := syslog.NewReader(c)
	for {
		c.SetReadDeadline(s.now().Add(s.cfg.IdleTimeout))
		msg, err := r.Next()
		if err != nil {
			if ctx.Err() == nil && !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
				s.log.Info("connection closed", "remote", remote, "err", err)
			} else {
				s.log.Info("connection closed", "remote", remote)
			}
			return
		}
		s.enqueue(msg, remote, transport)
	}
}

// ServeUDP reads syslog datagrams from pc until ctx is done. UDP has no
// authentication; use it only for devices that cannot do TCP, on a trusted
// network.
func (s *Server) ServeUDP(ctx context.Context, pc net.PacketConn) error {
	s.wg.Add(1)
	defer s.wg.Done()
	go func() {
		<-ctx.Done()
		pc.Close()
	}()
	buf := make([]byte, syslog.MaxMessageSize)
	for {
		n, addr, err := pc.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		s.enqueue(string(buf[:n]), addr.String(), "udp")
	}
}
