package agent

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"strconv"
	"time"
)

// TLSConfig builds the client TLS config from the CA, certificate and key
// files. serverName is checked against socd's certificate.
func TLSConfig(caFile, certFile, keyFile, serverName string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("klientcertifikat: %w", err)
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("ca: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("ca: inga certifikat i %s", caFile)
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		RootCAs:      pool,
		ServerName:   serverName,
		MinVersion:   tls.VersionTLS12,
	}, nil
}

// Sender writes records to socd over one TLS connection, and reconnects
// with backoff when it drops. A record is retried until it has been
// written, so sources are held back while socd is unreachable and pick up
// from their saved positions after a restart.
type Sender struct {
	Addr  string
	TLS   *tls.Config
	Host  string
	State *State
	Log   *slog.Logger

	// Dial is used instead of a TCP dial when set (tests).
	Dial func(ctx context.Context) (net.Conn, error)

	conn   net.Conn
	closed chan struct{} // closed when socd ends the connection
}

// Run sends records from in until ctx is done or in is closed. Call Close
// (or Final) afterwards.
func (s *Sender) Run(ctx context.Context, in <-chan Record) {
	for {
		select {
		case <-ctx.Done():
			return
		case r, ok := <-in:
			if !ok {
				return
			}
			if !s.send(ctx, r) {
				return
			}
		}
	}
}

// send writes r, reconnecting as needed. It returns false if ctx ended
// first.
func (s *Sender) send(ctx context.Context, r Record) bool {
	msg := Format(r, s.Host)
	frame := strconv.Itoa(len(msg)) + " " + msg
	backoff := time.Second
	for {
		if s.conn == nil {
			c, err := s.dial(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return false
				}
				s.Log.Warn("kan inte ansluta till socd", "server", s.Addr, "err", err, "nytt_försök_om", backoff)
				select {
				case <-ctx.Done():
					return false
				case <-time.After(backoff):
				}
				backoff = min(backoff*2, time.Minute)
				continue
			}
			s.Log.Info("ansluten till socd", "server", s.Addr)
			s.conn = c
			s.closed = make(chan struct{})
			go watchClose(c, s.closed)
			backoff = time.Second
		}
		select {
		case <-s.closed:
			// socd closed the connection (e.g. idle timeout or restart).
			// Writing now could appear to succeed and lose the record.
			s.Log.Info("socd stängde anslutningen")
			s.conn.Close()
			s.conn = nil
			continue
		default:
		}
		s.conn.SetWriteDeadline(time.Now().Add(30 * time.Second))
		if _, err := s.conn.Write([]byte(frame)); err != nil {
			s.Log.Warn("skrivning till socd misslyckades", "err", err)
			s.conn.Close()
			s.conn = nil
			if ctx.Err() != nil {
				return false
			}
			continue
		}
		if r.Source != "" {
			s.State.Set(r.Source, r.Cursor)
		}
		return true
	}
}

// Final sends r, waiting at most timeout, and closes the connection. It
// is used for the agent's last line when it stops.
func (s *Sender) Final(r Record, timeout time.Duration) bool {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	ok := s.send(ctx, r)
	s.Close()
	return ok
}

// Close closes the connection to socd.
func (s *Sender) Close() {
	if s.conn != nil {
		s.conn.Close()
		s.conn = nil
	}
}

// watchClose reads from c, which socd never writes to, and closes done when
// the read fails, i.e. when the connection has ended.
func watchClose(c net.Conn, done chan struct{}) {
	io.Copy(io.Discard, c)
	close(done)
}

func (s *Sender) dial(ctx context.Context) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if s.Dial != nil {
		return s.Dial(ctx)
	}
	d := tls.Dialer{
		NetDialer: &net.Dialer{KeepAlive: 30 * time.Second},
		Config:    s.TLS,
	}
	c, err := d.DialContext(ctx, "tcp", s.Addr)
	if err != nil {
		var cerr *tls.CertificateVerificationError
		if errors.As(err, &cerr) {
			return nil, fmt.Errorf("%w (stämmer server-name med socd:s certifikat?)", err)
		}
		return nil, err
	}
	return c, nil
}

// SendOnce connects to socd, sends r and closes the connection. It is used
// to check the setup.
func SendOnce(ctx context.Context, addr string, cfg *tls.Config, host string, r Record) error {
	s := &Sender{Addr: addr, TLS: cfg}
	c, err := s.dial(ctx)
	if err != nil {
		return err
	}
	defer c.Close()
	msg := Format(r, host)
	c.SetWriteDeadline(time.Now().Add(20 * time.Second))
	if _, err := c.Write([]byte(strconv.Itoa(len(msg)) + " " + msg)); err != nil {
		return err
	}
	return c.Close()
}
