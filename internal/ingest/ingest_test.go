package ingest

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/clbi/proxmoxsoc/internal/event"
)

type memSink struct {
	mu     sync.Mutex
	events []event.Event
}

func (m *memSink) Insert(_ context.Context, evs []event.Event) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, evs...)
	return nil
}

func (m *memSink) snapshot() []event.Event {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]event.Event(nil), m.events...)
}

func waitFor(t *testing.T, sink *memSink, n int) []event.Event {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if evs := sink.snapshot(); len(evs) >= n {
			return evs
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %d events, have %d", n, len(sink.snapshot()))
	return nil
}

func startServer(t *testing.T) (*Server, *memSink, context.Context) {
	t.Helper()
	sink := &memSink{}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := New(Config{FlushInterval: 10 * time.Millisecond}, sink, log)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { srv.RunWriter(ctx); close(done) }()
	t.Cleanup(func() {
		cancel()
		srv.Close()
		<-done
	})
	return srv, sink, ctx
}

func TestTCP(t *testing.T) {
	srv, sink, ctx := startServer(t)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.ServeStream(ctx, l, "tcp")

	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(c, "<38>Dec 18 14:02:11 pve sshd[1]: Failed password for root\n")
	fmt.Fprint(c, "<86>1 2026-12-18T14:02:11Z pve pvedaemon 1 - - authentication failure\n")
	c.Close()

	evs := waitFor(t, sink, 2)
	if evs[0].App != "sshd" || evs[1].App != "pvedaemon" {
		t.Errorf("apps = %q, %q", evs[0].App, evs[1].App)
	}
	if evs[0].Transport != "tcp" || evs[0].Source == "" {
		t.Errorf("transport/source = %q/%q", evs[0].Transport, evs[0].Source)
	}
}

func TestUDP(t *testing.T) {
	srv, sink, ctx := startServer(t)
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go srv.ServeUDP(ctx, pc)

	c, err := net.Dial("udp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(c, "<14>Dec 18 14:04:00 UDR kernel: blocked packet")
	c.Close()

	evs := waitFor(t, sink, 1)
	if evs[0].Host != "UDR" || evs[0].Transport != "udp" {
		t.Errorf("event = %+v", evs[0])
	}
}

func TestTLSClientCert(t *testing.T) {
	ca, caKey := newCA(t)
	serverCert := issue(t, ca, caKey, "socd", true)
	clientCert := issue(t, ca, caKey, "pve", false)
	pool := x509.NewCertPool()
	pool.AddCert(ca)

	srv, sink, ctx := startServer(t)
	l, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{serverCert},
		ClientCAs:    pool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	go srv.ServeStream(ctx, l, "tls")

	// Without a client certificate nothing is stored.
	if c, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{RootCAs: pool, ServerName: "socd"}); err == nil {
		fmt.Fprint(c, "<13>Dec 18 14:00:00 evil app: should not be stored\n")
		c.Close()
	}

	c, err := tls.Dial("tcp", l.Addr().String(), &tls.Config{
		RootCAs: pool, ServerName: "socd", Certificates: []tls.Certificate{clientCert},
	})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Fprint(c, "<13>Dec 18 14:00:00 pve app: hello over tls\n")
	c.Close()

	waitFor(t, sink, 1)
	time.Sleep(50 * time.Millisecond)
	evs := sink.snapshot()
	if len(evs) != 1 {
		t.Fatalf("got %d events, want 1: %+v", len(evs), evs)
	}
	if evs[0].Host != "pve" || evs[0].Transport != "tls" {
		t.Errorf("event = %+v", evs[0])
	}
	if want := "cn=pve"; !strings.Contains(evs[0].Source, want) {
		t.Errorf("source %q lacks %q", evs[0].Source, want)
	}
}

func newCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(der)
	return ca, key
}

func issue(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, cn string, server bool) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	usage := x509.ExtKeyUsageClientAuth
	if server {
		usage = x509.ExtKeyUsageServerAuth
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: cn},
		DNSNames:     []string{cn},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
