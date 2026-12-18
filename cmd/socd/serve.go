package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/clbi/proxmoxsoc/internal/ingest"
	"github.com/clbi/proxmoxsoc/internal/store"
)

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	dataDir := fs.String("data", "/var/lib/socd", "directory for event databases")
	tlsAddr := fs.String("tls", ":6514", "address for syslog over TLS (empty to disable)")
	tcpAddr := fs.String("tcp", "", "address for plain TCP syslog, e.g. 127.0.0.1:5514 (empty to disable)")
	udpAddr := fs.String("udp", "", "address for UDP syslog, e.g. :514, for devices that cannot do TLS (empty to disable)")
	certFile := fs.String("cert", "/etc/socd/tls/server.crt", "TLS certificate")
	keyFile := fs.String("key", "/etc/socd/tls/server.key", "TLS private key")
	clientCA := fs.String("client-ca", "", "CA for client certificates; when set, TLS clients must present one")
	retention := fs.Int("retention-days", 90, "days of events to keep")
	fs.Parse(args)

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))

	st, err := store.Open(*dataDir)
	if err != nil {
		return err
	}
	defer st.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	srv := ingest.New(ingest.Config{}, st, log)
	writerDone := make(chan struct{})
	go func() {
		srv.RunWriter(ctx)
		close(writerDone)
	}()

	var listeners sync.WaitGroup
	errc := make(chan error, 3)
	start := func(name string, fn func() error) {
		listeners.Add(1)
		go func() {
			defer listeners.Done()
			if err := fn(); err != nil {
				errc <- fmt.Errorf("%s: %w", name, err)
			}
		}()
	}

	if *tlsAddr != "" {
		cfg, err := tlsConfig(*certFile, *keyFile, *clientCA)
		if err != nil {
			return err
		}
		l, err := tls.Listen("tcp", *tlsAddr, cfg)
		if err != nil {
			return err
		}
		log.Info("listening", "transport", "tls", "addr", l.Addr(), "client_auth", *clientCA != "")
		start("tls", func() error { return srv.ServeStream(ctx, l, "tls") })
	}
	if *tcpAddr != "" {
		l, err := net.Listen("tcp", *tcpAddr)
		if err != nil {
			return err
		}
		log.Info("listening", "transport", "tcp", "addr", l.Addr())
		start("tcp", func() error { return srv.ServeStream(ctx, l, "tcp") })
	}
	if *udpAddr != "" {
		pc, err := net.ListenPacket("udp", *udpAddr)
		if err != nil {
			return err
		}
		log.Info("listening", "transport", "udp", "addr", pc.LocalAddr())
		start("udp", func() error { return srv.ServeUDP(ctx, pc) })
	}
	if *tlsAddr == "" && *tcpAddr == "" && *udpAddr == "" {
		return errors.New("no listeners: set -tls, -tcp or -udp")
	}

	go maintain(ctx, st, srv, *retention, log)

	var runErr error
	select {
	case <-ctx.Done():
	case runErr = <-errc:
		cancel()
	}
	log.Info("shutting down")
	listeners.Wait()
	srv.Close()
	<-writerDone
	s := srv.Stats()
	log.Info("stopped", "received", s.Received, "stored", s.Stored, "dropped", s.Dropped)
	return runErr
}

func tlsConfig(certFile, keyFile, clientCA string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS certificate: %w", err)
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
	if clientCA != "" {
		pem, err := os.ReadFile(clientCA)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("no certificates in %s", clientCA)
		}
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return cfg, nil
}

// maintain logs stats, prunes old days and closes idle day handles.
func maintain(ctx context.Context, st *store.Store, srv *ingest.Server, keep int, log *slog.Logger) {
	prune := func() {
		removed, err := st.Prune(time.Now(), keep)
		if err != nil {
			log.Error("prune", "err", err)
		}
		if len(removed) > 0 {
			log.Info("pruned old days", "days", removed)
		}
		st.CloseIdle(time.Now())
	}
	prune()
	t := time.NewTicker(time.Hour)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			s := srv.Stats()
			log.Info("stats", "received", s.Received, "stored", s.Stored, "dropped", s.Dropped)
			prune()
		}
	}
}
