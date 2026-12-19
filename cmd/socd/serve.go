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
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/clbi/proxmoxsoc/internal/alert"
	"github.com/clbi/proxmoxsoc/internal/cloudflare"
	"github.com/clbi/proxmoxsoc/internal/ingest"
	"github.com/clbi/proxmoxsoc/internal/rules"
	"github.com/clbi/proxmoxsoc/internal/store"
	"github.com/clbi/proxmoxsoc/internal/web"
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
	rulesDir := fs.String("rules", "/etc/socd/rules", "directory with detection rules (*.yml); reloaded on SIGHUP")
	haFile := fs.String("ha-webhook-file", "/etc/socd/ha-webhook", "file holding the Home Assistant webhook URL (missing: no push)")
	haMin := fs.String("ha-min-severity", "high", "lowest severity pushed to Home Assistant")
	webAddr := fs.String("web", ":8443", "address for the web interface over TLS (empty to disable)")
	webPass := fs.String("web-password-file", "/etc/socd/web-password", "bcrypt hash for the web interface (socd web-passwd)")
	webOrigin := fs.String("web-origin", "", "address users browse to, e.g. https://socd.example.com; turns on passkeys (empty: off)")
	webPasskeys := fs.String("web-passkey-file", "", "where passkeys are stored (default <data>/web-passkeys.json)")
	webPwLogin := fs.Bool("web-password-login", true, "allow password login; false turns it off while a passkey is registered")
	cfZone := fs.String("cloudflare-zone", "", "Cloudflare zone, e.g. example.com; with a token the alert page can push blocking rules (empty: off)")
	cfToken := fs.String("cloudflare-token-file", "/etc/socd/cloudflare-token", "file holding a Cloudflare API token for -cloudflare-zone")
	webProxies := fs.String("web-trusted-proxies", "", "comma-separated IPs or CIDRs of reverse proxies whose X-Forwarded-For is trusted")
	fs.Parse(args)

	log := slog.New(slog.NewTextHandler(os.Stderr, nil))

	st, err := store.Open(*dataDir)
	if err != nil {
		return err
	}
	defer st.Close()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	alerts, err := alert.OpenStore(*dataDir)
	if err != nil {
		return err
	}
	defer alerts.Close()

	notify, err := homeAssistant(*haFile, *haMin, log)
	if err != nil {
		return err
	}
	if notify != nil {
		notify.Start(ctx)
	}

	det := &alert.Detector{Events: st, Alerts: alerts, Notify: notify, Log: log}
	loadRules := func() {
		rs, err := loadRulesDir(*rulesDir)
		if err != nil {
			log.Error("load rules, keeping the previous set", "dir", *rulesDir, "err", err)
			return
		}
		det.SetRules(rs)
		log.Info("rules loaded", "dir", *rulesDir, "count", len(rs))
	}
	loadRules()
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case <-hup:
				loadRules()
			}
		}
	}()

	srv := ingest.New(ingest.Config{}, det, log)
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

	if *webAddr != "" {
		proxies, err := parsePrefixes(*webProxies)
		if err != nil {
			return fmt.Errorf("-web-trusted-proxies: %w", err)
		}
		pkFile := *webPasskeys
		if pkFile == "" {
			pkFile = filepath.Join(*dataDir, "web-passkeys.json")
		}
		wc := web.Config{
			PasswordFile: *webPass, Origin: *webOrigin, PasskeyFile: pkFile,
			DisablePasswordLogin: !*webPwLogin, TrustedProxies: proxies,
		}
		if wc.Cloudflare, err = cloudflareClient(*cfZone, *cfToken); err != nil {
			return err
		}
		if wc.Cloudflare != nil {
			log.Info("cloudflare rules enabled", "zone", *cfZone)
		}
		if err := startWeb(ctx, *webAddr, wc, *certFile, *keyFile, st, alerts, det, srv, log, start); err != nil {
			return err
		}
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

func startWeb(ctx context.Context, addr string, wc web.Config, certFile, keyFile string, st *store.Store,
	alerts *alert.Store, det *alert.Detector, srv *ingest.Server, log *slog.Logger, start func(string, func() error)) error {
	if _, err := os.Stat(wc.PasswordFile); os.IsNotExist(err) {
		log.Warn("web interface disabled: no password file; create one with socd web-passwd", "file", wc.PasswordFile)
		return nil
	}
	wc.Events, wc.Alerts, wc.Rules, wc.Log, wc.AuditEvent = st, alerts, det.Rules, log, srv.Submit
	ui, err := web.New(wc)
	if err != nil {
		return err
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return fmt.Errorf("web: %w", err)
	}
	hs := &http.Server{
		Addr:              addr,
		Handler:           ui,
		TLSConfig:         &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      2 * time.Minute, // rule tests over a week can take a while
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	log.Info("listening", "transport", "https", "addr", l.Addr(), "passkeys", wc.Origin != "", "password_login", !wc.DisablePasswordLogin)
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		hs.Shutdown(sctx)
	}()
	start("web", func() error {
		if err := hs.ServeTLS(l, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
		return nil
	})
	return nil
}

// parsePrefixes parses a comma-separated list of IPs and CIDRs.
func parsePrefixes(list string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(list, ",") {
		f = strings.TrimSpace(f)
		if f == "" {
			continue
		}
		if p, err := netip.ParsePrefix(f); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(f)
		if err != nil {
			return nil, fmt.Errorf("%q is not an IP or CIDR", f)
		}
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

// loadRulesDir loads rules, treating a missing directory as no rules.
func loadRulesDir(dir string) ([]*rules.Rule, error) {
	if _, err := os.Stat(dir); os.IsNotExist(err) {
		return nil, nil
	}
	return rules.LoadDir(dir)
}

func homeAssistant(file, minSeverity string, log *slog.Logger) (*alert.HomeAssistant, error) {
	min, err := rules.ParseSeverity(minSeverity)
	if err != nil {
		return nil, err
	}
	b, err := os.ReadFile(file)
	if os.IsNotExist(err) {
		log.Info("no Home Assistant webhook configured; alerts are only stored", "file", file)
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	u := strings.TrimSpace(string(b))
	if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
		return nil, fmt.Errorf("%s: want an http(s) URL", file)
	}
	log.Info("Home Assistant push enabled", "min_severity", min)
	return &alert.HomeAssistant{URL: u, MinSeverity: min, Log: log}, nil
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

// cloudflareClient returns nil when no zone is set.
func cloudflareClient(zone, tokenFile string) (*cloudflare.Client, error) {
	if zone == "" {
		return nil, nil
	}
	b, err := os.ReadFile(tokenFile)
	if err != nil {
		return nil, fmt.Errorf("-cloudflare-zone needs a token: %w", err)
	}
	token := strings.TrimSpace(string(b))
	if token == "" {
		return nil, fmt.Errorf("-cloudflare-token-file %s is empty", tokenFile)
	}
	return &cloudflare.Client{Token: token, Zone: zone}, nil
}
