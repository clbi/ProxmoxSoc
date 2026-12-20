package agent

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Agent ties the sources on this machine to a Sender.
type Agent struct {
	Config  *Config
	Version string
	Log     *slog.Logger

	// Sources overrides the platform's sources (tests).
	Sources []Source
	// Sender overrides how records are sent (tests). Its State is set by Run.
	Sender *Sender

	// StopReason says why the agent is stopping, e.g. "shutdown" when the
	// machine is shutting down. socd raises an alert for any other reason.
	StopReason func() string
}

// Run ships logs until ctx is done.
func (a *Agent) Run(ctx context.Context) error {
	c := a.Config
	st, err := LoadState(c.StateFile)
	if err != nil {
		return fmt.Errorf("state: %w", err)
	}
	sources := a.Sources
	if sources == nil {
		sources = platformSources(c)
	}
	if len(sources) == 0 {
		return errors.New("inga loggkällor på det här systemet")
	}
	snd := a.Sender
	if snd == nil {
		tlsCfg, err := TLSConfig(c.CA, c.Cert, c.Key, c.ServerName)
		if err != nil {
			return err
		}
		snd = &Sender{Addr: c.Server, TLS: tlsCfg}
	}
	snd.Host = c.HostName()
	snd.State = st
	snd.Log = a.Log

	names := make([]string, len(sources))
	for i, s := range sources {
		names[i] = s.Name()
	}
	a.Log.Info("socd-agent startar", "version", a.Version, "server", c.Server, "värd", snd.Host, "källor", strings.Join(names, ", "))

	records := make(chan Record, 1000)
	status := func(what string) Record {
		return Record{
			Time:     time.Now(),
			App:      "socd-agent",
			Facility: FacilityDaemon,
			Severity: SevInfo,
			Message:  fmt.Sprintf("%s version=%s os=%s/%s sources=%s", what, a.Version, runtime.GOOS, runtime.GOARCH, strings.Join(names, ",")),
		}
	}
	records <- status("started") // before any source, so it comes first
	var wg sync.WaitGroup
	srcCtx, stopSources := context.WithCancel(ctx)
	for _, s := range sources {
		wg.Add(1)
		go func() {
			defer wg.Done()
			RunSource(srcCtx, s, records, st, a.Log)
		}()
	}
	if c.Heartbeat > 0 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			t := time.NewTicker(c.Heartbeat)
			defer t.Stop()
			for {
				select {
				case <-srcCtx.Done():
					return
				case <-t.C:
					send(srcCtx, records, status("heartbeat"))
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-srcCtx.Done():
				return
			case <-t.C:
				if err := st.Save(); err != nil {
					a.Log.Warn("kan inte spara läget", "err", err)
				}
			}
		}
	}()

	snd.Run(ctx, records)
	stopSources()
	wg.Wait()
	reason := "stop"
	if a.StopReason != nil {
		if r := a.StopReason(); r != "" {
			reason = r
		}
	}
	// Tell socd, so a stopped agent is not mistaken for a lost one, and so
	// someone stopping it is noticed.
	if !snd.Final(status("stopped reason="+reason), 5*time.Second) {
		a.Log.Warn("kunde inte meddela socd att agenten stoppas")
	}
	if err := st.Save(); err != nil {
		a.Log.Warn("kan inte spara läget", "err", err)
	}
	a.Log.Info("socd-agent stoppad")
	return nil
}
