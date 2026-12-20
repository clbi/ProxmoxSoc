//go:build windows

package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/clbi/proxmoxsoc/internal/agent"
)

const serviceName = "socd-agent"

// runAsService runs the agent under the service manager when Windows
// started the program as a service.
func runAsService() (bool, error) {
	isSvc, err := svc.IsWindowsService()
	if err != nil || !isSvc {
		return false, nil
	}
	fs := flag.NewFlagSet("service", flag.ContinueOnError)
	configFile := fs.String("config", agent.DefaultConfigFile(), "")
	args := os.Args[1:]
	if len(args) > 0 && args[0] == "run" {
		args = args[1:]
	}
	fs.Parse(args)
	log, closeLog := serviceLog()
	defer closeLog()
	return true, svc.Run(serviceName, &service{configFile: *configFile, log: log})
}

// serviceLog writes the agent's own log to agent.log next to the config,
// keeping one older file when it grows past 10 MB.
func serviceLog() (*slog.Logger, func()) {
	path := filepath.Join(agent.DefaultPaths().ConfigDir, "agent.log")
	if fi, err := os.Stat(path); err == nil && fi.Size() > 10<<20 {
		os.Remove(path + ".1")
		os.Rename(path, path+".1")
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_APPEND, 0o600)
	if err != nil {
		return slog.New(slog.DiscardHandler), func() {}
	}
	return slog.New(slog.NewTextHandler(f, nil)), func() { f.Close() }
}

type service struct {
	configFile string
	log        *slog.Logger
}

func (s *service) Execute(args []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	var reason atomic.Value
	reason.Store("stop")
	go func() { done <- run(ctx, s.configFile, s.log, func() string { return reason.Load().(string) }) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case err := <-done:
			cancel()
			if err != nil {
				s.log.Error("socd-agent stannade", "err", err)
				return true, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				if c.Cmd == svc.Shutdown {
					reason.Store("shutdown")
				}
				status <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
				case <-time.After(20 * time.Second):
				}
				return false, 0
			}
		}
	}
}

func requireAdmin() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errNotRoot
	}
	return nil
}

// makePrivateDir creates dir readable only by SYSTEM and Administrators,
// since it holds the client key.
func makePrivateDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

func openService() (*mgr.Mgr, *mgr.Service, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, nil, err
	}
	s, err := m.OpenService(serviceName)
	if err != nil {
		m.Disconnect()
		return nil, nil, err
	}
	return m, s, nil
}

func stopService() error {
	m, s, err := openService()
	if err != nil {
		return nil // not installed
	}
	defer m.Disconnect()
	defer s.Close()
	st, err := s.Control(svc.Stop)
	if err != nil {
		return nil // not running
	}
	for deadline := time.Now().Add(30 * time.Second); st.State != svc.Stopped; {
		if time.Now().After(deadline) {
			return errors.New("tjänsten socd-agent stannade inte")
		}
		time.Sleep(300 * time.Millisecond)
		if st, err = s.Query(); err != nil {
			return err
		}
	}
	return nil
}

func installService(bin, conf string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	cfg := mgr.Config{
		DisplayName:      "socd-agent",
		Description:      "Skickar Windows-händelseloggen till socd.",
		StartType:        mgr.StartAutomatic,
		DelayedAutoStart: true,
	}
	s, err := m.OpenService(serviceName)
	if err == nil {
		old, err := s.Config()
		if err != nil {
			s.Close()
			return err
		}
		old.BinaryPathName = fmt.Sprintf(`"%s" run -config "%s"`, bin, conf)
		old.DisplayName, old.Description = cfg.DisplayName, cfg.Description
		old.StartType, old.DelayedAutoStart = cfg.StartType, cfg.DelayedAutoStart
		if err := s.UpdateConfig(old); err != nil {
			s.Close()
			return err
		}
	} else {
		s, err = m.CreateService(serviceName, bin, cfg, "run", "-config", conf)
		if err != nil {
			return err
		}
	}
	defer s.Close()
	s.SetRecoveryActions([]mgr.RecoveryAction{
		{Type: mgr.ServiceRestart, Delay: 5 * time.Second},
		{Type: mgr.ServiceRestart, Delay: 30 * time.Second},
		{Type: mgr.ServiceRestart, Delay: time.Minute},
	}, 24*60*60)
	return s.Start()
}

func removeService() error {
	m, s, err := openService()
	if err != nil {
		return errors.New("socd-agent är inte installerad som tjänst")
	}
	defer m.Disconnect()
	defer s.Close()
	s.Control(svc.Stop)
	return s.Delete()
}
