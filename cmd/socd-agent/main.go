// Command socd-agent ships a machine's own logs to socd: the systemd
// journal on Linux, the unified log on macOS and the Event Log on Windows.
//
//	socd-agent install   install as a service and start it
//	socd-agent run       ship logs in the foreground
//	socd-agent test      send one test message to socd
//	socd-agent uninstall stop and remove the service
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"github.com/clbi/proxmoxsoc/internal/agent"
)

var version = "dev"

func main() {
	// Started by the Windows service manager: no arguments to parse there
	// beyond the ones the service was installed with.
	if handled, err := runAsService(); handled {
		if err != nil {
			fmt.Fprintln(os.Stderr, "socd-agent:", err)
			os.Exit(1)
		}
		return
	}
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "run":
		err = runCmd(os.Args[2:])
	case "install":
		err = installCmd(os.Args[2:])
	case "uninstall":
		err = uninstallCmd(os.Args[2:])
	case "test":
		err = testCmd(os.Args[2:])
	case "version":
		fmt.Println(version)
	case "-h", "--help", "help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "socd-agent:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `usage: socd-agent <command> [flags]

commands:
  install    install as a service, start it, and check the connection
  uninstall  stop and remove the service (configuration is kept)
  run        ship logs in the foreground
  test       send one test message to socd
  version    print version

Default config file: %s
Run "socd-agent <command> -h" for flags.
`, agent.DefaultConfigFile())
}

func runCmd(args []string) error {
	fs := flag.NewFlagSet("run", flag.ExitOnError)
	configFile := fs.String("config", agent.DefaultConfigFile(), "config file")
	verbose := fs.Bool("v", false, "debug logging")
	fs.Parse(args)

	level := slog.LevelInfo
	if *verbose {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level}))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return run(ctx, *configFile, log, stopReason)
}

func run(ctx context.Context, configFile string, log *slog.Logger, reason func() string) error {
	cfg, err := agent.LoadConfig(configFile)
	if err != nil {
		return err
	}
	a := &agent.Agent{Config: cfg, Version: version, Log: log, StopReason: reason}
	return a.Run(ctx)
}

func testCmd(args []string) error {
	fs := flag.NewFlagSet("test", flag.ExitOnError)
	configFile := fs.String("config", agent.DefaultConfigFile(), "config file")
	fs.Parse(args)
	cfg, err := agent.LoadConfig(*configFile)
	if err != nil {
		return err
	}
	if err := sendTest(cfg); err != nil {
		return err
	}
	fmt.Printf("Testmeddelande skickat till %s från %s.\nI socd: socd search -since 5m -app socd-agent\n", cfg.Server, cfg.HostName())
	return nil
}

// sendTest connects to socd and sends one message.
func sendTest(cfg *agent.Config) error {
	tlsCfg, err := agent.TLSConfig(cfg.CA, cfg.Cert, cfg.Key, cfg.ServerName)
	if err != nil {
		return err
	}
	return agent.SendOnce(context.Background(), cfg.Server, tlsCfg, cfg.HostName(), agent.Record{
		App:      "socd-agent",
		Facility: agent.FacilityDaemon,
		Severity: agent.SevNotice,
		Message:  "test from socd-agent " + version,
	})
}

var errNotRoot = errors.New("kör som root (sudo) eller, på Windows, som administratör")
