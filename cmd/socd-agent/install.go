package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/clbi/proxmoxsoc/internal/agent"
)

func installCmd(args []string) error {
	fs := flag.NewFlagSet("install", flag.ExitOnError)
	server := fs.String("server", "", "socd:s TLS-adress, värd:port (t.ex. 192.168.1.20:6514)")
	serverName := fs.String("server-name", "", "namn i socd:s certifikat, om det inte är värden i -server")
	ca := fs.String("ca", "", "ca.crt från socd-pki")
	cert := fs.String("cert", "", "client.crt från socd-pki")
	key := fs.String("key", "", "client.key från socd-pki")
	hostname := fs.String("hostname", "", "värdnamn som syns i socd (standard: datorns namn)")
	skipTest := fs.Bool("skip-test", false, "hoppa över testanslutningen")
	fs.Usage = func() {
		fmt.Fprintf(os.Stderr, `usage: socd-agent install -server värd:port -ca ca.crt -cert client.crt -key client.key

Kopierar programmet och certifikaten på plats, skriver %s,
installerar socd-agent som tjänst och startar den. Kör igen för att
uppdatera programmet; utan -server behålls befintlig konfiguration.

`, agent.DefaultConfigFile())
		fs.PrintDefaults()
	}
	fs.Parse(args)

	if err := requireAdmin(); err != nil {
		return err
	}
	paths := agent.DefaultPaths()
	confFile := agent.DefaultConfigFile()
	if err := makePrivateDir(paths.ConfigDir); err != nil {
		return err
	}
	if paths.StateDir != paths.ConfigDir {
		if err := makePrivateDir(paths.StateDir); err != nil {
			return err
		}
	}

	_, statErr := os.Stat(confFile)
	haveConf := statErr == nil
	switch {
	case *server != "":
		if *ca == "" || *cert == "" || *key == "" {
			return errors.New("-ca, -cert och -key behövs tillsammans med -server")
		}
		for src, dst := range map[string]string{*ca: "ca.crt", *cert: "client.crt", *key: "client.key"} {
			if err := copyFile(src, filepath.Join(paths.ConfigDir, dst), 0o600); err != nil {
				return err
			}
		}
		if err := writeConfig(confFile, *server, *serverName, *hostname, haveConf); err != nil {
			return err
		}
	case !haveConf:
		fs.Usage()
		return errors.New("ingen konfiguration än: ange -server, -ca, -cert och -key")
	}

	cfg, err := agent.LoadConfig(confFile)
	if err != nil {
		return err
	}
	if !*skipTest {
		if err := sendTest(cfg); err != nil {
			return fmt.Errorf("testanslutningen till %s misslyckades: %w\n(kör med -skip-test för att installera ändå)", cfg.Server, err)
		}
		fmt.Printf("Ansluten till socd på %s.\n", cfg.Server)
	}

	if err := stopService(); err != nil {
		return err
	}
	if err := installBinary(paths.Binary); err != nil {
		return err
	}
	if err := installService(paths.Binary, confFile); err != nil {
		return err
	}
	fmt.Printf("socd-agent är installerad och igång som %s.\n", cfg.HostName())
	fmt.Println("I socd: socd search -since 10m -host", cfg.HostName())
	return nil
}

func uninstallCmd(args []string) error {
	fs := flag.NewFlagSet("uninstall", flag.ExitOnError)
	fs.Parse(args)
	if err := requireAdmin(); err != nil {
		return err
	}
	if err := removeService(); err != nil {
		return err
	}
	paths := agent.DefaultPaths()
	fmt.Printf("Tjänsten är borttagen. Konfiguration och certifikat ligger kvar i %s, programmet i %s.\n", paths.ConfigDir, paths.Binary)
	return nil
}

func writeConfig(path, server, serverName, hostname string, replace bool) error {
	var b strings.Builder
	b.WriteString("# socd-agent. Se docs/agent.md i ProxmoxSoc.\n")
	fmt.Fprintf(&b, "server = %s\n", server)
	if serverName != "" {
		fmt.Fprintf(&b, "server-name = %s\n", serverName)
	}
	b.WriteString("ca = ca.crt\ncert = client.crt\nkey = client.key\n")
	if hostname != "" {
		fmt.Fprintf(&b, "hostname = %s\n", hostname)
	}
	b.WriteString(configHints)
	if replace {
		if err := os.Rename(path, path+".bak"); err != nil {
			return err
		}
		fmt.Printf("Tidigare konfiguration sparad som %s.bak.\n", path)
	}
	return os.WriteFile(path, []byte(b.String()), 0o600)
}

const configHints = `
# Skicka en livstecken-rad så här ofta (0 = av).
# heartbeat = 5m

# Linux: läs journald (standard på). journalctl-argument kan läggas till:
# journald = true
# journald-arg = --unit=ssh

# macOS: vilka poster i unified log som skickas (NSPredicate). Standard är
# inloggningar, sudo, ssh, skärmdelning, Gatekeeper, XProtect och användare.
# macos-predicate = process == "sudo"

# Windows: kanaler och händelse-id. Anges ingen kanal används standardlistan
# (Security, System, Defender, PowerShell, Schemaläggaren och Sysmon).
# windows-channel = Security: 4624,4625,4720
# windows-channel = Microsoft-Windows-Sysmon/Operational
`

// copyFile copies src to dst with the given mode, replacing dst.
func copyFile(src, dst string, mode fs.FileMode) error {
	if a, b := absPath(src), absPath(dst); a == b {
		return os.Chmod(dst, mode)
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(tmp)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return err
	}
	os.Remove(dst) // Windows cannot rename over an existing file
	return os.Rename(tmp, dst)
}

// installBinary copies the running program to dst unless it already runs
// from there. It writes a new file and renames it, so a running copy is
// not overwritten in place.
func installBinary(dst string) error {
	self, err := os.Executable()
	if err != nil {
		return err
	}
	if s, err := filepath.EvalSymlinks(self); err == nil {
		self = s
	}
	if d, err := filepath.EvalSymlinks(dst); err == nil && d == self {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	return copyFile(self, dst, 0o755)
}

func absPath(p string) string {
	if a, err := filepath.Abs(p); err == nil {
		p = a
	}
	if r, err := filepath.EvalSymlinks(p); err == nil {
		p = r
	}
	return filepath.Clean(p)
}
