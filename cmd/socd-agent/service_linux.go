//go:build linux

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
)

const unitFile = "/etc/systemd/system/socd-agent.service"

const unitTemplate = `[Unit]
Description=socd-agent: skickar loggar till socd
Documentation=https://github.com/clbi/ProxmoxSoc/blob/main/docs/agent.md
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=%s run -config %s
Restart=always
RestartSec=5
# root behövs för att läsa hela journalen; resten av systemet är skrivskyddat.
StateDirectory=socd-agent
StateDirectoryMode=0700
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
NoNewPrivileges=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
MemoryMax=128M

[Install]
WantedBy=multi-user.target
`

func systemd() error {
	if _, err := exec.LookPath("systemctl"); err != nil {
		return errors.New("systemctl saknas: installationen stöder bara systemd. Kör 'socd-agent run' från din init i stället")
	}
	return nil
}

func stopService() error {
	if _, err := os.Stat(unitFile); err == nil {
		sh("systemctl", "stop", "socd-agent")
	}
	return nil
}

func installService(bin, conf string) error {
	if err := systemd(); err != nil {
		return err
	}
	if err := os.WriteFile(unitFile, fmt.Appendf(nil, unitTemplate, bin, conf), 0o644); err != nil {
		return err
	}
	if err := sh("systemctl", "daemon-reload"); err != nil {
		return err
	}
	return sh("systemctl", "enable", "--now", "socd-agent")
}

func removeService() error {
	if _, err := os.Stat(unitFile); errors.Is(err, fs.ErrNotExist) {
		return errors.New("socd-agent är inte installerad som tjänst")
	}
	sh("systemctl", "disable", "--now", "socd-agent")
	if err := os.Remove(unitFile); err != nil {
		return err
	}
	return sh("systemctl", "daemon-reload")
}
