//go:build darwin

package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
)

const (
	launchdLabel = "io.github.clbi.socd-agent"
	plistFile    = "/Library/LaunchDaemons/" + launchdLabel + ".plist"
	agentLog     = "/var/log/socd-agent.log"
)

const plistTemplate = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>%s</string>
	<key>ProgramArguments</key>
	<array>
		<string>%s</string>
		<string>run</string>
		<string>-config</string>
		<string>%s</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>ThrottleInterval</key>
	<integer>10</integer>
	<key>StandardErrorPath</key>
	<string>%s</string>
	<key>ProcessType</key>
	<string>Background</string>
</dict>
</plist>
`

func stopService() error {
	if _, err := os.Stat(plistFile); err == nil {
		sh("launchctl", "bootout", "system/"+launchdLabel)
	}
	return nil
}

func installService(bin, conf string) error {
	if err := os.WriteFile(plistFile, fmt.Appendf(nil, plistTemplate, launchdLabel, bin, conf, agentLog), 0o644); err != nil {
		return err
	}
	// Binaries copied from a download carry a quarantine flag that stops
	// launchd from starting them.
	sh("xattr", "-d", "com.apple.quarantine", bin)
	return sh("launchctl", "bootstrap", "system", plistFile)
}

func removeService() error {
	if _, err := os.Stat(plistFile); errors.Is(err, fs.ErrNotExist) {
		return errors.New("socd-agent är inte installerad som tjänst")
	}
	sh("launchctl", "bootout", "system/"+launchdLabel)
	return os.Remove(plistFile)
}
