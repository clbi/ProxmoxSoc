// Command socd is a small SIEM for a home Proxmox environment.
//
//	socd serve   receive syslog and store it
//	socd search  search stored events
//	socd rules   check or test rules
//	socd alerts  list and acknowledge alerts
package main

import (
	"fmt"
	"os"
)

var version = "dev"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "search":
		err = search(os.Args[2:], os.Stdout)
	case "rules":
		err = rulesCmd(os.Args[2:], os.Stdout)
	case "sigma":
		err = sigmaCmd(os.Args[2:], os.Stdout)
	case "alerts":
		err = alertsCmd(os.Args[2:], os.Stdout)
	case "web-passwd":
		err = webPasswd(os.Args[2:])
	case "web-passkey":
		err = webPasskey(os.Args[2:], os.Stdout)
	case "version":
		fmt.Println(version)
	case "-h", "--help", "help":
		usage()
	default:
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "socd:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `usage: socd <command> [flags]

commands:
  serve    receive syslog and store it
  search   search stored events
  rules    check rules, or test them against stored events
  sigma    import Sigma rules (e.g. from SigmaHQ) that socd can run
  alerts   list and acknowledge alerts
  web-passwd  set the password for the web interface
  web-passkey list or remove passkeys for the web interface
  version  print version

Run "socd <command> -h" for flags.
`)
}
