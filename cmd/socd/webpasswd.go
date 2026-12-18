package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/clbi/proxmoxsoc/internal/web"
)

// webPasswd reads a password twice from stdin and writes its bcrypt hash.
// Input is not echoed when stdin is a terminal and stty is available.
func webPasswd(args []string) error {
	fs := flag.NewFlagSet("web-passwd", flag.ExitOnError)
	file := fs.String("file", "/etc/socd/web-password", "where to write the hash")
	fs.Parse(args)

	in := bufio.NewReader(os.Stdin)
	read := func(prompt string) (string, error) {
		fmt.Fprint(os.Stderr, prompt)
		line, err := in.ReadString('\n')
		fmt.Fprintln(os.Stderr)
		if err != nil && line == "" {
			return "", err
		}
		return strings.TrimRight(line, "\r\n"), nil
	}
	restore := noEcho()
	pw, err := read("Nytt lösenord (minst 12 tecken): ")
	if err == nil {
		var again string
		again, err = read("Samma igen: ")
		if err == nil && again != pw {
			err = errors.New("lösenorden skiljer sig")
		}
	}
	restore()
	if err != nil {
		return err
	}
	hash, err := web.HashPassword(pw)
	if err != nil {
		return err
	}
	tmp := filepath.Join(filepath.Dir(*file), ".web-password.tmp")
	if err := os.WriteFile(tmp, []byte(hash+"\n"), 0o640); err != nil {
		return err
	}
	if err := os.Rename(tmp, *file); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "Sparat i %s. Ge gruppen socd läsrätt: chgrp socd %s\n", *file, *file)
	return nil
}
