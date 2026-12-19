package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"text/tabwriter"
	"time"

	"github.com/clbi/proxmoxsoc/internal/web"
)

// webPasskey lists or removes passkeys for the web interface. Passkeys are
// added in the browser, under Inloggning.
func webPasskey(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("web-passkey", flag.ExitOnError)
	file := fs.String("file", "/var/lib/socd/web-passkeys.json", "passkey file")
	fs.Usage = func() {
		fmt.Fprint(fs.Output(), "usage: socd web-passkey [-file f] list | remove <name>\n")
		fs.PrintDefaults()
	}
	fs.Parse(args)

	switch fs.Arg(0) {
	case "list", "":
		keys, err := web.ListPasskeys(*file)
		if err != nil {
			return err
		}
		if len(keys) == 0 {
			fmt.Fprintln(out, "Inga passkeys registrerade.")
			return nil
		}
		tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "NAMN\tTYP\tSKAPAD\tSENAST ANVÄND")
		for _, k := range keys {
			kind := "enhetsbunden"
			if k.Synced {
				kind = "synkad"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", k.Name, kind, stamp(k.Created), stamp(k.LastUsed))
		}
		return tw.Flush()
	case "remove":
		if fs.NArg() != 2 {
			return errors.New("usage: socd web-passkey remove <name>")
		}
		if err := web.RemovePasskey(*file, fs.Arg(1)); err != nil {
			return err
		}
		fmt.Fprintf(out, "Tog bort %q. Det gäller direkt, ingen omstart behövs.\n", fs.Arg(1))
		return nil
	}
	fs.Usage()
	return fmt.Errorf("unknown subcommand %q", fs.Arg(0))
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return "–"
	}
	return t.Local().Format("2006-01-02 15:04")
}
