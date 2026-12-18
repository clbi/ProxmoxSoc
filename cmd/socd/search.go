package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/clbi/proxmoxsoc/internal/store"
)

func search(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("search", flag.ExitOnError)
	dataDir := fs.String("data", "/var/lib/socd", "directory for event databases")
	host := fs.String("host", "", "only this host")
	app := fs.String("app", "", "only this app (e.g. sshd, pvedaemon)")
	since := fs.Duration("since", 24*time.Hour, "how far back to search")
	limit := fs.Int("limit", 50, "max events")
	asJSON := fs.Bool("json", false, "print JSON lines")
	fs.Usage = func() {
		fmt.Fprintln(fs.Output(), "usage: socd search [flags] [text]\n\ntext uses SQLite FTS5 syntax, e.g. 'Failed AND password'.")
		fs.PrintDefaults()
	}
	fs.Parse(args)

	st, err := store.Open(*dataDir)
	if err != nil {
		return err
	}
	defer st.Close()

	events, err := st.Search(context.Background(), store.Query{
		Text:  strings.Join(fs.Args(), " "),
		Host:  *host,
		App:   *app,
		Since: time.Now().Add(-*since),
		Limit: *limit,
	})
	if err != nil {
		return err
	}

	if *asJSON {
		enc := json.NewEncoder(out)
		for _, ev := range events {
			if err := enc.Encode(ev); err != nil {
				return err
			}
		}
		return nil
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	for i := len(events) - 1; i >= 0; i-- { // oldest first, like a log
		ev := events[i]
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n",
			ev.Timestamp.Local().Format("2006-01-02 15:04:05"), ev.Host, ev.App, ev.Message)
	}
	return tw.Flush()
}
