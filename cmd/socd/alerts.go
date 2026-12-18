package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/clbi/proxmoxsoc/internal/alert"
	"github.com/clbi/proxmoxsoc/internal/rules"
)

func alertsCmd(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("alerts", flag.ExitOnError)
	dataDir := fs.String("data", "/var/lib/socd", "data directory")
	status := fs.String("status", "open", "open, acked, closed or all")
	since := fs.Duration("since", 7*24*time.Hour, "how far back")
	minSev := fs.String("min-severity", "info", "lowest severity to show")
	ack := fs.Int64("ack", 0, "acknowledge the alert with this id")
	closeID := fs.Int64("close", 0, "close the alert with this id")
	fs.Parse(args)

	st, err := alert.OpenStore(*dataDir)
	if err != nil {
		return err
	}
	defer st.Close()
	ctx := context.Background()

	if *ack != 0 {
		return st.SetStatus(ctx, *ack, alert.StatusAcked)
	}
	if *closeID != 0 {
		return st.SetStatus(ctx, *closeID, alert.StatusClosed)
	}

	sev, err := rules.ParseSeverity(*minSev)
	if err != nil {
		return err
	}
	q := alert.Query{Status: *status, MinSeverity: sev, Since: time.Now().Add(-*since), Limit: 500}
	if *status == "all" {
		q.Status = ""
	}
	list, err := st.List(ctx, q)
	if err != nil {
		return err
	}
	tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ID\tTIME\tSEVERITY\tSTATUS\tCOUNT\tTITLE")
	for _, a := range list {
		fmt.Fprintf(tw, "%d\t%s\t%s\t%s\t%d\t%s\n", a.ID, a.Time.Local().Format("2006-01-02 15:04"),
			strings.ToUpper(a.Severity.String()), a.Status, a.Count, a.Title)
	}
	return tw.Flush()
}
