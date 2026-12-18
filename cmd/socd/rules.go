package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"sort"
	"text/tabwriter"
	"time"

	"github.com/clbi/proxmoxsoc/internal/rules"
	"github.com/clbi/proxmoxsoc/internal/store"
)

func rulesCmd(args []string, out io.Writer) error {
	if len(args) == 0 {
		return errors.New("usage: socd rules check|test [flags]")
	}
	fs := flag.NewFlagSet("rules "+args[0], flag.ExitOnError)
	dir := fs.String("rules", "/etc/socd/rules", "directory with rules")
	dataDir := fs.String("data", "/var/lib/socd", "directory for event databases (test)")
	since := fs.Duration("since", 24*time.Hour, "how far back to replay (test)")
	only := fs.String("rule", "", "test only this rule id (test)")
	fs.Parse(args[1:])

	rs, err := rules.LoadDir(*dir)
	if err != nil {
		return err
	}

	switch args[0] {
	case "check":
		tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		fmt.Fprintln(tw, "ID\tSEVERITY\tTYPE\tSTATUS\tTITLE")
		for _, r := range rs {
			kind := "single"
			if r.Threshold != nil {
				kind = fmt.Sprintf("threshold %d/%s", r.Threshold.Count, time.Duration(r.Threshold.Window))
			} else if r.FirstSeen != nil {
				kind = "first_seen"
			}
			status := "on"
			if r.Disabled {
				status = "off"
			}
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", r.ID, r.Severity, kind, status, r.Title)
		}
		tw.Flush()
		fmt.Fprintf(out, "\n%d rules OK\n", len(rs))
		return nil

	case "test":
		if *only != "" {
			var keep []*rules.Rule
			for _, r := range rs {
				if r.ID == *only {
					r.Disabled = false
					keep = append(keep, r)
				}
			}
			if len(keep) == 0 {
				return fmt.Errorf("no rule %q", *only)
			}
			rs = keep
		}
		st, err := store.Open(*dataDir)
		if err != nil {
			return err
		}
		defer st.Close()
		evs, err := st.Search(context.Background(), store.Query{Since: time.Now().Add(-*since), Limit: 5_000_000})
		if err != nil {
			return err
		}
		// Replay oldest first, like they arrived.
		sort.SliceStable(evs, func(i, j int) bool { return evs[i].Received.Before(evs[j].Received) })
		// MemorySeen: a replay must not mark keys as seen for the live server.
		eng := rules.NewEngine(rs, &rules.MemorySeen{})
		counts := map[string]int{}
		tw := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
		for _, ev := range evs {
			alerts, _ := eng.Evaluate(ev)
			for _, a := range alerts {
				counts[a.RuleID]++
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", a.Time.Local().Format("2006-01-02 15:04:05"), a.Severity, a.RuleID, a.Title)
			}
		}
		tw.Flush()
		fmt.Fprintf(out, "\n%d events replayed from the last %s\n", len(evs), *since)
		for _, r := range eng.Rules() {
			fmt.Fprintf(out, "  %-30s %d alerts\n", r.ID, counts[r.ID])
		}
		return nil
	}
	return fmt.Errorf("unknown rules command %q", args[0])
}
