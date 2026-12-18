package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/clbi/proxmoxsoc/internal/rules"
)

// sigmaCmd implements "socd sigma import": it reads Sigma rules, keeps the
// ones socd can run against the logs it receives, and copies them
// unchanged into a rules directory.
func sigmaCmd(args []string, out io.Writer) error {
	if len(args) == 0 || args[0] != "import" {
		return errors.New(`usage: socd sigma import -out DIR [flags] PATH...`)
	}
	fl := flag.NewFlagSet("sigma import", flag.ExitOnError)
	outDir := fl.String("out", "", "directory to copy usable rules into (required unless -dry-run)")
	dry := fl.Bool("dry-run", false, "only report what would be imported")
	minLevel := fl.String("min-level", "low", "skip rules below this level")
	statuses := fl.String("status", "stable,test,experimental", "statuses to import, comma separated")
	verbose := fl.Bool("v", false, "list every skipped file and why")
	fl.Parse(args[1:])
	if fl.NArg() == 0 {
		return errors.New("give one or more Sigma files or directories")
	}
	if *outDir == "" && !*dry {
		return errors.New("-out is required (or use -dry-run)")
	}
	min, err := rules.ParseSeverity(*minLevel)
	if err != nil {
		return err
	}
	allowed := map[string]bool{}
	for _, s := range strings.Split(*statuses, ",") {
		allowed[strings.TrimSpace(s)] = true
	}

	var files []string
	for _, p := range fl.Args() {
		err := filepath.WalkDir(p, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() && (strings.HasSuffix(path, ".yml") || strings.HasSuffix(path, ".yaml")) {
				files = append(files, path)
			}
			return nil
		})
		if err != nil {
			return err
		}
	}
	sort.Strings(files)

	reasons := map[string]int{}
	var imported []string
	taken := map[string]string{}
	skip := func(f, why string) {
		reasons[why]++
		if *verbose {
			fmt.Fprintf(out, "skip  %s: %s\n", f, why)
		}
	}
	for _, f := range files {
		rs, err := rules.LoadFile(f)
		if err != nil {
			skip(f, skipReason(err))
			continue
		}
		if len(rs) == 0 || rs[0].Sigma == nil {
			skip(f, "inte en Sigma-regel")
			continue
		}
		r := rs[0]
		switch {
		case !allowed[strings.ToLower(r.Sigma.Status)]:
			skip(f, "status "+r.Sigma.Status)
			continue
		case r.Severity < min:
			skip(f, "nivå "+r.Severity.String())
			continue
		case taken[r.ID] != "":
			skip(f, "samma id som "+taken[r.ID])
			continue
		}
		taken[r.ID] = f
		imported = append(imported, f)
		if *verbose || *dry {
			fmt.Fprintf(out, "ok    %-50s %-8s %s\n", r.ID, r.Severity, r.Sigma.Logsource)
		}
		if *dry {
			continue
		}
		data, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		if err := os.MkdirAll(*outDir, 0o755); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(*outDir, filepath.Base(f)), data, 0o644); err != nil {
			return err
		}
	}

	fmt.Fprintf(out, "\n%d av %d filer kan köras av socd", len(imported), len(files))
	if !*dry {
		fmt.Fprintf(out, " och har kopierats till %s", *outDir)
	}
	fmt.Fprintln(out, ".")
	if len(reasons) > 0 {
		fmt.Fprintln(out, "Överhoppade:")
		type kv struct {
			k string
			n int
		}
		var list []kv
		for k, n := range reasons {
			list = append(list, kv{k, n})
		}
		sort.Slice(list, func(i, j int) bool { return list[i].n > list[j].n || list[i].n == list[j].n && list[i].k < list[j].k })
		for _, e := range list {
			fmt.Fprintf(out, "  %5d  %s\n", e.n, e.k)
		}
	}
	return nil
}

var quoted = regexp.MustCompile(`"[^"]*"`)

// skipReason shortens a load error to something that groups well.
func skipReason(err error) string {
	msg := err.Error()
	if i := strings.Index(msg, "(Sigma): "); i >= 0 {
		msg = msg[i+len("(Sigma): "):]
	} else if i := strings.LastIndex(msg, ": "); i >= 0 {
		msg = msg[i+2:]
	}
	if strings.HasPrefix(msg, "detection.") {
		if i := strings.Index(msg, ": "); i >= 0 {
			msg = msg[i+2:]
		}
	}
	if strings.HasPrefix(msg, "okänd sökning") || strings.HasPrefix(msg, "inga sökningar") {
		msg = quoted.ReplaceAllString(msg, "…")
	}
	return msg
}
