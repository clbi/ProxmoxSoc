package agent

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os/exec"
	"strings"
	"time"
)

// Source reads log entries from the local machine.
type Source interface {
	// Name identifies the source in the state file and in logs.
	Name() string
	// Run sends records to out until ctx is done or reading fails. cursor
	// is the saved position ("" on first start).
	Run(ctx context.Context, out chan<- Record, cursor string) error
}

// RunSource runs src, restarting it with backoff when it fails, until ctx
// is done. Each restart resumes from the position last sent to socd.
func RunSource(ctx context.Context, src Source, out chan<- Record, st *State, log *slog.Logger) {
	backoff := 2 * time.Second
	for {
		start := time.Now()
		err := src.Run(ctx, out, st.Get(src.Name()))
		if ctx.Err() != nil {
			return
		}
		if errors.Is(err, ErrUnavailable) {
			log.Info("källan finns inte här, hoppar över", "källa", src.Name(), "err", err)
			return
		}
		if time.Since(start) > time.Minute {
			backoff = 2 * time.Second
		}
		log.Warn("källan stannade, startar om", "källa", src.Name(), "err", err, "om", backoff)
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 5*time.Minute)
	}
}

// ErrUnavailable means a source does not exist on this machine (e.g. a
// Windows channel for software that is not installed).
var ErrUnavailable = errors.New("finns inte")

// runLines starts a command and calls fn for each line of its output. The
// command is killed when ctx ends. Lines longer than 1 MiB are skipped.
func runLines(ctx context.Context, name string, args []string, fn func(line []byte) error) error {
	cmd := exec.CommandContext(ctx, name, args...)
	var stderr strings.Builder
	cmd.Stderr = &limitedWriter{w: &stderr, n: 4096}
	// Don't hang on a child process that keeps stderr open after the
	// command itself has been killed.
	cmd.WaitDelay = 2 * time.Second
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	r := bufio.NewReaderSize(stdout, 64*1024)
	var ferr error
	for {
		line, err := readLine(r, 1<<20)
		if err != nil {
			if !errors.Is(err, io.EOF) {
				ferr = err
			}
			break
		}
		if line == nil {
			continue
		}
		if err := fn(line); err != nil {
			ferr = err
			break
		}
	}
	cmd.Process.Kill()
	werr := cmd.Wait()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	if ferr != nil {
		return ferr
	}
	msg := strings.TrimSpace(stderr.String())
	if werr != nil {
		if msg != "" {
			return fmt.Errorf("%s: %v: %s", name, werr, msg)
		}
		return fmt.Errorf("%s: %v", name, werr)
	}
	if msg != "" {
		return fmt.Errorf("%s: %w: %s", name, errExited, msg)
	}
	return fmt.Errorf("%s: %w", name, errExited)
}

// errExited is returned by runLines when the command ended by itself
// without an error.
var errExited = errors.New("avslutades")

// readLine returns the next line without its newline, or nil for a line
// longer than max (which is skipped).
func readLine(r *bufio.Reader, max int) ([]byte, error) {
	var out []byte
	tooLong := false
	for {
		chunk, isPrefix, err := r.ReadLine()
		if err != nil {
			return nil, err
		}
		if !tooLong {
			out = append(out, chunk...)
			if len(out) > max {
				tooLong, out = true, nil
			}
		}
		if !isPrefix {
			if tooLong {
				return nil, nil
			}
			if out == nil {
				out = []byte{}
			}
			return out, nil
		}
	}
}

type limitedWriter struct {
	w io.Writer
	n int
}

func (l *limitedWriter) Write(p []byte) (int, error) {
	if l.n > 0 {
		q := p
		if len(q) > l.n {
			q = q[:l.n]
		}
		l.w.Write(q)
		l.n -= len(q)
	}
	return len(p), nil
}

// send delivers r to out, or returns ctx's error.
func send(ctx context.Context, out chan<- Record, r Record) error {
	select {
	case out <- r:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
