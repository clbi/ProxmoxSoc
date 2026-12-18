package syslog

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func TestReaderFraming(t *testing.T) {
	in := "<13>first line\n" +
		"\r\n" +
		"28 <13>1 - h a - - - multi\nline" + // octet counted, contains newline
		"<13>last without newline"
	r := NewReader(strings.NewReader(in))
	want := []string{"<13>first line", "<13>1 - h a - - - multi\nline", "<13>last without newline"}
	for i, w := range want {
		got, err := r.Next()
		if err != nil {
			t.Fatalf("message %d: %v", i, err)
		}
		if got != w {
			t.Errorf("message %d = %q, want %q", i, got, w)
		}
	}
	if _, err := r.Next(); err != io.EOF {
		t.Errorf("want EOF, got %v", err)
	}
}

func TestReaderTooLarge(t *testing.T) {
	r := NewReader(strings.NewReader("99999999 x"))
	if _, err := r.Next(); !errors.Is(err, ErrTooLarge) {
		t.Errorf("octet count: want ErrTooLarge, got %v", err)
	}
	r = NewReader(strings.NewReader("<13>" + strings.Repeat("a", MaxMessageSize+10) + "\n"))
	if _, err := r.Next(); !errors.Is(err, ErrTooLarge) {
		t.Errorf("line: want ErrTooLarge, got %v", err)
	}
}
