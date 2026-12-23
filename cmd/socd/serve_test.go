package main

import (
	"fmt"
	"testing"
)

func TestParseNeverBlock(t *testing.T) {
	for in, want := range map[string]string{
		"": "[] []",
		"192.0.2.7, home.example.com,2001:db8::/32": "[192.0.2.7/32 2001:db8::/32] [home.example.com]",
		"192.0.2.300":    "error",
		"192.0.2.0/33":   "error",
		"home":           "error",
		"-x.example.com": "error",
	} {
		nets, names, err := parseNeverBlock(in)
		got := fmt.Sprint(nets, " ", names)
		if err != nil {
			got = "error"
		}
		if got != want {
			t.Errorf("%q: %s, want %s", in, got, want)
		}
	}
}
