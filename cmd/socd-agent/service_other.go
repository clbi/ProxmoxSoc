//go:build !linux && !darwin && !windows

package main

import "errors"

var errNoService = errors.New("installation som tjänst stöds inte här; kör 'socd-agent run'")

func stopService() error                    { return nil }
func installService(bin, conf string) error { return errNoService }
func removeService() error                  { return errNoService }
