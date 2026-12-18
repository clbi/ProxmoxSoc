// Package event defines the normalized event that flows through socd.
package event

import "time"

// Event is one log record received by socd.
type Event struct {
	ID        int64
	Received  time.Time // when socd received it
	Timestamp time.Time // when the sender says it happened
	Host      string
	App       string
	ProcID    string
	MsgID     string
	Facility  int // -1 if unknown
	Severity  int // -1 if unknown
	Message   string
	Raw       string
	Source    string // remote address
	Transport string // tcp, tls or udp
}
