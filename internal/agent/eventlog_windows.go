//go:build windows

package agent

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// EventLog reads one Windows Event Log channel by polling with XPath
// queries on the record id, which needs no callbacks and lets a restart
// resume exactly where it stopped.
type EventLog struct {
	Channel  Channel
	Interval time.Duration // default 2s
}

func (e *EventLog) Name() string { return "eventlog:" + e.Channel.Name }

// maxPerPoll bounds how many record ids one poll covers, so catching up
// after a long stop does not hold everything in memory.
const maxPerPoll = 5000

func (e *EventLog) Run(ctx context.Context, out chan<- Record, cursor string) error {
	interval := e.Interval
	if interval <= 0 {
		interval = 2 * time.Second
	}
	newest, err := newestRecordID(e.Channel.Name)
	if err != nil {
		return err
	}
	after := newest // first start: only new events
	if cursor != "" {
		if c, err := strconv.ParseUint(cursor, 10, 64); err == nil {
			after = c
		}
	}
	tick := time.NewTicker(interval)
	defer tick.Stop()
	for {
		newest, err := newestRecordID(e.Channel.Name)
		if err != nil {
			return err
		}
		if newest < after {
			after = 0 // the log was cleared and numbering restarted
		}
		for newest > after {
			upto := min(newest, after+maxPerPoll)
			recs, err := e.read(after, upto)
			if err != nil {
				return err
			}
			for _, r := range recs {
				if err := send(ctx, out, r); err != nil {
					return err
				}
			}
			after = upto
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

// read returns the channel's matching events with record ids in
// (after, upto], in order.
func (e *EventLog) read(after, upto uint64) ([]Record, error) {
	type rec struct {
		id uint64
		r  Record
	}
	var all []rec
	for _, q := range eventQueries(e.Channel, after, upto) {
		err := queryEvents(e.Channel.Name, q, evtQueryForwardDirection, func(xml string) bool {
			if r, id, ok := parseEventXML([]byte(xml), e.Name()); ok {
				all = append(all, rec{id, r})
			}
			return true
		})
		if err != nil {
			return nil, err
		}
	}
	slices.SortFunc(all, func(a, b rec) int {
		switch {
		case a.id < b.id:
			return -1
		case a.id > b.id:
			return 1
		}
		return 0
	})
	out := make([]Record, len(all))
	for i, a := range all {
		out[i] = a.r
	}
	return out, nil
}

// newestRecordID returns the highest record id in the channel, or 0 if it
// is empty.
func newestRecordID(channel string) (uint64, error) {
	var newest uint64
	err := queryEvents(channel, "*", evtQueryReverseDirection, func(xml string) bool {
		if _, id, ok := parseEventXML([]byte(xml), ""); ok {
			newest = id
		}
		return false
	})
	return newest, err
}

var (
	modwevtapi    = windows.NewLazySystemDLL("wevtapi.dll")
	procEvtQuery  = modwevtapi.NewProc("EvtQuery")
	procEvtNext   = modwevtapi.NewProc("EvtNext")
	procEvtRender = modwevtapi.NewProc("EvtRender")
	procEvtClose  = modwevtapi.NewProc("EvtClose")
)

const (
	evtQueryChannelPath      = 0x1
	evtQueryForwardDirection = 0x100
	evtQueryReverseDirection = 0x200
	evtRenderEventXML        = 1
)

// queryEvents runs an XPath query on channel and calls fn with each
// event's XML until fn returns false or the events run out.
func queryEvents(channel, query string, direction uint32, fn func(xml string) bool) error {
	cp, err := windows.UTF16PtrFromString(channel)
	if err != nil {
		return err
	}
	qp, err := windows.UTF16PtrFromString(query)
	if err != nil {
		return err
	}
	h, _, callErr := procEvtQuery.Call(0, uintptr(unsafe.Pointer(cp)), uintptr(unsafe.Pointer(qp)), uintptr(evtQueryChannelPath|direction))
	if h == 0 {
		if errors.Is(callErr, windows.ERROR_EVT_CHANNEL_NOT_FOUND) {
			return fmt.Errorf("kanalen %s: %w", channel, ErrUnavailable)
		}
		return fmt.Errorf("EvtQuery %s %q: %w", channel, query, callErr)
	}
	defer evtClose(h)

	var buf []uint16
	events := make([]uintptr, 64)
	for {
		var n uint32
		ok, _, callErr := procEvtNext.Call(h, uintptr(len(events)), uintptr(unsafe.Pointer(&events[0])), 5000, 0, uintptr(unsafe.Pointer(&n)))
		if ok == 0 {
			if errors.Is(callErr, windows.ERROR_NO_MORE_ITEMS) {
				return nil
			}
			return fmt.Errorf("EvtNext %s: %w", channel, callErr)
		}
		stop := false
		for _, ev := range events[:n] {
			if !stop {
				var xml string
				xml, buf, err = renderXML(ev, buf)
				if err == nil && !fn(xml) {
					stop = true
				}
			}
			evtClose(ev)
		}
		if stop {
			return nil
		}
	}
}

func renderXML(ev uintptr, buf []uint16) (string, []uint16, error) {
	if len(buf) == 0 {
		buf = make([]uint16, 16*1024)
	}
	for {
		var used, props uint32
		ok, _, callErr := procEvtRender.Call(0, ev, evtRenderEventXML, uintptr(len(buf)*2), uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&used)), uintptr(unsafe.Pointer(&props)))
		if ok != 0 {
			return windows.UTF16ToString(buf[:used/2]), buf, nil
		}
		if errors.Is(callErr, windows.ERROR_INSUFFICIENT_BUFFER) && int(used/2) > len(buf) {
			buf = make([]uint16, used/2+1)
			continue
		}
		return "", buf, fmt.Errorf("EvtRender: %w", callErr)
	}
}

func evtClose(h uintptr) { procEvtClose.Call(h) }
