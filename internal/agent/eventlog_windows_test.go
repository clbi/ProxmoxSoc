//go:build windows

package agent

import (
	"errors"
	"strings"
	"testing"
)

// These run against the real Event Log on a Windows machine (CI).

func TestEventLogReadsSystem(t *testing.T) {
	newest, err := newestRecordID("System")
	if err != nil {
		t.Fatal(err)
	}
	if newest == 0 {
		t.Skip("System log is empty")
	}
	after := uint64(0)
	if newest > 50 {
		after = newest - 50
	}
	e := &EventLog{Channel: Channel{Name: "System"}}
	recs, err := e.read(after, newest)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) == 0 {
		t.Fatal("no records read")
	}
	last := recs[len(recs)-1]
	if last.Cursor == "" || last.App == "" || !strings.Contains(last.Message, "Channel=System") || last.Facility != FacilityDaemon {
		t.Errorf("record = %+v", last)
	}
	t.Logf("%d records, last: %s %s %s", len(recs), last.App, last.MsgID, last.Message)
}

func TestEventLogFiltersIDs(t *testing.T) {
	newest, err := newestRecordID("System")
	if err != nil || newest == 0 {
		t.Skip("System log unavailable")
	}
	e := &EventLog{Channel: Channel{Name: "System", EventIDs: []int{6005, 6006}}}
	recs, err := e.read(0, newest)
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if r.MsgID != "6005" && r.MsgID != "6006" {
			t.Errorf("unexpected event %s", r.MsgID)
		}
	}
}

func TestEventLogMissingChannel(t *testing.T) {
	_, err := newestRecordID("Socd-Does-Not-Exist/Operational")
	if !errors.Is(err, ErrUnavailable) {
		t.Errorf("err = %v, want ErrUnavailable", err)
	}
}

func TestDefaultChannelQueriesAreValid(t *testing.T) {
	for _, ch := range DefaultChannels() {
		for _, q := range eventQueries(ch, 0, 1) {
			err := queryEvents(ch.Name, q, evtQueryForwardDirection, func(string) bool { return true })
			if err != nil && !errors.Is(err, ErrUnavailable) {
				t.Errorf("%s: %v", ch.Name, err)
			}
		}
	}
}
