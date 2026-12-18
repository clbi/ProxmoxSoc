package alert

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/clbi/proxmoxsoc/internal/rules"
)

// HomeAssistant posts alerts to a Home Assistant webhook trigger
// (https://<ha>/api/webhook/<id>). Sending happens in the background so a
// slow or unreachable Home Assistant never holds up ingestion.
type HomeAssistant struct {
	URL         string
	MinSeverity rules.Severity
	Client      *http.Client
	Log         *slog.Logger

	queue chan Stored
}

// Payload is the JSON body sent to Home Assistant. In an automation it is
// available as trigger.json.
type Payload struct {
	ID       int64             `json:"id"`
	Rule     string            `json:"rule"`
	Title    string            `json:"title"`
	Severity string            `json:"severity"`
	Time     time.Time         `json:"time"`
	Host     string            `json:"host,omitempty"`
	Count    int               `json:"count"`
	Fields   map[string]string `json:"fields,omitempty"`
	Sample   string            `json:"sample,omitempty"`
}

// Start begins sending queued alerts until ctx is done.
func (h *HomeAssistant) Start(ctx context.Context) {
	if h.Client == nil {
		h.Client = &http.Client{Timeout: 10 * time.Second}
	}
	h.queue = make(chan Stored, 100)
	go func() {
		for {
			select {
			case <-ctx.Done():
				return
			case a := <-h.queue:
				h.sendWithRetry(ctx, a)
			}
		}
	}()
}

// Notify queues an alert if it is severe enough. It never blocks; when the
// queue is full the alert is only logged (it is still stored).
func (h *HomeAssistant) Notify(a Stored) {
	if h == nil || h.queue == nil || a.Severity < h.MinSeverity {
		return
	}
	select {
	case h.queue <- a:
	default:
		h.Log.Warn("home assistant queue full, alert not sent", "alert", a.ID)
	}
}

func (h *HomeAssistant) sendWithRetry(ctx context.Context, a Stored) {
	delay := 2 * time.Second
	for attempt := 1; attempt <= 5; attempt++ {
		err := h.send(ctx, a)
		if err == nil {
			return
		}
		h.Log.Warn("send alert to home assistant", "alert", a.ID, "attempt", attempt, "err", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(delay):
		}
		delay *= 2
	}
}

func (h *HomeAssistant) send(ctx context.Context, a Stored) error {
	p := Payload{
		ID: a.ID, Rule: a.RuleID, Title: a.Title, Severity: a.Severity.String(),
		Time: a.Time, Host: a.Fields["host"], Count: a.Count, Fields: a.Fields,
	}
	if len(a.Samples) > 0 {
		p.Sample = a.Samples[len(a.Samples)-1]
	}
	body, err := json.Marshal(p)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, h.URL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := h.Client.Do(req)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("status %s", resp.Status)
	}
	return nil
}
