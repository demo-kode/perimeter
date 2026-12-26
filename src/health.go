package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const (
	runtimeDir  = "/var/run/perimeter-review/"
	eventPath   = "/etc/perimeter-events/history.json"
	requestPath = runtimeDir + "requests/current"
	resultPath  = runtimeDir + "results/current"
	eventLimit  = 16
)

// The sensor receives classifications, never UCI configuration or resolver addresses.
type incident struct {
	ID       string
	Number   uint64
	At       time.Time
	Kind     string
	Severity string
}

type logbook struct {
	DNS           string
	Events        []incident
	DroppedEvents uint64
}

type health struct {
	Schema     int
	BootID     string
	StreamID   string
	Sequence   uint64
	Heartbeat  time.Time
	LastWindow *time.Time
	JournalOK  bool
	logbook
}

func readLimited(path string, limit int64) ([]byte, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, errState
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, errState
	}
	return data, nil
}

func initialHealth(path string) health {
	boot, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		boot = []byte(random())
	}
	h := health{Schema: 2, BootID: strings.TrimSpace(string(boot)), StreamID: random(), JournalOK: true}
	if _, err := os.Stat(path); os.IsNotExist(err) {
		return h
	}
	b, err := readLimited(path, 8192)
	var stored logbook
	if err != nil || json.Unmarshal(b, &stored) != nil || len(stored.Events) > eventLimit || !validDNS(stored.DNS) {
		h.JournalOK = false
		return h
	}
	seen := make(map[string]bool)
	for i, e := range stored.Events {
		if len(e.ID) != 43 || seen[e.ID] || e.At.IsZero() || !validDNS(e.Kind) ||
			e.Number != stored.DroppedEvents+uint64(i)+1 || e.Severity != severityFor(e.Kind) {
			h.JournalOK = false
			return h
		}
		seen[e.ID] = true
	}
	if n := len(stored.Events); n == 0 || stored.Events[n-1].Kind != stored.DNS {
		h.JournalOK = false
		return h
	}
	h.logbook = stored
	return h
}

func validDNS(s string) bool {
	switch s {
	case "policy", "upstream", "both", "unarmed", "ok", "unavailable":
		return true
	}
	return false
}

func dnsState(path string, now time.Time) string {
	info, err := os.Stat(path)
	if err != nil || now.Sub(info.ModTime()) > 6*time.Second || now.Before(info.ModTime()) {
		return "unavailable"
	}
	data, err := readLimited(path, 32)
	s := strings.TrimSpace(string(data))
	if err != nil || !validDNS(s) {
		return "unavailable"
	}
	return s
}

// Keep one entry per transition, even when the wall clock has not synced yet.
func (h *health) change(state string, now time.Time) bool {
	if h.DNS == state {
		return false
	}
	prior := h.DNS
	h.DNS = state
	if prior == "" && (state == "ok" || state == "unarmed") {
		return true
	}
	number := h.DroppedEvents + uint64(len(h.Events)) + 1
	if len(h.Events) == eventLimit {
		h.Events = h.Events[1:]
		h.DroppedEvents++
	}
	h.Events = append(h.Events, incident{random(), number, now, state, severityFor(state)})
	return true
}

func severityFor(state string) string {
	switch state {
	case "ok":
		return "info"
	case "unavailable":
		return "warning"
	default:
		return "critical"
	}
}

type recorder struct {
	path      string
	lastWrite time.Time
	dirty     bool
}

func (j *recorder) update(h *health, now time.Time, changed bool) bool {
	j.dirty = j.dirty || changed
	if !j.dirty || (!j.lastWrite.IsZero() && now.Sub(j.lastWrite) < time.Minute) {
		return false
	}
	j.lastWrite = now
	err := save(j.path, h.logbook, 0600)
	j.dirty = err != nil
	h.JournalOK = err == nil
	return true
}

func (s *status) flush(now time.Time) {
	s.Watch = readObservation(runtimeDir+"watch", now)
	if s.Watch != nil {
		s.Watch.Counters = s.LastWindow != nil && !now.Before(*s.LastWindow) &&
			now.Sub(*s.LastWindow) <= interval+30*time.Second && s.Latest.At.Equal(*s.LastWindow)
	}
	if err := s.publish(reportPath, now); err != nil {
		fmt.Println("Cannot publish perimeter status")
	}
}

func (s *status) publish(path string, now time.Time) error {
	s.Heartbeat = now.UTC()
	s.Sequence++
	// JSON escaping can expand a review sixfold. Keep the alert channel
	// available even if the optional text exceeds the file or RPC budget.
	report := *s
	data, err := json.Marshal(&report)
	if err != nil {
		return err
	}
	if len(data) >= 32768 {
		report.Review = "Review omitted to fit the report size limit."
	}
	return save(path, &report, 0600)
}

// The single-slot mailbox overwrites obsolete work. Only fixed numeric fields
// are passed to the reviewer. File ownership prevents access to its session.
type job struct {
	ID      string
	At      time.Time
	Payload summary
}
type result struct {
	ID, State, Text string
	At              time.Time
}

func enqueue(path string, payload summary, now time.Time) (string, error) {
	id := random()
	return id, save(path, job{id, now, payload}, 0640)
}

func process(path string, last string, now time.Time, runReview func(summary) (string, error)) *result {
	data, err := readLimited(path, 1024)
	var task job
	if err != nil || json.Unmarshal(data, &task) != nil || len(task.ID) != 43 || task.ID == last || task.At.After(now) || now.Sub(task.At) > interval {
		return nil
	}
	note, err := runReview(task.Payload)
	out := result{ID: task.ID, State: "review complete", At: time.Now().UTC()}
	if err != nil {
		out.State = err.Error()
	} else {
		out.Text = note
	}
	return &out
}

func work() {
	last := ""
	for ; ; time.Sleep(time.Second) {
		if out := process(requestPath, last, time.Now(), review); out != nil {
			last = out.ID
			if save(resultPath, out, 0640) != nil {
				fmt.Println("Unable to deliver review")
			}
		}
	}
}

type pendingReview struct {
	id    string
	since time.Time
}

func (p *pendingReview) poll(s *status, path string, now time.Time) bool {
	if p.id == "" {
		return false
	}
	data, err := readLimited(path, 32768)
	var out result
	if err == nil && json.Unmarshal(data, &out) == nil && out.ID == p.id && len(out.Text) <= 4096 && len(out.State) <= 160 {
		s.Cloud = out.State
		if out.State == "review complete" {
			s.Review = out.Text
			s.ReviewedAt = &out.At
		}
	} else if now.Sub(p.since) < 3*time.Minute {
		return false
	} else {
		s.Cloud = "ChatGPT request failed"
	}
	p.id = ""
	return true
}
