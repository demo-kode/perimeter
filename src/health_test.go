package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestSharedReports(t *testing.T) {
	data, err := os.ReadFile("../testdata/reports.json")
	var rows map[string]status
	if err != nil || json.Unmarshal(data, &rows) != nil || len(rows) != 5 {
		t.Fatal("fixtures", err)
	}
	var originals map[string]any
	if err := json.Unmarshal(data, &originals); err != nil {
		t.Fatal(err)
	}
	for name, row := range rows {
		if row.History != nil {
			t.Fatal(name, "legacy fixture unexpectedly contains history")
		}
		b, err := json.Marshal(row)
		var got any
		if err != nil || json.Unmarshal(b, &got) != nil || !reflect.DeepEqual(originals[name], got) || row.Schema != 2 || len(b) > 32768 || row.StreamID == "" {
			t.Fatal(name)
		}
	}
	s := rows["normal"]
	next := rows["dns"]
	if !s.change("policy", next.Heartbeat) || s.change("policy", next.Heartbeat) {
		t.Fatal("change deduplication")
	}
	s.Events[0].ID = next.Events[0].ID
	if s.Events[0] != next.Events[0] || s.Latest != next.Latest {
		t.Fatal("wire mismatch")
	}
	if next.Heartbeat.Sub(rows["stale"].Heartbeat) < 40*time.Second || next.BootID == rows["reboot"].BootID || rows["dropped"].DroppedEvents != 3 {
		t.Fatal("missing failure case")
	}
}

func TestChartHistory(t *testing.T) {
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	s := status{Cloud: "review pending"}
	states := []string{"learning", "normal", "local", "local (learning)", "sustained outbound spike"}
	var want []reading
	for i := 0; i < 13; i++ {
		// Slightly short windows exercise the count limit before expiry.
		r := reading{start.Add(time.Duration(i) * 295 * time.Second), states[i%len(states)], metrics{Drops: uint64(i)}}
		s.record(r)
		want = append(want, r)
	}
	if !reflect.DeepEqual(s.History, want[1:]) || s.Latest != want[12] || s.Alerts[0] != want[12] || s.Cloud != "review pending" {
		t.Fatal("incorrect chart order, latest reading or alert state")
	}
	replacement := reading{At: s.Latest.At, State: "normal"}
	s.record(replacement)
	if len(s.History) != 12 || s.History[11] != replacement || s.Alerts[0] != want[12] {
		t.Fatal("duplicate time must replace only the chart entry")
	}
	s.record(want[1])
	if !reflect.DeepEqual(s.History, want[1:2]) {
		t.Fatal("clock regression retained future windows")
	}
}

func TestChartGaps(t *testing.T) {
	var s status
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	first := reading{At: start, State: "normal"}
	s.record(first)
	for i, state := range []string{"waiting for counters", "resynchronizing", "telemetry unavailable"} {
		s.record(reading{At: start.Add(time.Duration(i+1) * interval), State: state})
	}
	if len(s.History) != 1 || s.History[0] != first {
		t.Fatal("gap added a placeholder or removed a valid zero window")
	}
	s.trimHistory(start.Add(time.Hour - time.Second))
	if len(s.History) != 1 {
		t.Fatal("premature expiry")
	}
	s.trimHistory(start.Add(time.Hour))
	data, err := json.Marshal(s)
	if err != nil || len(s.History) != 0 || strings.Contains(string(data), `"History"`) {
		t.Fatal("expired history should be omitted during an outage", err)
	}
}

func TestIntegrityJournal(t *testing.T) {
	path := filepath.Join(t.TempDir(), "events")
	now := time.Now().UTC()
	h := initialHealth(path)
	if !h.change("ok", now) || len(h.Events) != 0 {
		t.Fatal("startup")
	}
	j := recorder{path: path}
	if !j.update(&h, now, h.change("upstream", now)) || !h.JournalOK {
		t.Fatal("persist")
	}
	restored := initialHealth(path)
	if restored.change("upstream", now) || len(restored.Events) != 1 || restored.Events[0] != h.Events[0] {
		t.Fatal("lost history")
	}
	for i := 0; i < 20; i++ {
		state := []string{"ok", "policy"}[i%2]
		if j.update(&h, now, h.change(state, now)) {
			t.Fatal("unbounded flash write")
		}
	}
	if !j.update(&h, now.Add(time.Minute), false) {
		t.Fatal("missing deferred write")
	}
	restored = initialHealth(path)
	if restored.DroppedEvents != 5 || len(restored.Events) != 16 || restored.Events[15].Number != 21 {
		t.Fatal("ring overflow")
	}
	restored.Events[0].Number++
	if save(path, restored.logbook, 0600) != nil || initialHealth(path).JournalOK {
		t.Fatal("inconsistent event history accepted")
	}
	if os.WriteFile(path, []byte("broken"), 0600) != nil || initialHealth(path).JournalOK {
		t.Fatal("corrupt journal hidden")
	}
}

func TestSensorFreshness(t *testing.T) {
	p := filepath.Join(t.TempDir(), "dns")
	for _, state := range []string{"ok", "policy", "upstream", "both", "unarmed", "unavailable", "unexpected"} {
		if err := os.WriteFile(p, []byte(state+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		want := state
		if state == "unexpected" {
			want = "unavailable"
		}
		if dnsState(p, time.Now()) != want || dnsState(p, time.Now().Add(time.Minute)) != "unavailable" {
			t.Fatal(state)
		}
	}
}

func TestReviewIsolation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "request")
	now := time.Now().UTC()
	id, err := enqueue(path, summary{}, now)
	if err != nil {
		t.Fatal(err)
	}
	blocked, release := make(chan struct{}), make(chan struct{})
	done := make(chan *result, 1)
	go func() {
		done <- process(path, "", now, func(summary) (string, error) {
			close(blocked)
			<-release
			return "review", nil
		})
	}()
	select {
	case <-blocked:
	case <-time.After(2 * time.Second):
		t.Fatal("worker not started")
	}
	pending := pendingReview{id: id, since: now}
	s := status{health: initialHealth(filepath.Join(dir, "history")), Cloud: "review pending"}
	sensor := filepath.Join(dir, "dns")
	if err := os.WriteFile(sensor, []byte("policy\n"), 0600); err != nil {
		t.Fatal(err)
	}
	now = time.Now().UTC()
	if pending.poll(&s, filepath.Join(dir, "no-response"), now) || !s.change(dnsState(sensor, now), now) || s.Events[0].Severity != "critical" {
		t.Fatal("sensor blocked")
	}
	report := filepath.Join(dir, "status.json")
	if err := s.publish(report, now); err != nil {
		t.Fatal(err)
	}
	data, err := readLimited(report, 32768)
	var published status
	if err != nil || json.Unmarshal(data, &published) != nil || published.DNS != "policy" || published.Cloud != "review pending" || published.Sequence != 1 {
		t.Fatal("missing local alert during stalled review")
	}
	close(release)
	out := <-done
	if out == nil || save(filepath.Join(dir, "response"), out, 0640) != nil || !pending.poll(&s, filepath.Join(dir, "response"), now) || s.Review != "review" {
		t.Fatal("lost response")
	}
	noCall := func(summary) (string, error) { t.Fatal("replayed request"); return "", nil }
	if process(path, id, now, noCall) != nil || process(path, "", now.Add(2*interval), noCall) != nil {
		t.Fatal("duplicate job")
	}
}

func TestReportBudget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "report")
	now := time.Now().UTC()
	s := status{health: initialHealth(path), Cloud: "review complete", ReviewedAt: &now}
	s.Watch = &observation{RAMKiB: 1 << 30, OverlayKiB: 1 << 30, CPU: 100, DurationMS: 90000,
		Policy: 2, Forwards: 2, Redirects: 4096, UPnP: 2, Logs: 1, SSHFailed: 128, Counters: true}
	for i := 0; i < eventLimit; i++ {
		s.change([]string{"policy", "unavailable"}[i%2], now)
	}
	max := ^uint64(0)
	for i := 0; i < 12; i++ {
		at := now.Add(time.Duration(i-11) * interval)
		s.record(reading{at, "sustained outbound spike", metrics{max, max, max}})
	}
	for _, symbol := range []string{"<", "\n", "\"", "a"} {
		s.Review = strings.Repeat(symbol, 4096)
		if err := s.publish(path, now); err != nil {
			t.Fatal(err)
		}
		data, err := readLimited(path, 32768)
		reply, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "result": []any{0, map[string]string{"data": string(data)}}})
		var r status
		if err != nil || len(reply) > 65536 || json.Unmarshal(data, &r) != nil || len(r.Events) != 16 || len(r.Alerts) != 12 || len(r.History) != 12 || !reflect.DeepEqual(r.History, s.History) || (symbol == "a" && r.Review != s.Review) {
			t.Fatal("report exceeds transport budget or loses data", len(data), len(reply))
		}
		if len(data) >= 32768 || len(reply) >= 65536 || !reflect.DeepEqual(r.Watch, s.Watch) || r.Schema != 2 || r.StreamID != s.StreamID {
			t.Fatal("watch report budget or compatibility", len(data), len(reply))
		}
		t.Logf("symbol %q: status %d, RPC %d bytes", symbol, len(data), len(reply))
	}
}
