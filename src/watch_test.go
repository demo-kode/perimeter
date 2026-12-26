package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const watchRow = "1 24576 8192 73 321 0 1 2 3 2 1 1 0 1 0 1 1 2 3 4 5"

func TestWatchEvidence(t *testing.T) {
	path := filepath.Join(t.TempDir(), "watch")
	now := time.Unix(1800000000, 0).UTC()
	if readObservation(path, now) != nil {
		t.Fatal("missing watcher treated as evidence")
	}
	read := func(data string, age time.Duration) *observation {
		t.Helper()
		if err := os.WriteFile(path, []byte(data+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, now, now); err != nil {
			t.Fatal(err)
		}
		return readObservation(path, now.Add(age))
	}
	want := observation{RAMKiB: 24576, OverlayKiB: 8192, CPU: 73, DurationMS: 321,
		Policy: 1, Forwards: 2, Redirects: 3, UPnP: 2, Offload: 1, Devices: 1, Aggregate: 1,
		ClockJump: 1, Logs: 1, SSHOK: 2, SSHFailed: 3, WebOK: 4, WebFailed: 5}
	if got := read(watchRow, 90*time.Second); got == nil || *got != want {
		t.Fatalf("field mapping or freshness boundary: %+v", got)
	}
	if read(watchRow, 91*time.Second) != nil || read(watchRow, -time.Second) != nil {
		t.Fatal("expired or future evidence accepted")
	}
	for index, bad := range map[int]string{0: "2", 1: "-2", 2: "1073741825", 3: "101", 4: "90001",
		5: "-1", 6: "3", 7: "3", 8: "4097", 9: "3", 10: "2", 11: "-1", 12: "2", 13: "2",
		14: "2", 15: "2", 16: "0", 17: "128", 18: "-1", 19: "129", 20: "private"} {
		fields := strings.Fields(watchRow)
		fields[index] = bad
		if read(strings.Join(fields, " "), 0) != nil {
			t.Errorf("invalid field %d accepted", index)
		}
	}
	for _, bad := range []string{"", watchRow + " extra", watchRow + strings.Repeat(" ", 256)} {
		if read(bad, 0) != nil {
			t.Error("invalid record accepted")
		}
	}
	paused := "1 8192 -1 -1 4 1 -1 -1 -1 -1 -1 1 -1 -1 -1 0 -1 -1 -1 -1 -1"
	if got := read(paused, 0); got == nil || got.Pressure != 1 || got.Logs != -1 || got.Policy != -1 {
		t.Fatal("lost pressure or unavailable state")
	}
}

func TestWatchIsolation(t *testing.T) {
	for _, record := range []any{status{}, logbook{}, summary{}, job{}} {
		data, err := json.Marshal(record)
		if err != nil || bytes.Contains(data, []byte("Watch")) || bytes.Contains(data, []byte("SSHFailed")) {
			t.Fatal("unexpected watcher fields", err)
		}
	}
}

func TestRecentLoginFiles(t *testing.T) {
	saved := recentLogins
	t.Cleanup(func() { recentLogins = saved })
	path := filepath.Join(t.TempDir(), "watch")
	start := time.Unix(1800000000, 0).UTC()
	const prefix = "1 24576 8192 73 321 0 1 2 3 2 1 1 1 1 1 0 1 "
	read := func(i int, data string) *observation {
		t.Helper()
		at := start.Add(time.Duration(i) * time.Minute)
		if err := os.WriteFile(path, []byte(data+"\n"), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chtimes(path, at, at); err != nil {
			t.Fatal(err)
		}
		return readObservation(path, at)
	}
	for i := 0; i < 6; i++ {
		o := read(i, prefix+"32 32 32 32")
		n := min(i+1, 5)
		want := loginTotals{n, n * 32, n * 32, n * 32, n * 32}
		for _, got := range []*observation{o, readObservation(path, start.Add(time.Duration(i)*time.Minute+time.Second))} {
			if got == nil || got.Recent == nil || *got.Recent != want || got.SSHOK != 32 {
				t.Fatalf("sample %d: expected %+v without double counting", i, want)
			}
		}
	}
	for i := 1; i <= 5; i++ {
		o := read(i+5, prefix+"0 0 0 0")
		n := 32 * (5 - i)
		if o == nil || o.Recent == nil || *o.Recent != (loginTotals{5, n, n, n, n}) {
			t.Fatalf("expiry on quiet sample %d", i)
		}
	}
	for i, data := range []string{
		"malformed", prefix + "129 0 0 0",
		strings.Replace(prefix, "321 0", "321 1", 1) + "1 2 3 4",
		strings.TrimSuffix(prefix, "0 1 ") + "1 1 1 2 3 4",
		strings.TrimSuffix(prefix, "0 1 ") + "0 0 -1 -1 -1 -1",
	} {
		if got := read(11+i*2, data); got != nil && got.Recent != nil {
			t.Fatalf("invalid interval %d retained logins", i)
		}
		got := read(12+i*2, prefix+"1 2 3 4")
		if got == nil || got.Recent == nil || *got.Recent != (loginTotals{1, 1, 2, 3, 4}) {
			t.Fatalf("interval %d did not reset", i)
		}
	}
	for _, i := range []int{22, 21} {
		got := read(i, prefix+"0 0 0 0")
		if got == nil || got.Recent == nil || *got.Recent != (loginTotals{Samples: 1}) {
			t.Fatal("time gap or regression retained logins")
		}
	}
}

func TestRecentLoginBudget(t *testing.T) {
	path := filepath.Join(t.TempDir(), "status")
	now := time.Unix(1800000000, 999999999).UTC()
	s := status{health: health{Schema: 2, BootID: strings.Repeat("a", 43), StreamID: strings.Repeat("b", 43)},
		Cloud: "review complete", ReviewedAt: &now, Review: strings.Repeat("<", 4096),
		Watch: &observation{RAMKiB: 1 << 30, OverlayKiB: 1 << 30, CPU: 100, DurationMS: 90000,
			Redirects: 4096, Logs: 1, SSHFailed: 128, Recent: &loginTotals{5, 128, 256, 128, 128}}}
	for i := 0; i < 16; i++ {
		s.change([]string{"policy", "unavailable"}[i%2], now)
	}
	const largest = ^uint64(0)
	for i := -11; i <= 0; i++ {
		s.record(reading{now.Add(time.Duration(i) * interval), "sustained outbound spike", metrics{largest, largest, largest}})
	}
	if err := s.publish(path, now); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	rpc, err := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "result": []any{0, map[string]string{"data": string(b)}}})
	var got status
	if err != nil || len(b) >= 32768 || len(rpc) >= 65536 || json.Unmarshal(b, &got) != nil ||
		got.Schema != 2 || len(got.Events) != 16 || len(got.History) != 12 || len(got.Alerts) != 12 ||
		got.Watch == nil || got.Watch.Recent == nil || *got.Watch.Recent != *s.Watch.Recent {
		t.Fatalf("aggregate or report budget failure: %d / %d", len(b), len(rpc))
	}
	t.Logf("with recent counts: status %d, RPC %d bytes", len(b), len(rpc))
}
