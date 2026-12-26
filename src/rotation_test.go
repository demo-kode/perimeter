package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"
)

func TestTrafficRotation(t *testing.T) {
	const week = 2016
	const windows = 3*week + 13
	const largest = ^uint64(0)
	var h history
	if interval != 5*time.Minute || len(h.samples) != week || cap(h.samples) != week {
		t.Fatalf("interval %v, slots %d/%d", interval, len(h.samples), cap(h.samples))
	}
	if size := reflect.TypeOf(h.samples).Size(); size != 63*1024 {
		t.Fatalf("learning array occupies %d bytes", size)
	}
	start := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	first := start.Unix() / 300
	s := status{health: health{Schema: 2, BootID: "test-boot", StreamID: "test-stream", JournalOK: true}}
	s.DNS = "ok"
	dir := t.TempDir()
	path := filepath.Join(dir, "status.json")
	var charts, alerts []reading
	peak, publications := 0, 0
	counts := func(i int) metrics {
		// Thirteen consecutive warnings each week force both lists to rotate.
		if i%week < 13 {
			return metrics{largest - uint64(i), largest, largest}
		}
		return metrics{uint64(i % 40), uint64(i % 100), uint64(i % 10)}
	}
	for i := 0; i < windows; i++ {
		slot := first + int64(i)
		index := slot % week
		var previous sample
		if i >= week {
			previous = sample{slot - week, counts(i - week)}
		}
		if h.samples[index] != previous {
			t.Fatalf("window %d: unexpected prior occupant %+v", i, h.samples[index])
		}
		m := counts(i)
		state, _ := h.observe(slot, m)
		if h.samples[index] != (sample{slot, m}) {
			t.Fatalf("window %d: slot %d was not replaced", i, index)
		}
		r := reading{start.Add(time.Duration(i) * interval), state, m}
		s.record(r)
		charts = append(charts, r)
		if len(charts) > 12 {
			charts = charts[1:]
		}
		if i%week < 13 {
			alerts = append([]reading{r}, alerts...)
			if len(alerts) > 12 {
				alerts = alerts[:12]
			}
		}
		if s.Latest != r || !reflect.DeepEqual(s.History, charts) || !reflect.DeepEqual(s.Alerts, alerts) {
			t.Fatalf("window %d: latest, chart or alert retention differs", i)
		}
		// Publish at every overflow, weekly boundary and simulated day end.
		if i%week != 12 && i%week != 0 && (i+1)%288 != 0 {
			continue
		}
		if err := s.publish(path, r.At); err != nil {
			t.Fatal(err)
		}
		publications++
		data, err := os.ReadFile(path)
		if err != nil || len(data) >= 32768 {
			t.Fatalf("window %d: report size %d, error %v", i, len(data), err)
		}
		peak = max(peak, len(data))
		var got status
		if err := json.Unmarshal(data, &got); err != nil || got.Sequence != uint64(publications) ||
			got.Heartbeat != r.At || got.Latest != r || !reflect.DeepEqual(got.History, charts) ||
			!reflect.DeepEqual(got.Alerts, alerts) {
			t.Fatalf("window %d: published report lost data: %v", i, err)
		}
	}
	for i := windows - week; i < windows; i++ {
		slot := first + int64(i)
		if h.samples[slot%week] != (sample{slot, counts(i)}) {
			t.Fatalf("missing final-week sample %d", slot)
		}
	}
	if files, err := os.ReadDir(dir); err != nil || len(files) != 1 || files[0].Name() != "status.json" {
		t.Fatalf("unexpected files after publication: %v, %v", files, err)
	}
	t.Logf("%d windows, %d reports, peak %d bytes", windows, publications, peak)
}

func TestSparseTrafficExpiry(t *testing.T) {
	const start = 28800 // Start of a UTC hour.
	var sparse history
	low := metrics{10, 20, 3}
	sparse.observe(start, low)
	// Eleven recent observations need exactly one more to finish learning.
	for i := int64(1); i <= 11; i++ {
		sparse.observe(start+6*288+i, low)
	}
	boundary := sparse
	probe := metrics{10, 200, 3}
	if state, review := boundary.observe(start+2016, probe); state != "local" || review != nil {
		t.Fatalf("exactly seven days: %q, review %v", state, review)
	}
	// Use the untouched copy so the expired entry remains physically present.
	if state, review := sparse.observe(start+2017, probe); state != "learning" || review != nil {
		t.Fatalf("expired sample influenced decision: %q, review %v", state, review)
	}
	if sparse.samples[start%2016].slot != start {
		t.Fatal("expiry fixture unexpectedly overwrote the old slot")
	}
	if state, review := sparse.observe(start+5*2016+2, probe); state != "learning" || review != nil {
		t.Fatalf("long outage retained baseline: %q, review %v", state, review)
	}
}
