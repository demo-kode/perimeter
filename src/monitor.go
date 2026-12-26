package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"sort"
	"time"
)

const (
	interval     = 5 * time.Minute
	cooldown     = 12 * time.Hour
	snapshotPath = "/var/run/perimeter-review/counters"
	reportPath   = "/var/run/perimeter-review/public/status.json"
)

type totals struct{ handle, before, after, starts, upload uint64 }
type metrics struct{ Drops, NewPackets, UploadMiB uint64 }
type sample struct {
	slot   int64
	counts metrics
}
type history struct {
	samples  [7 * 288]sample
	last     int64
	elevated bool
}
type summary struct {
	Drops  [2]uint64 `json:"wanDenied"`
	Starts [2]uint64 `json:"outboundNewPackets"`
	Upload [2]uint64 `json:"outboundMiB"`
}

var errCounters = errors.New("invalid or incomplete counters")

// Only named counters from our dedicated inet table can enter the pipeline.
func decodeCounters(data []byte) (totals, error) {
	var doc struct {
		Nftables []struct {
			Table *struct {
				Family, Name string
				Handle       uint64
			}
			Counter *struct {
				Family, Table, Name string
				Packets, Bytes      *uint64
			}
		}
	}
	var out totals
	if len(data) > 16384 || json.Unmarshal(data, &doc) != nil {
		return out, errCounters
	}
	seen := map[string]bool{}
	for _, entry := range doc.Nftables {
		if t := entry.Table; t != nil && t.Family == "inet" && t.Name == "perimeter_review" {
			out.handle = t.Handle
		}
		c := entry.Counter
		if c == nil || c.Family != "inet" || c.Table != "perimeter_review" {
			continue
		}
		if seen[c.Name] || (c.Name == "out_bytes" && c.Bytes == nil) || (c.Name != "out_bytes" && c.Packets == nil) {
			return out, errCounters
		}
		seen[c.Name] = true
		switch c.Name {
		case "in_before":
			out.before = *c.Packets
		case "in_after":
			out.after = *c.Packets
		case "out_new":
			out.starts = *c.Packets
		case "out_bytes":
			out.upload = *c.Bytes
		default:
			return out, errCounters
		}
	}
	if len(seen) != 4 || out.handle == 0 {
		return out, errCounters
	}
	return out, nil
}

func delta(a, b totals) (metrics, bool) {
	if a.handle != b.handle || a.handle == 0 || b.before < a.before || b.after < a.after || b.upload < a.upload || b.starts < a.starts {
		return metrics{}, false
	}
	before, after := b.before-a.before, b.after-a.after
	// Snapshots of the two hooks may straddle a packet in flight.
	var denied uint64
	if before > after {
		denied = before - after
	}
	return metrics{denied, b.starts - a.starts, (b.upload - a.upload) >> 20}, true
}

func median(v []uint64) uint64 {
	sort.Slice(v, func(i, j int) bool { return v[i] < v[j] })
	return v[len(v)/2]
}

func (h *history) observe(slot int64, m metrics) (string, *summary) {
	var drops, starts, uploads []uint64
	for _, s := range h.samples {
		if s.slot > 0 && s.slot < slot && slot-s.slot <= int64(len(h.samples)) && s.slot/12%24 == slot/12%24 && s.slot/288 != slot/288 {
			drops = append(drops, s.counts.Drops)
			starts = append(starts, s.counts.NewPackets)
			uploads = append(uploads, s.counts.UploadMiB)
		}
	}
	h.samples[slot%int64(len(h.samples))] = sample{slot, m}
	prior := h.elevated && slot == h.last+1
	h.last, h.elevated = slot, false
	if len(drops) < 12 {
		if m.Drops >= 500 || m.UploadMiB >= 100 {
			return "local (learning)", nil
		}
		return "learning", nil
	}
	d, n, u := median(drops), median(starts), median(uploads)
	incoming := m.Drops >= 500 && m.Drops/5 >= d
	outgoing := m.NewPackets >= 200 && m.NewPackets/4 >= n
	volume := m.UploadMiB >= 100 && m.UploadMiB/4 >= u
	h.elevated = outgoing && volume
	if prior && h.elevated {
		return "sustained outbound spike", &summary{[2]uint64{m.Drops, d}, [2]uint64{m.NewPackets, n}, [2]uint64{m.UploadMiB, u}}
	}
	if incoming || outgoing || volume {
		return "local", nil
	}
	return "normal", nil
}

type reading struct {
	At     time.Time
	State  string
	Counts metrics
}
type status struct {
	health
	Watch      *observation `json:"Watch,omitempty"`
	Latest     reading
	History    []reading `json:"History,omitempty"`
	Alerts     []reading
	Cloud      string
	Review     string
	ReviewedAt *time.Time
}

// Age out chart windows even when an outage produces no new readings.
func (s *status) trimHistory(now time.Time) {
	for len(s.History) > 0 && now.Sub(s.History[0].At) >= time.Hour {
		s.History = s.History[1:]
	}
}

func (s *status) record(r reading) {
	if r.At.Before(s.Latest.At) {
		s.History = nil
	}
	s.trimHistory(r.At)
	s.Latest = r
	if r.State == "normal" || r.State == "learning" || r.State == "local" || r.State == "local (learning)" || r.State == "sustained outbound spike" {
		s.LastWindow = &r.At
		if n := len(s.History); n > 0 && s.History[n-1].At.Equal(r.At) {
			s.History[n-1] = r
		} else {
			s.History = append(s.History, r)
			if len(s.History) > 12 {
				s.History = s.History[1:]
			}
		}
	}
	if r.State == "local" || r.State == "local (learning)" || r.State == "sustained outbound spike" {
		s.Alerts = append([]reading{r}, s.Alerts...)
		if len(s.Alerts) > 12 {
			s.Alerts = s.Alerts[:12]
		}
		fmt.Println("Perimeter alert:", r.State)
	}
}

func run(cloud bool) {
	var h history
	var previous totals
	var lastStamp, lastRead time.Time
	report := status{health: initialHealth(eventPath), Cloud: "disabled"}
	journal := recorder{path: eventPath}
	var pending pendingReview
	var lastFlush, lastTick time.Time
	if cloud {
		report.Cloud = "enabled, awaiting anomaly"
	}
	report.record(reading{At: time.Now().UTC(), State: "waiting for counters"})
	// procd starts the watcher and analyst concurrently. Allow the watcher
	// one sampling period before declaring an outage on a cold boot.
	for i := 0; i < 20; i++ {
		if _, err := os.Stat(runtimeDir + "dns"); !os.IsNotExist(err) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	for ; ; time.Sleep(time.Second) {
		now := time.Now()
		if now.UTC().Before(lastTick) {
			report.History = nil
		}
		lastTick = now.UTC()
		report.trimHistory(lastTick)
		changed := report.change(dnsState(runtimeDir+"dns", now), now.UTC())
		wrote := journal.update(&report.health, now, changed && len(report.Events) > 0)
		reviewed := pending.poll(&report, resultPath, now)
		if changed || reviewed || wrote || now.Sub(lastFlush) >= 20*time.Second {
			report.flush(now)
			lastFlush = now
		}
		info, err := os.Stat(snapshotPath)
		if err != nil || info.Size() > 16384 || now.Sub(info.ModTime()) > interval+30*time.Second || info.ModTime().After(now) || now.Year() < 2026 {
			if report.Latest.State != "telemetry unavailable" {
				report.record(reading{At: now.UTC(), State: "telemetry unavailable"})
				report.flush(now)
			}
			previous = totals{}
			h.elevated = false
			continue
		}
		stamp := info.ModTime()
		if stamp.Equal(lastStamp) {
			continue
		}
		raw, err := readLimited(snapshotPath, 16384)
		current, parseErr := decodeCounters(raw)
		m, ok := delta(previous, current)
		elapsed, wall := now.Sub(lastRead), stamp.Sub(lastStamp)
		previous, lastRead, lastStamp = current, now, stamp
		if err != nil || parseErr != nil {
			previous = totals{}
			ok = false
		}
		if !ok || elapsed < 280*time.Second || elapsed > 320*time.Second || wall < 290*time.Second || wall > 310*time.Second {
			h.elevated = false
			if wall < 0 {
				h = history{}
				report.History = nil
			}
			report.record(reading{At: now.UTC(), State: "resynchronizing"})
			report.flush(now)
			continue
		}
		state, payload := h.observe(stamp.Unix()/300, m)
		r := reading{stamp.UTC(), state, m}
		report.record(r)
		if payload != nil && cloud {
			id, err := enqueue(requestPath, *payload, now.UTC())
			if err != nil {
				report.Cloud = "ChatGPT request failed"
			} else {
				pending = pendingReview{id, now}
				report.Cloud = "review pending"
			}
		}
		report.flush(now)
	}
}
