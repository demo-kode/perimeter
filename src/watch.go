package main

import (
	"os"
	"strconv"
	"strings"
	"time"
)

// Only bounded integers can enter status. -1 denotes missing evidence.
// No watcher data is embedded in logbook, summary or the review mailbox.
type observation struct {
	RAMKiB, OverlayKiB, CPU, DurationMS, Pressure int
	Policy, Forwards, Redirects, UPnP, Offload    int
	Devices, FW4, Aggregate, Inbound, ClockJump   int
	Logs, SSHOK, SSHFailed, WebOK, WebFailed      int
	Counters                                     bool
	Recent                                       *loginTotals `json:"Recent,omitempty"`
}

type loginTotals struct {
	Samples, SSHOK, SSHFailed, WebOK, WebFailed int
}

// The analyst reads one atomic file on its single publication loop. Keep
// the old per-pass fields intact and count each file timestamp only once.
type loginWindow struct {
	path string
	last time.Time
	rows [5]loginTotals
}

var recentLogins loginWindow

func (w *loginWindow) observe(path string, stamp time.Time, o *observation) {
	if o == nil || o.Logs != 1 || o.ClockJump != 0 || o.Pressure != 0 {
		*w = loginWindow{}
		return
	}
	gap := stamp.Sub(w.last)
	if path != w.path || gap > 90*time.Second || gap < 0 {
		*w = loginWindow{path: path}
	}
	if !stamp.Equal(w.last) {
		copy(w.rows[1:], w.rows[:len(w.rows)-1])
		w.last = stamp
	}
	w.rows[0] = loginTotals{1, o.SSHOK, o.SSHFailed, o.WebOK, o.WebFailed}
	var sum loginTotals
	for _, row := range w.rows {
		sum.Samples += row.Samples
		sum.SSHOK += row.SSHOK
		sum.SSHFailed += row.SSHFailed
		sum.WebOK += row.WebOK
		sum.WebFailed += row.WebFailed
	}
	o.Recent = &sum
}

func readObservation(path string, now time.Time) (result *observation) {
	var stamp time.Time
	defer func() { recentLogins.observe(path, stamp, result) }()
	info, err := os.Lstat(path)
	if err != nil || now.Before(info.ModTime()) || now.Sub(info.ModTime()) > 90*time.Second {
		return nil
	}
	stamp = info.ModTime()
	data, err := readLimited(path, 256)
	after, statErr := os.Lstat(path)
	if statErr != nil || !os.SameFile(info, after) || !after.ModTime().Equal(stamp) {
		return nil
	}
	if err != nil {
		return nil
	}
	fields := strings.Fields(string(data))
	if len(fields) != 21 || fields[0] != "1" {
		return nil
	}
	var o observation
	for i, field := range []struct {
		dest *int
		max  int
	}{
		{&o.RAMKiB, 1 << 30}, {&o.OverlayKiB, 1 << 30}, {&o.CPU, 100},
		{&o.DurationMS, 90000}, {&o.Pressure, 1}, {&o.Policy, 2}, {&o.Forwards, 2},
		{&o.Redirects, 4096}, {&o.UPnP, 2}, {&o.Offload, 1}, {&o.Devices, 1},
		{&o.FW4, 1}, {&o.Aggregate, 1}, {&o.Inbound, 1}, {&o.ClockJump, 1},
		{&o.Logs, 1}, {&o.SSHOK, 128}, {&o.SSHFailed, 128}, {&o.WebOK, 128}, {&o.WebFailed, 128},
	} {
		v, err := strconv.Atoi(fields[i+1])
		if err != nil || v < -1 || v > field.max {
			return nil
		}
		*field.dest = v
	}
	if o.Pressure < 0 || o.Devices < 0 {
		return nil
	}
	counts := []int{o.SSHOK, o.SSHFailed, o.WebOK, o.WebFailed}
	total := 0
	for _, count := range counts {
		if (o.Logs == 1) != (count >= 0) {
			return nil
		}
		total += count
	}
	if total > 128 {
		return nil
	}
	return &o
}
