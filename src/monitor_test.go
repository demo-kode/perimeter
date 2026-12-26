package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCounters(t *testing.T) {
	const doc = `{"nftables":[{"metainfo":{}},{"table":{"family":"inet","name":"perimeter_review","handle":2}},
 {"counter":{"family":"inet","table":"perimeter_review","name":"in_before","packets":910}},
 {"counter":{"family":"inet","table":"perimeter_review","name":"in_after","packets":210}},
 {"counter":{"family":"inet","table":"perimeter_review","name":"out_new","packets":411}},
 {"counter":{"family":"inet","table":"perimeter_review","name":"out_bytes","bytes":3145728}}]}`
	b, err := decodeCounters([]byte(doc))
	a := totals{2, 110, 10, 11, 1 << 20}
	m, ok := delta(a, b)
	if err != nil || !ok || m != (metrics{600, 400, 2}) {
		t.Fatal(m, ok, err)
	}
	if _, ok := delta(b, a); ok {
		t.Fatal("counter reset")
	}
	b.handle++
	if _, ok := delta(a, b); ok {
		t.Fatal("table changed")
	}
	for _, bad := range []string{strings.Replace(doc, "out_new", "out_bytes", 1), strings.Replace(doc, "910", "-1", 1), strings.Replace(doc, "in_after", "unknown", 1), doc[:80], strings.Repeat(" ", 16385)} {
		if _, err := decodeCounters([]byte(bad)); err == nil {
			t.Fatal("malformed snapshot accepted")
		}
	}
}

func TestLearningWindows(t *testing.T) {
	var h history
	var report status
	for i, tc := range []struct {
		counts metrics
		alert  bool
	}{
		{metrics{118, 773, 46}, false},
		{metrics{499, 199, 99}, false},
		{metrics{499, 200, 99}, false},
		{metrics{0, 820, 0}, false},
		{metrics{499, 1 << 40, 99}, false},
		{metrics{499, 0, 100}, true},
		{metrics{500, 0, 99}, true},
		{metrics{500, 820, 100}, true},
		{metrics{118, 773, 46}, false},
	} {
		slot := int64(28800 + i)
		state, review := h.observe(slot, tc.counts)
		want, alerts := "learning", len(report.Alerts)
		if tc.alert {
			want = "local (learning)"
			alerts++
		}
		if state != want || review != nil {
			t.Fatalf("%+v: state %q, review %v", tc.counts, state, review)
		}
		r := reading{At: time.Unix(slot*300, 0), State: state, Counts: tc.counts}
		report.record(r)
		if report.Latest != r || len(report.History) != i+1 || report.History[i] != r ||
			len(report.Alerts) != alerts || (tc.alert && report.Alerts[0] != r) {
			t.Fatalf("unexpected chart or alert history for %+v", r)
		}
	}
}

func TestLearnedPacketBoundaries(t *testing.T) {
	const start = 28800
	for _, tc := range []struct {
		samples int64
		median  uint64
		packets uint64
		want    string
	}{
		{11, 40, 773, "learning"},
		{12, 40, 199, "normal"},
		{12, 40, 200, "local"},
		{12, 60, 239, "normal"},
		{12, 60, 240, "local"},
	} {
		var h history
		for i := int64(0); i < tc.samples; i++ {
			h.observe(start+i, metrics{10, tc.median, 25})
		}
		// Neither packet-only nor upload-only readings can arm a review.
		for i, m := range []metrics{{10, tc.packets, 1}, {10, 240, 100}, {10, 0, 100}, {10, 240, 100}, {10, 240, 100}} {
			state, review := h.observe(start+288+int64(i), m)
			if i == 0 && state != tc.want {
				t.Fatalf("%+v: got %q", tc, state)
			}
			wantReview := tc.samples == 12 && i == 4
			if (review != nil) != wantReview || (state == "sustained outbound spike") != wantReview {
				t.Fatalf("%+v window %d: state %q, review %v", tc, i, state, review)
			}
		}
	}
}

func TestBaseline(t *testing.T) {
	var h history
	const start = 288 * 100
	for i := int64(0); i < 12; i++ {
		_, p := h.observe(start+i, metrics{15, 30, 8})
		if p != nil {
			t.Fatal("learning disclosed traffic")
		}
	}
	var next int64 = start + 288
	spike := metrics{15, 380, 180}
	for i, m := range []metrics{{9000, 5, 2}, spike, {15, 20, 2}, spike, spike} {
		state, p := h.observe(next+int64(i), m)
		if i == 0 && state != "local" {
			t.Fatal("missing inbound alert")
		}
		if (i == 4) != (p != nil) {
			t.Fatal(i, p)
		}
		if p != nil && p.Upload != [2]uint64{180, 8} {
			t.Fatal("wrong baseline")
		}
	}
	if _, p := h.observe(next+6, spike); p != nil {
		t.Fatal("gap ignored")
	}
	if _, p := h.observe(next+12, spike); p != nil {
		t.Fatal("wrong hour")
	}
}

type transport func(*http.Request) *http.Response

func (f transport) RoundTrip(r *http.Request) (*http.Response, error) { return f(r), nil }
func mock(t *testing.T, f transport) {
	old, path := client, accountPath
	client = &http.Client{Transport: f}
	accountPath = filepath.Join(t.TempDir(), "session.json")
	t.Cleanup(func() { client, accountPath = old, path })
}
func response(status int, data string) *http.Response {
	return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(data))}
}

func TestIdentity(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	mock(t, func(r *http.Request) *http.Response {
		if r.URL.String() != issuer+"/.well-known/jwks.json" {
			t.Fatal(r.URL)
		}
		return response(200, fmt.Sprintf(`{"keys":[{"kid":"one","kty":"RSA","n":"%s","e":"AQAB"}]}`, encoding.EncodeToString(key.N.Bytes())))
	})
	token := func(exp int64) string {
		header := encoding.EncodeToString([]byte(`{"alg":"RS256","kid":"one"}`))
		body := encoding.EncodeToString([]byte(fmt.Sprintf(`{"iss":"https://auth.openai.com","sub":"account","aud":"client","exp":%d,"nonce":"value"}`, exp)))
		prefix := header + "." + body
		digest := sha256.Sum256([]byte(prefix))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return prefix + "." + encoding.EncodeToString(sig)
	}
	good := token(time.Now().Unix() + 600)
	if id, err := identity(good, "client", "value"); id != "account" || err != nil {
		t.Fatal(err)
	}
	for _, args := range [][3]string{{good, "another", "value"}, {good, "client", "other"}, {token(1), "client", "value"}, {good + "x", "client", "value"}} {
		if _, err := identity(args[0], args[1], args[2]); err == nil {
			t.Fatal("invalid identity")
		}
	}
}

const success = `data: {"type":"response.output_text.delta","delta":"Review uploads."}

data: {"type":"response.completed"}

`

func TestStream(t *testing.T) {
	partial := strings.Split(success, "data: {\"type\":\"response.completed\"")[0]
	for _, s := range []string{partial, partial + `data: {"type":"response.failed"}`, partial + `data: {"type":"response.incomplete"}`, strings.Replace(success, "Review uploads.", strings.Repeat("x", 4097), 1), "data: invalid"} {
		if text, err := stream(strings.NewReader(s)); err == nil || text != "" {
			t.Fatal("partial output escaped")
		}
	}
}

func fixture(t *testing.T, verified bool) account {
	a := account{Host: "id", Client: "issued", Subject: "subject", Access: "secret", Refresh: "refresh", Scope: direct, Verified: verified, Last: new(int64), Expires: time.Now().Unix() + 3600}
	if err := save(accountPath, a, 0600); err != nil {
		t.Fatal(err)
	}
	return a
}

func TestPlanUsage(t *testing.T) {
	calls := 0
	mock(t, func(r *http.Request) *http.Response {
		calls++
		a, err := load()
		if err != nil || *a.Last == 0 {
			t.Fatal("request before reservation")
		}
		if r.Header.Get("Authorization") != "Bearer secret" {
			t.Fatal("wrong authentication")
		}
		if r.URL.String() == api+"/models" {
			return response(200, `{"models":[{"slug":"gpt-6.3-astra","visibility":"list"}]}`)
		}
		if r.URL.String() != api+"/responses" {
			t.Fatal(r.URL)
		}
		var body struct {
			Model     string
			Stream    bool
			Store     *bool
			Reasoning struct{ Effort string }
			Input     []struct{ Content string }
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil || body.Model != model || body.Reasoning.Effort != "medium" || !body.Stream || body.Store == nil || *body.Store {
			t.Fatal("wrong inference contract")
		}
		if len(body.Input) != 1 || body.Input[0].Content != `{"wanDenied":[0,0],"outboundNewPackets":[0,0],"outboundMiB":[0,0]}` {
			t.Fatal("unexpected payload")
		}
		return response(200, success)
	})
	fixture(t, false)
	if _, err := review(summary{}); err == nil || calls != 0 {
		t.Fatal("unverified review")
	}
	if note, err := attempt(summary{}, true); err != nil || note != "Review uploads." {
		t.Fatal(err, note)
	}
	if _, err := review(summary{}); err != errLimit || calls != 2 {
		t.Fatal("persistent cooldown bypass")
	}
	a, _ := load()
	*a.Last = time.Now().Unix() + 3600
	if save(accountPath, a, 0600) != nil {
		t.Fatal("write")
	}
	if _, err := review(summary{}); err != errLimit || calls != 2 {
		t.Fatal("clock rollback")
	}
}

func TestRefreshAndPause(t *testing.T) {
	calls := 0
	mock(t, func(r *http.Request) *http.Response {
		calls++
		if r.URL.String() == auth+"oauth/token" {
			if r.FormValue("client_id") != "issued" || r.FormValue("resource") != api || r.FormValue("grant_type") != "refresh_token" {
				t.Fatal("refresh fields")
			}
			return response(200, `{"access_token":"fresh","refresh_token":"rotated","expires_in":3600}`)
		}
		if r.Header.Get("Authorization") != "Bearer fresh" {
			t.Fatal("stale token")
		}
		return response(429, "")
	})
	a := fixture(t, true)
	a.Expires = 0
	if save(accountPath, a, 0600) != nil {
		t.Fatal("write")
	}
	if _, err := review(summary{}); err != errAuth {
		t.Fatal(err)
	}
	a, err := load()
	if err != nil || !a.Paused || a.Refresh != "rotated" || *a.Last == 0 {
		t.Fatal("refresh/limit state lost")
	}
	if _, err := review(summary{}); err != errAuth || calls != 2 {
		t.Fatal("retried after pause")
	}
	if err := os.WriteFile(accountPath, []byte(`{"Host":"id"}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := review(summary{}); err != errState || calls != 2 {
		t.Fatal("invalid state accepted")
	}
}
