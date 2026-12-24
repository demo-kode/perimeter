package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
	"unicode"
)

var errLimit = errors.New("review cooldown active")

const instructions = "Review five-minute home gateway totals. Each pair is current and typical. WAN denied is an estimate. New-state packets may include retransmissions. Outbound new-state packets and volume were elevated twice in succession. In 80 words or less give the observed change, uncertainty, a benign explanation and one safe inspection step. Never infer compromise from counts alone."

func stream(reader io.Reader) (string, error) {
	s := bufio.NewScanner(io.LimitReader(reader, 512<<10))
	s.Buffer(make([]byte, 4096), 128<<10)
	var text strings.Builder
	for s.Scan() {
		data, ok := strings.CutPrefix(s.Text(), "data:")
		if !ok {
			continue
		}
		var event struct{ Type, Delta string }
		if json.Unmarshal([]byte(data), &event) != nil {
			return "", errRemote
		}
		switch event.Type {
		case "response.output_text.delta":
			if text.Len()+len(event.Delta) > 4096 {
				return "", errRemote
			}
			text.WriteString(event.Delta)
		case "response.failed", "error":
			return "", errAuth
		case "response.incomplete":
			return "", errRemote
		case "response.completed":
			clean := strings.TrimSpace(strings.Map(func(r rune) rune {
				if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
					return ' '
				}
				return r
			}, text.String()))
			if clean == "" {
				return "", errRemote
			}
			return clean, nil
		}
	}
	return "", errRemote
}

func infer(token string, payload summary) (string, error) {
	var catalog struct {
		Models []struct{ Slug, Visibility string }
	}
	if err := fetch(api+"/models", token, nil, &catalog); err != nil {
		return "", err
	}
	available := false
	for _, m := range catalog.Models {
		if m.Slug == model && m.Visibility == "list" {
			available = true
			break
		}
	}
	if !available {
		return "", errAuth
	}
	data, err := json.Marshal(payload)
	if err != nil || len(data) > 1024 {
		return "", errState
	}
	body, err := json.Marshal(map[string]any{
		"model": model, "reasoning": map[string]string{"effort": "medium"},
		"instructions": instructions, "stream": true, "store": false,
		"input": []map[string]string{{"role": "user", "content": string(data)}},
	})
	if err != nil {
		return "", errState
	}
	res, err := request("POST", api+"/responses", token, "application/json", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	defer res.Body.Close()
	return stream(res.Body)
}

func review(payload summary) (string, error) { return attempt(payload, false) }

func attempt(payload summary, synthetic bool) (string, error) {
	a, err := load()
	if err != nil {
		return "", errState
	}
	if a.Paused || a.Subject == "" || a.Access == "" || a.Refresh == "" || a.Client == "" || !strings.Contains(" "+a.Scope+" ", " "+direct+" ") {
		return "", errAuth
	}
	if !synthetic && !a.Verified {
		return "", errors.New("synthetic verification required")
	}
	now := time.Now()
	if now.Year() < 2026 || now.Sub(time.Unix(*a.Last, 0)) < cooldown {
		return "", errLimit
	}
	*a.Last = now.Unix()
	if err := save(accountPath, a, 0600); err != nil {
		return "", err
	}
	if a.Expires <= now.Unix()+180 {
		err = a.exchange(map[string][]string{"grant_type": {"refresh_token"}, "refresh_token": {a.Refresh}}, "")
	}
	var note string
	if err == nil {
		note, err = infer(a.Access, payload)
	}
	if err == errAuth || synthetic && err == nil {
		a.Paused = err == errAuth
		a.Verified = err == nil
		if save(accountPath, a, 0600) != nil {
			return "", errState
		}
	}
	return note, err
}
