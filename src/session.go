package main

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"
)

const (
	issuer   = "https://auth.openai.com"
	auth     = issuer + "/api/accounts/"
	api      = "https://api.openai.com/v1"
	callback = "http://127.0.0.1:1455/auth/callback"
	direct   = "chatgpt.tokens.use.direct"
	model    = "gpt-6.3-astra"
)

var (
	accountPath = "/etc/perimeter-review/account.json"
	errAuth     = errors.New("ChatGPT authorization unavailable")
	errRemote   = errors.New("ChatGPT request failed")
	errState    = errors.New("account or budget state unavailable")
	encoding    = base64.RawURLEncoding
	client      = &http.Client{Timeout: 45 * time.Second, Transport: &http.Transport{MaxResponseHeaderBytes: 32768, DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
)

type account struct {
	Host, Client, Subject, Access, Refresh, Scope string
	Expires                                       int64
	Last                                          *int64
	Verified, Paused                              bool
}

// A single locked process owns this file. A failed write must prevent inference.
func save(path string, v any, mode os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".new-")
	if err != nil {
		return errState
	}
	defer os.Remove(f.Name())
	defer f.Close()
	if json.NewEncoder(f).Encode(v) != nil || f.Chmod(mode) != nil || f.Sync() != nil || f.Close() != nil || os.Rename(f.Name(), path) != nil {
		return errState
	}
	// Host tests cannot sync a Windows directory handle.
	if runtime.GOOS == "windows" {
		return nil
	}
	d, err := os.Open(dir)
	if err != nil {
		return errState
	}
	defer d.Close()
	if d.Sync() != nil {
		return errState
	}
	return nil
}

func load() (account, error) {
	var a account
	data, err := os.ReadFile(accountPath)
	if os.IsNotExist(err) {
		return a, os.ErrNotExist
	}
	if err != nil || json.Unmarshal(data, &a) != nil || a.Last == nil || *a.Last < 0 || a.Host == "" {
		return account{}, errState
	}
	return a, nil
}

func request(method, endpoint, token, kind string, body io.Reader) (*http.Response, error) {
	req, err := http.NewRequest(method, endpoint, body)
	if err != nil {
		return nil, errRemote
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if kind != "" {
		req.Header.Set("Content-Type", kind)
	}
	res, err := client.Do(req)
	if err != nil {
		return nil, errRemote
	}
	if res.StatusCode != 200 {
		res.Body.Close()
		if res.StatusCode == 401 || res.StatusCode == 403 || res.StatusCode == 429 {
			return nil, errAuth
		}
		return nil, errRemote
	}
	return res, nil
}

func fetch(endpoint, token string, form url.Values, out any) error {
	var res *http.Response
	var err error
	if form == nil {
		res, err = request("GET", endpoint, token, "", nil)
	} else {
		res, err = request("POST", endpoint, "", "application/x-www-form-urlencoded", strings.NewReader(form.Encode()))
	}
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if out == nil {
		return nil
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, 2<<20))
	if err != nil || len(b) >= 2<<20 || json.Unmarshal(b, out) != nil {
		return errRemote
	}
	return nil
}

func decodePart(s string, dest any) bool {
	data, err := encoding.DecodeString(s)
	return err == nil && json.Unmarshal(data, dest) == nil
}

// Only accept the provider's published RS256 signing keys. The token never
// selects the issuer, algorithm or key URL.
func identity(token, clientID, nonce string) (string, error) {
	parts := strings.Split(token, ".")
	var header struct{ Alg, Kid string }
	if len(parts) != 3 || !decodePart(parts[0], &header) || header.Alg != "RS256" || header.Kid == "" {
		return "", errAuth
	}
	sig, err := encoding.DecodeString(parts[2])
	if err != nil {
		return "", errAuth
	}
	var jwks struct {
		Keys []struct{ Kid, Kty, Alg, Use, N, E string }
	}
	if fetch(issuer+"/.well-known/jwks.json", "", nil, &jwks) != nil {
		return "", errAuth
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	for _, k := range jwks.Keys {
		if k.Kid != header.Kid || k.Kty != "RSA" || k.E != "AQAB" || (k.Use != "" && k.Use != "sig") || (k.Alg != "" && k.Alg != "RS256") {
			continue
		}
		n, err := encoding.DecodeString(k.N)
		if err != nil || len(n) < 256 || len(n) > 1024 {
			continue
		}
		key := rsa.PublicKey{N: new(big.Int).SetBytes(n), E: 65537}
		if rsa.VerifyPKCS1v15(&key, crypto.SHA256, digest[:], sig) != nil {
			continue
		}
		var claims struct {
			Iss, Sub, Nonce, Azp string
			Aud                  json.RawMessage
			Exp, Nbf             int64
		}
		now := time.Now().Unix()
		if !decodePart(parts[1], &claims) || claims.Iss != issuer || claims.Sub == "" || claims.Nonce != nonce || nonce == "" || claims.Exp <= now || claims.Nbf > now {
			return "", errAuth
		}
		var aud string
		var list []string
		if json.Unmarshal(claims.Aud, &aud) == nil {
			list = []string{aud}
		} else if json.Unmarshal(claims.Aud, &list) != nil {
			return "", errAuth
		}
		if !slices.Contains(list, clientID) || ((len(list) > 1 || claims.Azp != "") && claims.Azp != clientID) {
			return "", errAuth
		}
		return claims.Sub, nil
	}
	return "", errAuth
}

func (a *account) exchange(form url.Values, nonce string) error {
	form.Set("resource", api)
	form.Set("client_id", a.Client)
	var t struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
		ID      string `json:"id_token"`
		Expires int64  `json:"expires_in"`
		Scope   string
	}
	if err := fetch(auth+"oauth/token", "", form, &t); err != nil {
		return err
	}
	if nonce != "" {
		sub, err := identity(t.ID, a.Client, nonce)
		if err != nil || (a.Subject != "" && a.Subject != sub) {
			return errAuth
		}
		a.Subject = sub
	} else {
		if t.Refresh == "" {
			t.Refresh = a.Refresh
		}
		if t.Scope == "" {
			t.Scope = a.Scope
		}
	}
	if !slices.Contains(strings.Fields(t.Scope), direct) || t.Access == "" || t.Refresh == "" || t.Expires <= 0 {
		return errAuth
	}
	a.Access, a.Refresh, a.Scope, a.Expires = t.Access, t.Refresh, t.Scope, time.Now().Unix()+t.Expires
	return save(accountPath, a, 0600)
}

func random() string {
	b := make([]byte, 32)
	rand.Read(b)
	return encoding.EncodeToString(b)
}

func login() error {
	a, err := load()
	if errors.Is(err, os.ErrNotExist) {
		var id [16]byte
		rand.Read(id[:])
		id[6] = id[6]&15 | 64
		id[8] = id[8]&63 | 128
		a.Host = fmt.Sprintf("urn:uuid:%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
		a.Last = new(int64)
		if err := save(accountPath, a, 0600); err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:1455")
	if err != nil {
		return errors.New("sign-in loopback unavailable")
	}
	state, nonce, verifier := random(), random(), random()
	challenge := sha256.Sum256([]byte(verifier))
	params := url.Values{
		"response_type": {"code"}, "scope": {"openid profile email offline_access resource.invoke " + direct},
		"resource": {api}, "state": {state}, "nonce": {nonce}, "redirect_uri": {callback},
		"code_challenge_method": {"S256"}, "code_challenge": {encoding.EncodeToString(challenge[:])},
		"ext_agent_host_id": {a.Host},
	}
	if a.Client == "" {
		params.Set("client_id", "dynamic_agent_client")
		params.Set("agent_name_hint", "OpenWrt Perimeter Review")
	} else {
		params.Set("client_id", a.Client)
	}
	done := make(chan url.Values, 1)
	server := http.Server{ReadTimeout: 5 * time.Second, WriteTimeout: 5 * time.Second, MaxHeaderBytes: 16384, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.Host != "127.0.0.1:1455" || r.Method != "GET" || r.URL.Path != "/auth/callback" || q.Get("state") != state {
			http.Error(w, "Invalid callback", 400)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Referrer-Policy", "no-referrer")
		fmt.Fprintln(w, "Return to the router terminal to verify sign-in.")
		select {
		case done <- q:
		default:
		}
	})}
	go server.Serve(listener)
	defer server.Close()
	fmt.Println("Continue with ChatGPT using the temporary browser tunnel:")
	fmt.Println(auth + "authorize?" + params.Encode())
	select {
	case q := <-done:
		id := q.Get("client_id")
		if q.Get("error") != "" || q.Get("code") == "" || (a.Client != "" && id != "" && id != a.Client) {
			return errAuth
		}
		if a.Client == "" {
			a.Client = id
		}
		if a.Client == "" || a.Client == "dynamic_agent_client" {
			return errAuth
		}
		a.Paused, a.Verified = false, false
		return a.exchange(url.Values{"grant_type": {"authorization_code"}, "code": {q.Get("code")}, "redirect_uri": {callback}, "code_verifier": {verifier}}, nonce)
	case <-time.After(4 * time.Minute):
		return errors.New("sign-in timed out")
	}
}

func logout() error {
	a, err := load()
	if err != nil {
		return err
	}
	if a.Refresh != "" {
		err = fetch(auth+"oauth/revoke", "", url.Values{"token": {a.Refresh}, "token_type_hint": {"refresh_token"}, "client_id": {a.Client}}, nil)
	}
	if save(accountPath, account{Host: a.Host, Last: a.Last}, 0600) != nil {
		return errState
	}
	if err != nil {
		return errors.New("local sign-out complete, revoke access in ChatGPT settings")
	}
	return nil
}
