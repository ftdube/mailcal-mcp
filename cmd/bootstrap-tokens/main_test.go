package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

type fakeIDP struct {
	srv    *httptest.Server
	mu     sync.Mutex
	forms  map[string][]url.Values
	polls  int
	answer string // the Google token answer
}

func newIDP(t *testing.T) *fakeIDP {
	t.Helper()
	f := &fakeIDP{forms: map[string][]url.Values{}, answer: `{"refresh_token":"REFRESH-G","access_token":"a"}`}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		defer f.mu.Unlock()
		f.forms[r.URL.Path] = append(f.forms[r.URL.Path], r.PostForm)
		switch r.URL.Path {
		case "/devicecode":
			_, _ = io.WriteString(w, `{"device_code":"DC","user_code":"USER-CODE","verification_uri":"https://microsoft.example/link","expires_in":900,"interval":5}`)
		case "/ms-token":
			f.polls++
			switch f.polls {
			case 1:
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error":"authorization_pending"}`)
			case 2:
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error":"slow_down"}`)
			default:
				_, _ = io.WriteString(w, `{"refresh_token":"REFRESH-MS","access_token":"a"}`)
			}
		case "/google-token":
			_, _ = io.WriteString(w, f.answer)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeIDP) endpoints(sleeps *[]time.Duration) endpoints {
	return endpoints{
		client:          f.srv.Client(),
		deviceCodeURL:   f.srv.URL + "/devicecode",
		msTokenURL:      f.srv.URL + "/ms-token",
		googleAuthURL:   "https://accounts.google.example/auth",
		googleTokenURL:  f.srv.URL + "/google-token",
		listen:          "127.0.0.1:0",
		callbackTimeout: 5 * time.Second,
		sleep: func(_ context.Context, d time.Duration) error {
			*sleeps = append(*sleeps, d)
			return nil
		},
	}
}

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

// BRD: FR-BOOT-1
func TestMicrosoftDeviceCode(t *testing.T) {
	f := newIDP(t)
	var sleeps []time.Duration
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"microsoft"}, env(map[string]string{"MS_CLIENT_ID": "ms-client"}), &stdout, &stderr, f.endpoints(&sleeps))
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	dc := f.forms["/devicecode"][0]
	if dc.Get("client_id") != "ms-client" || dc.Get("scope") != "offline_access Mail.Read" {
		t.Errorf("device code form %v", dc)
	}
	for _, tok := range f.forms["/ms-token"] {
		if tok.Get("grant_type") != "urn:ietf:params:oauth:grant-type:device_code" || tok.Get("device_code") != "DC" || tok.Get("client_id") != "ms-client" {
			t.Errorf("token form %v", tok)
		}
	}
	if len(sleeps) != 3 || sleeps[0] != 5*time.Second || sleeps[2] != 10*time.Second {
		t.Errorf("polling %v", sleeps)
	}
	assertStreams(t, &stdout, &stderr, "REFRESH-MS", "USER-CODE")
}

// BRD: FR-BOOT-4
func assertStreams(t *testing.T, stdout, stderr *bytes.Buffer, token, prompt string) {
	t.Helper()
	if stdout.String() != token+"\n" {
		t.Errorf("stdout %q", stdout.String())
	}
	if strings.Contains(stderr.String(), token) || !strings.Contains(stderr.String(), prompt) {
		t.Errorf("stderr %q", stderr.String())
	}
}

func TestMicrosoftFailures(t *testing.T) {
	for name, handler := range map[string]http.HandlerFunc{
		"device code refused": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid_client"}`)
		},
		"token refused": func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/devicecode" {
				_, _ = io.WriteString(w, `{"device_code":"DC","expires_in":60,"interval":1}`)
				return
			}
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"expired_token","error_description":"CANARY"}`)
		},
		"no refresh token": func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/devicecode" {
				_, _ = io.WriteString(w, `{"device_code":"DC","expires_in":60,"interval":1}`)
				return
			}
			_, _ = io.WriteString(w, `{"access_token":"a"}`)
		},
		"malformed": func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, `<html>`) },
		"token on an error status": func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/devicecode" {
				_, _ = io.WriteString(w, `{"device_code":"DC","expires_in":60,"interval":1}`)
				return
			}
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = io.WriteString(w, `{"refresh_token":"CANARY-TOKEN"}`)
		},
		"pending on a 200": func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/devicecode" {
				_, _ = io.WriteString(w, `{"device_code":"DC","expires_in":60,"interval":1}`)
				return
			}
			_, _ = io.WriteString(w, `{"error":"authorization_pending"}`)
		},
	} {
		srv := httptest.NewServer(handler)
		ep := endpoints{client: srv.Client(), deviceCodeURL: srv.URL + "/devicecode", msTokenURL: srv.URL + "/token", sleep: func(context.Context, time.Duration) error { return nil }}
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), []string{"microsoft"}, env(map[string]string{"MS_CLIENT_ID": "c"}), &stdout, &stderr, ep); code != 1 || stdout.Len() != 0 || strings.Contains(stderr.String(), "CANARY") {
			t.Errorf("%s: exit %d, stdout %q, stderr %q", name, code, stdout.String(), stderr.String())
		}
		srv.Close()
	}
}

func callback(t *testing.T, redirect string, q url.Values) {
	t.Helper()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, redirect+"/?"+q.Encode(), nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Errorf("callback: %v", err)
		return
	}
	_ = resp.Body.Close()
}

func closed(addr string) bool {
	c, err := (&net.Dialer{Timeout: time.Second}).DialContext(context.Background(), "tcp", addr)
	if err == nil {
		_ = c.Close()
	}
	return err != nil
}

// BRD: FR-BOOT-2
func TestGoogleLoopbackWithPKCE(t *testing.T) {
	f := newIDP(t)
	var sleeps []time.Duration
	ep := f.endpoints(&sleeps)
	var auth url.Values
	var redirect string
	ep.opened = func(raw string) {
		u, _ := url.Parse(raw)
		auth = u.Query()
		redirect = auth.Get("redirect_uri")
		go callback(t, redirect, url.Values{"code": {"CODE"}, "state": {auth.Get("state")}})
	}
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), []string{"google"}, env(map[string]string{"GOOGLE_CLIENT_ID": "g-client", "GOOGLE_CLIENT_SECRET": "g-secret"}), &stdout, &stderr, ep)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	r, _ := url.Parse(redirect)
	if r.Scheme != "http" || r.Hostname() != "127.0.0.1" || r.Port() == "" || r.Port() == "0" {
		t.Errorf("redirect %s", redirect)
	}
	if auth.Get("code_challenge_method") != "S256" || auth.Get("scope") != "https://www.googleapis.com/auth/gmail.readonly https://www.googleapis.com/auth/calendar.events.readonly" ||
		auth.Get("response_type") != "code" || auth.Get("client_id") != "g-client" || len(auth.Get("state")) < 16 || auth.Get("access_type") != "offline" {
		t.Errorf("auth query %v", auth)
	}
	tok := f.forms["/google-token"][0]
	sum := sha256.Sum256([]byte(tok.Get("code_verifier")))
	if base64.RawURLEncoding.EncodeToString(sum[:]) != auth.Get("code_challenge") || len(tok.Get("code_verifier")) < 43 {
		t.Errorf("verifier does not match the challenge")
	}
	if tok.Get("grant_type") != "authorization_code" || tok.Get("code") != "CODE" || tok.Get("redirect_uri") != redirect ||
		tok.Get("client_id") != "g-client" || tok.Get("client_secret") != "g-secret" {
		t.Errorf("token form %v", tok)
	}
	assertStreams(t, &stdout, &stderr, "REFRESH-G", "accounts.google.example")
	if !closed(r.Host) {
		t.Error("listener still open after the callback")
	}
}

// BRD: FR-BOOT-2
func TestGoogleRejectsMismatchedState(t *testing.T) {
	f := newIDP(t)
	var sleeps []time.Duration
	ep := f.endpoints(&sleeps)
	ep.opened = func(raw string) {
		u, _ := url.Parse(raw)
		go callback(t, u.Query().Get("redirect_uri"), url.Values{"code": {"CODE"}, "state": {"forged"}})
	}
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"google"}, env(map[string]string{"GOOGLE_CLIENT_ID": "c", "GOOGLE_CLIENT_SECRET": "s"}), &stdout, &stderr, ep); code != 1 ||
		stdout.Len() != 0 || len(f.forms["/google-token"]) != 0 || !strings.Contains(stderr.String(), "state does not match") {
		t.Errorf("exit %d, token requests %d, stderr %q", code, len(f.forms["/google-token"]), stderr.String())
	}
}

// BRD: FR-BOOT-3
func TestLoopbackClosesAfterOneCallbackOrTimeout(t *testing.T) {
	f := newIDP(t)
	var sleeps []time.Duration
	ep := f.endpoints(&sleeps)
	ep.callbackTimeout = 200 * time.Millisecond
	var addr string
	ep.opened = func(raw string) {
		u, _ := url.Parse(raw)
		r, _ := url.Parse(u.Query().Get("redirect_uri"))
		addr = r.Host
	}
	var stdout, stderr bytes.Buffer
	start := time.Now()
	code := run(context.Background(), []string{"google"}, env(map[string]string{"GOOGLE_CLIENT_ID": "c", "GOOGLE_CLIENT_SECRET": "s"}), &stdout, &stderr, ep)
	if code != 1 || time.Since(start) > 3*time.Second || !strings.Contains(stderr.String(), "no callback") || !closed(addr) {
		t.Errorf("exit %d after %v: %s", code, time.Since(start), stderr.String())
	}
	if defaults := mustDefaults(t); defaults.callbackTimeout != 5*time.Minute || defaults.listen != "127.0.0.1:0" {
		t.Errorf("defaults %+v", defaults)
	}

	// The one callback, an error from consent, closes it too.
	ep.callbackTimeout = 5 * time.Second
	ep.opened = func(raw string) {
		u, _ := url.Parse(raw)
		r, _ := url.Parse(u.Query().Get("redirect_uri"))
		addr = r.Host
		go callback(t, u.Query().Get("redirect_uri"), url.Values{"error": {"access_denied"}, "state": {u.Query().Get("state")}})
	}
	stderr.Reset()
	if code := run(context.Background(), []string{"google"}, env(map[string]string{"GOOGLE_CLIENT_ID": "c", "GOOGLE_CLIENT_SECRET": "s"}), &stdout, &stderr, ep); code != 1 ||
		!strings.Contains(stderr.String(), "access_denied") || !closed(addr) {
		t.Errorf("exit %d: %s", code, stderr.String())
	}
}

func mustDefaults(t *testing.T) endpoints {
	t.Helper()
	ep, err := defaults()
	if err != nil {
		t.Fatal(err)
	}
	return ep
}

func TestGoogleFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		answer string
		query  func(state string) url.Values
		want   string
	}{
		"no code":          {`{}`, func(s string) url.Values { return url.Values{"state": {s}} }, "no code"},
		"token refused":    {`{"error":"invalid_grant"}`, func(s string) url.Values { return url.Values{"code": {"c"}, "state": {s}} }, "invalid_grant"},
		"no refresh token": {`{"access_token":"a"}`, func(s string) url.Values { return url.Values{"code": {"c"}, "state": {s}} }, "no refresh token"},
		"malformed":        {`<html>`, func(s string) url.Values { return url.Values{"code": {"c"}, "state": {s}} }, "malformed"},
	} {
		f := newIDP(t)
		f.answer = tc.answer
		var sleeps []time.Duration
		ep := f.endpoints(&sleeps)
		ep.opened = func(raw string) {
			u, _ := url.Parse(raw)
			go callback(t, u.Query().Get("redirect_uri"), tc.query(u.Query().Get("state")))
		}
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), []string{"google"}, env(map[string]string{"GOOGLE_CLIENT_ID": "c", "GOOGLE_CLIENT_SECRET": "s"}), &stdout, &stderr, ep); code != 1 || stdout.Len() != 0 || !strings.Contains(stderr.String(), tc.want) {
			t.Errorf("%s: exit %d, stderr %q", name, code, stderr.String())
		}
	}
}

func TestGoogleStopsWithoutRandomness(t *testing.T) {
	f := newIDP(t)
	var sleeps []time.Duration
	ep := f.endpoints(&sleeps)
	ep.opened = func(string) { t.Error("the flow started") }
	randRead = func([]byte) (int, error) { return 0, io.ErrUnexpectedEOF }
	defer func() { randRead = rand.Read }()
	var stdout, stderr bytes.Buffer
	if code := run(context.Background(), []string{"google"}, env(map[string]string{"GOOGLE_CLIENT_ID": "c", "GOOGLE_CLIENT_SECRET": "s"}), &stdout, &stderr, ep); code != 1 ||
		!strings.Contains(stderr.String(), "no secure randomness") || strings.Contains(stderr.String(), "accounts.google") {
		t.Errorf("exit %d: %s", code, stderr.String())
	}
}

func TestUsage(t *testing.T) {
	for _, tc := range []struct {
		args []string
		env  map[string]string
	}{
		{nil, nil},
		{[]string{"yahoo"}, nil},
		{[]string{"microsoft"}, nil},
		{[]string{"google"}, map[string]string{"GOOGLE_CLIENT_ID": "c"}},
	} {
		var stdout, stderr bytes.Buffer
		if code := run(context.Background(), tc.args, env(tc.env), &stdout, &stderr, endpoints{}); code != 2 || stdout.Len() != 0 || stderr.Len() == 0 {
			t.Errorf("%v: exit %d", tc.args, code)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := sleep(ctx, time.Hour); err == nil {
		t.Error("sleep ignored cancellation")
	}
	if err := sleep(context.Background(), time.Millisecond); err != nil {
		t.Error(err)
	}
}
