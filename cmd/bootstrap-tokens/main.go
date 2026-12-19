// Command bootstrap-tokens obtains the refresh tokens the server is seeded
// with, on a workstation: Microsoft by the device-code flow, Google by the
// loopback flow with PKCE. The token goes to stdout and nowhere else.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/ftdube/mailcal-mcp/internal/provider"
	"github.com/ftdube/mailcal-mcp/internal/provider/gmail"
	"github.com/ftdube/mailcal-mcp/internal/provider/outlook"
)

const usage = `usage: bootstrap-tokens microsoft|google

microsoft reads MS_CLIENT_ID; google reads GOOGLE_CLIENT_ID and
GOOGLE_CLIENT_SECRET. The refresh token is written to stdout only.`

type endpoints struct {
	client          *http.Client
	deviceCodeURL   string
	msTokenURL      string
	googleAuthURL   string
	googleTokenURL  string
	listen          string
	callbackTimeout time.Duration
	sleep           func(context.Context, time.Duration) error
	opened          func(authURL string) // test hook, called with the consent URL
}

func defaults() (endpoints, error) {
	client, err := provider.NewClient("")
	if err != nil {
		return endpoints{}, err
	}
	return endpoints{
		client:          client,
		deviceCodeURL:   "https://login.microsoftonline.com/consumers/oauth2/v2.0/devicecode",
		msTokenURL:      outlook.TokenURL,
		googleAuthURL:   "https://accounts.google.com/o/oauth2/v2/auth",
		googleTokenURL:  gmail.TokenURL,
		listen:          "127.0.0.1:0",
		callbackTimeout: 5 * time.Minute,
		sleep:           sleep,
	}, nil
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func main() {
	ep, err := defaults()
	if err != nil {
		_, _ = fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	os.Exit(run(context.Background(), os.Args[1:], os.Getenv, os.Stdout, os.Stderr, ep))
}

func run(ctx context.Context, args []string, getenv func(string) string, stdout, stderr io.Writer, ep endpoints) int {
	if len(args) != 1 {
		_, _ = fmt.Fprintln(stderr, usage)
		return 2
	}
	var token string
	var err error
	switch args[0] {
	case "microsoft":
		id := getenv("MS_CLIENT_ID")
		if id == "" {
			_, _ = fmt.Fprintln(stderr, "MS_CLIENT_ID is not set")
			return 2
		}
		token, err = microsoft(ctx, ep, id, stderr)
	case "google":
		id, secret := getenv("GOOGLE_CLIENT_ID"), getenv("GOOGLE_CLIENT_SECRET")
		if id == "" || secret == "" {
			_, _ = fmt.Fprintln(stderr, "GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET must be set")
			return 2
		}
		token, err = google(ctx, ep, id, secret, stderr)
	default:
		_, _ = fmt.Fprintln(stderr, usage)
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "error:", err)
		return 1
	}
	_, _ = fmt.Fprintln(stdout, token)
	return 0
}

type tokenResponse struct {
	RefreshToken string `json:"refresh_token"`
	Error        string `json:"error"`
}

// post sends a form and decodes the JSON answer whatever its status; the
// OAuth error code, never the description, is what callers report.
func post(ctx context.Context, client *http.Client, endpoint string, form url.Values, out any) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return 0, errors.New("request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := provider.ReadBody(resp.Body)
	if err != nil {
		return 0, err
	}
	if err := json.Unmarshal(body, out); err != nil {
		return resp.StatusCode, fmt.Errorf("malformed answer (%d)", resp.StatusCode)
	}
	return resp.StatusCode, nil
}

// microsoft runs the device-code flow on the consumers tenant.
func microsoft(ctx context.Context, ep endpoints, clientID string, stderr io.Writer) (string, error) {
	var dc struct {
		DeviceCode      string `json:"device_code"`
		UserCode        string `json:"user_code"`
		VerificationURI string `json:"verification_uri"`
		ExpiresIn       int    `json:"expires_in"`
		Interval        int    `json:"interval"`
		Error           string `json:"error"`
	}
	status, err := post(ctx, ep.client, ep.deviceCodeURL, url.Values{"client_id": {clientID}, "scope": {outlook.Scope}}, &dc)
	if err != nil {
		return "", fmt.Errorf("device code: %w", err)
	}
	if status != http.StatusOK || dc.DeviceCode == "" {
		return "", fmt.Errorf("device code refused (%d %s)", status, dc.Error)
	}
	_, _ = fmt.Fprintf(stderr, "Open %s and enter the code %s\n", dc.VerificationURI, dc.UserCode)
	interval := time.Duration(max(dc.Interval, 1)) * time.Second
	deadline := time.Now().Add(time.Duration(max(dc.ExpiresIn, 1)) * time.Second)
	for time.Now().Before(deadline) {
		if err := ep.sleep(ctx, interval); err != nil {
			return "", err
		}
		var tr tokenResponse
		status, err := post(ctx, ep.client, ep.msTokenURL, url.Values{
			"grant_type":  {"urn:ietf:params:oauth:grant-type:device_code"},
			"client_id":   {clientID},
			"device_code": {dc.DeviceCode},
		}, &tr)
		if err != nil {
			return "", fmt.Errorf("token: %w", err)
		}
		// Only a 200 without an error code is a token; only a 400 may say
		// to keep polling.
		switch {
		case status == http.StatusOK && tr.Error == "":
			if tr.RefreshToken == "" {
				return "", errors.New("no refresh token returned; is offline_access granted?")
			}
			return tr.RefreshToken, nil
		case status == http.StatusBadRequest && tr.Error == "authorization_pending":
		case status == http.StatusBadRequest && tr.Error == "slow_down":
			interval += 5 * time.Second
		default:
			return "", fmt.Errorf("token refused (%d %s)", status, tr.Error)
		}
	}
	return "", errors.New("the device code expired")
}

// randRead is crypto/rand.Read, replaceable in tests.
var randRead = rand.Read

func random(n int) (string, error) {
	b := make([]byte, n)
	if _, err := randRead(b); err != nil {
		return "", errors.New("no secure randomness available")
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// google runs the installed-app loopback flow with PKCE and a checked
// state. The listener takes one callback, then closes, or closes after
// callbackTimeout.
func google(ctx context.Context, ep endpoints, clientID, clientSecret string, stderr io.Writer) (string, error) {
	// The PKCE verifier and the state are drawn before anything listens:
	// without secure randomness the flow does not start.
	verifier, err := random(32)
	if err != nil {
		return "", err
	}
	state, err := random(16)
	if err != nil {
		return "", err
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", ep.listen)
	if err != nil {
		return "", errors.New("loopback listener failed")
	}
	redirect := "http://" + ln.Addr().String()
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	auth := ep.googleAuthURL + "?" + url.Values{
		"client_id":             {clientID},
		"redirect_uri":          {redirect},
		"response_type":         {"code"},
		"scope":                 {gmail.Scope},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
		"state":                 {state},
		"access_type":           {"offline"},
		"prompt":                {"consent"},
	}.Encode()
	_, _ = fmt.Fprintf(stderr, "Open this URL in a browser on this machine:\n%s\n", auth)

	type result struct {
		code string
		err  error
	}
	done := make(chan result, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		res := result{code: q.Get("code")}
		switch {
		case subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1:
			res = result{err: errors.New("callback state does not match")}
		case q.Get("error") != "":
			res = result{err: fmt.Errorf("consent refused (%s)", q.Get("error"))}
		case res.code == "":
			res = result{err: errors.New("callback carries no code")}
		}
		if res.err != nil {
			http.Error(w, "Authorization failed; see the terminal.", http.StatusBadRequest)
		} else {
			_, _ = io.WriteString(w, "Authorization received; you can close this tab.")
		}
		select {
		case done <- res:
		default:
		}
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	if ep.opened != nil {
		ep.opened(auth)
	}

	var res result
	timer := time.NewTimer(ep.callbackTimeout)
	select {
	case res = <-done:
	case <-timer.C:
		res = result{err: errors.New("no callback within the time limit")}
	case <-ctx.Done():
		res = result{err: ctx.Err()}
	}
	timer.Stop()
	shutdown, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
	_ = srv.Shutdown(shutdown)
	cancel()
	if res.err != nil {
		return "", res.err
	}

	var tr tokenResponse
	status, err := post(ctx, ep.client, ep.googleTokenURL, url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {res.code},
		"client_id":     {clientID},
		"client_secret": {clientSecret},
		"redirect_uri":  {redirect},
		"code_verifier": {verifier},
	}, &tr)
	if err != nil {
		return "", fmt.Errorf("token: %w", err)
	}
	if status != http.StatusOK || tr.Error != "" {
		return "", fmt.Errorf("token refused (%d %s)", status, tr.Error)
	}
	if tr.RefreshToken == "" {
		return "", errors.New("no refresh token returned; revoke the app's access and retry")
	}
	return tr.RefreshToken, nil
}
