// Package provider holds what every provider client shares: the one
// host-allowlisted http.Client, the capped body reader, and the request
// helper that refreshes a token once on a 401.
package provider

import (
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Timeouts of the shared client.
const (
	DialTimeout           = 5 * time.Second
	TLSHandshakeTimeout   = 5 * time.Second
	ResponseHeaderTimeout = 10 * time.Second
	TotalTimeout          = 30 * time.Second
)

// hosts are the provider hosts the shared client may reach, on https port
// 443 only. An array, unexported, so no caller can widen it.
var hosts = [...]string{
	"login.microsoftonline.com",
	"graph.microsoft.com",
	"oauth2.googleapis.com",
	"gmail.googleapis.com",
	"www.googleapis.com",
}

var errRedirects = errors.New("too many redirects")

// NewClient returns the one http.Client all provider, token and JWKS
// traffic uses. Requests outside the allowlist fail before dialing; the
// JWKS origin, when given, joins it exactly.
func NewClient(jwksURI string) (*http.Client, error) {
	allow := allowlist{}
	for _, h := range hosts {
		allow[origin{"https", h, "443"}] = true
	}
	if jwksURI != "" {
		u, err := url.Parse(jwksURI)
		if err != nil || u.Host == "" {
			return nil, errors.New("provider: JWKS URI is not an absolute URL")
		}
		allow[originOf(u)] = true
	}
	base := &http.Transport{
		Proxy:                 nil,
		DialContext:           (&net.Dialer{Timeout: DialTimeout}).DialContext,
		TLSHandshakeTimeout:   TLSHandshakeTimeout,
		ResponseHeaderTimeout: ResponseHeaderTimeout,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          16,
		IdleConnTimeout:       90 * time.Second,
	}
	return &http.Client{
		Transport: &guard{allow: allow, next: base},
		Timeout:   TotalTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errRedirects
			}
			return allow.check(req.URL)
		},
	}, nil
}

type origin struct{ scheme, host, port string }

func originOf(u *url.URL) origin {
	port := u.Port()
	if port == "" {
		switch strings.ToLower(u.Scheme) {
		case "https":
			port = "443"
		case "http":
			port = "80"
		}
	}
	return origin{strings.ToLower(u.Scheme), strings.ToLower(u.Hostname()), port}
}

type allowlist map[origin]bool

func (a allowlist) check(u *url.URL) error {
	if !a[originOf(u)] {
		// The host only: a URL can carry a query naming mail.
		return fmt.Errorf("provider: %s://%s is not on the allowlist", u.Scheme, u.Host)
	}
	return nil
}

// guard refuses a request before the base transport sees it, so a refused
// request never dials.
type guard struct {
	allow allowlist
	next  http.RoundTripper
}

func (g *guard) RoundTrip(req *http.Request) (*http.Response, error) {
	if err := g.allow.check(req.URL); err != nil {
		if req.Body != nil {
			_ = req.Body.Close()
		}
		return nil, err
	}
	return g.next.RoundTrip(req)
}
