// Package auth guards the HTTP endpoints: Bearer JWTs signed by the identity
// provider, issued to this server's client, for an allowed subject.
package auth

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"sync"
	"time"
)

const (
	// refetchAfterSuccess bounds JWKS requests driven by unknown key IDs.
	refetchAfterSuccess = 5 * time.Minute
	// retryAfterFailure lets a brief identity-provider outage recover in
	// seconds without the failure starting the 5-minute window.
	retryAfterFailure = 10 * time.Second
	maxJWKSBytes      = 1 << 20
	minRSABits        = 2048
)

// Keys caches the identity provider's RSA signing keys, fetched from the
// JWKS URI directly, without OIDC discovery.
type Keys struct {
	uri    string
	client *http.Client
	now    func() time.Time

	mu   sync.RWMutex
	keys map[string]*rsa.PublicKey

	fetchMu     sync.Mutex // one fetch at a time; guards the times below
	lastSuccess time.Time
	lastFailure time.Time
}

// NewKeys returns an empty cache; keys are fetched on first use, so an
// unreachable JWKS never stops startup.
func NewKeys(uri string, client *http.Client) *Keys {
	return &Keys{uri: uri, client: client, now: time.Now, keys: map[string]*rsa.PublicKey{}}
}

var errUnknownKey = errors.New("unknown signing key")

// Key returns the key with this ID, refetching the JWKS when it is unknown
// and the refetch limits allow.
func (k *Keys) Key(ctx context.Context, kid string) (*rsa.PublicKey, error) {
	if key := k.cached(kid); key != nil {
		return key, nil
	}
	k.fetchMu.Lock()
	defer k.fetchMu.Unlock()
	// Another caller may have fetched while this one waited.
	if key := k.cached(kid); key != nil {
		return key, nil
	}
	now := k.now()
	if !k.lastSuccess.IsZero() && now.Sub(k.lastSuccess) < refetchAfterSuccess {
		return nil, errUnknownKey
	}
	if !k.lastFailure.IsZero() && now.Sub(k.lastFailure) < retryAfterFailure {
		return nil, errUnknownKey
	}
	keys, err := k.fetch(ctx)
	// Both windows run from when the fetch ended, not when it began, so a
	// slow request cannot shorten them.
	if err != nil {
		k.lastFailure = k.now()
		return nil, err
	}
	k.lastSuccess = k.now()
	k.mu.Lock()
	k.keys = keys
	k.mu.Unlock()
	if key := k.cached(kid); key != nil {
		return key, nil
	}
	return nil, errUnknownKey
}

func (k *Keys) cached(kid string) *rsa.PublicKey {
	k.mu.RLock()
	defer k.mu.RUnlock()
	return k.keys[kid]
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func (k *Keys) fetch(ctx context.Context) (map[string]*rsa.PublicKey, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.uri, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := k.client.Do(req)
	if err != nil {
		return nil, errors.New("jwks: request failed")
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks: status %d", resp.StatusCode)
	}
	// A pointer tells a missing "keys" member, which is not a key set and
	// must not start the success window, from an explicitly empty one.
	var set struct {
		Keys *[]jwk `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxJWKSBytes)).Decode(&set); err != nil || set.Keys == nil {
		return nil, errors.New("jwks: not a JSON key set")
	}
	out := map[string]*rsa.PublicKey{}
	for _, j := range *set.Keys {
		if key := parseRSA(j); key != nil {
			out[j.Kid] = key
		}
	}
	return out, nil
}

// parseRSA returns the RSA verification key a JWK describes, or nil for a
// key this server must not use: another type, no ID, an encryption key, an
// algorithm other than RS256, or a modulus under 2048 bits.
func parseRSA(j jwk) *rsa.PublicKey {
	if j.Kty != "RSA" || j.Kid == "" || (j.Use != "" && j.Use != "sig") || (j.Alg != "" && j.Alg != "RS256") {
		return nil
	}
	nb, err := base64.RawURLEncoding.DecodeString(j.N)
	if err != nil {
		return nil
	}
	eb, err := base64.RawURLEncoding.DecodeString(j.E)
	if err != nil || len(eb) == 0 || len(eb) > 4 {
		return nil
	}
	n := new(big.Int).SetBytes(nb)
	e := int(new(big.Int).SetBytes(eb).Int64())
	if n.BitLen() < minRSABits || e < 3 || e%2 == 0 {
		return nil
	}
	return &rsa.PublicKey{N: n, E: e}
}
