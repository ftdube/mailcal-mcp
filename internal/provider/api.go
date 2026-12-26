package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"slices"
	"time"
)

// MaxBody caps every response body the server reads.
const MaxBody = 5 << 20

// ErrTooLarge is returned for a body over MaxBody; no prefix is parsed.
var ErrTooLarge = errors.New("response body over 5 MiB")

// ReadBody reads r whole, failing past MaxBody.
func ReadBody(r io.Reader) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxBody+1))
	if err != nil {
		return nil, errors.New("reading the response failed")
	}
	if len(b) > MaxBody {
		return nil, ErrTooLarge
	}
	return b, nil
}

// Tokens supplies access tokens for one provider.
type Tokens interface {
	// Token returns a valid access token.
	Token(ctx context.Context) (string, error)
	// Refresh returns a token other than stale, refreshing unless another
	// caller already has.
	Refresh(ctx context.Context, stale string) (string, error)
}

// Recorder counts failed provider requests.
type Recorder interface {
	ProviderError(provider string)
}

// StatusError is a provider answer other than 2xx. Its text names the
// provider and status only, never the body.
type StatusError struct {
	Provider string
	Status   int
	Reason   string // of a 403: one of reasons, unrecognized, or empty
}

func (e *StatusError) Error() string {
	if e.Status == http.StatusTooManyRequests || e.Status >= 500 {
		return fmt.Sprintf("%s unavailable (%d)", e.Provider, e.Status)
	}
	if rateLimited(e.Reason) {
		return fmt.Sprintf("%s rate limited (%d: %s)", e.Provider, e.Status, e.Reason)
	}
	if e.Reason != "" {
		return fmt.Sprintf("%s request failed (%d: %s)", e.Provider, e.Status, e.Reason)
	}
	return fmt.Sprintf("%s request failed (%d)", e.Provider, e.Status)
}

// rateLimitWaits are the waits before each retry of a rate-limited request,
// each lengthened by up to a second so parallel requests do not retry
// together.
var rateLimitWaits = [...]time.Duration{time.Second, 2 * time.Second, 4 * time.Second, 8 * time.Second}

// reasons are the 403 reasons of Google's APIs that an error may show, the
// first two being over the request rate. The others do not pass with time.
var reasons = [...]string{
	"rateLimitExceeded", "userRateLimitExceeded",
	"dailyLimitExceeded", "domainPolicy", "insufficientPermissions", "accessNotConfigured",
}

const unrecognized = "unrecognized reason"

func rateLimited(reason string) bool { return slices.Contains(reasons[:2], reason) }

// refusalReason names why a provider answered 403, empty when it gave no
// reason. It returns only this file's own strings, never text of the body.
func refusalReason(status int, body []byte) string {
	if status != http.StatusForbidden {
		return ""
	}
	var e struct {
		Error struct {
			Errors []struct {
				Reason string `json:"reason"`
			} `json:"errors"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil {
		return ""
	}
	found := ""
	for _, x := range e.Error.Errors {
		if i := slices.Index(reasons[:], x.Reason); i >= 0 {
			return reasons[i]
		}
		if x.Reason != "" {
			found = unrecognized
		}
	}
	return found
}

// pause waits for d, or until ctx ends.
func pause(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-t.C:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// API sends authorised GET requests to one provider.
type API struct {
	Name     string
	Client   *http.Client
	Tokens   Tokens
	Recorder Recorder

	pause func(context.Context, time.Duration) error // nil but in tests
}

// GetJSON fetches rawURL and decodes its JSON body into out. A 401 forces
// one token refresh and one retry, and a 403 over the request rate is retried
// after each of rateLimitWaits; nothing else is retried, 429 and 5xx included.
func (a *API) GetJSON(ctx context.Context, rawURL string, header http.Header, out any) error {
	tok, err := a.Tokens.Token(ctx)
	if err != nil {
		return err
	}
	// The status decides, even when the body was over the cap, so an
	// oversized 401 still refreshes and an oversized 503 still reads as
	// unavailable.
	status, body, err := a.get(ctx, rawURL, header, tok)
	for refreshed, waits := false, rateLimitWaits[:]; ; {
		if status == http.StatusUnauthorized && !refreshed {
			refreshed = true
			if tok, err = a.Tokens.Refresh(ctx, tok); err != nil {
				return err
			}
		} else if rateLimited(refusalReason(status, body)) && len(waits) > 0 {
			if err := a.wait(ctx, waits[0]); err != nil {
				a.count()
				return fmt.Errorf("%s request failed: %w", a.Name, err)
			}
			waits = waits[1:]
		} else {
			break
		}
		status, body, err = a.get(ctx, rawURL, header, tok)
	}
	if status != 0 && (status < 200 || status > 299) {
		a.count()
		return &StatusError{Provider: a.Name, Status: status, Reason: refusalReason(status, body)}
	}
	if err != nil {
		a.count()
		return err
	}
	if err := json.Unmarshal(body, out); err != nil {
		a.count()
		return fmt.Errorf("%s returned malformed JSON", a.Name)
	}
	return nil
}

// wait pauses for d plus up to a second of jitter.
func (a *API) wait(ctx context.Context, d time.Duration) error {
	d += rand.N(time.Second) // #nosec G404 -- spreads retries, guards nothing
	if a.pause != nil {
		return a.pause(ctx, d)
	}
	return pause(ctx, d)
}

func (a *API) get(ctx context.Context, rawURL string, header http.Header, tok string) (int, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, nil, fmt.Errorf("%s request could not be built", a.Name)
	}
	for k, v := range header {
		req.Header[k] = v
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := a.Client.Do(req)
	if err != nil {
		// Never the transport error itself: its URL can carry query text.
		if ctx.Err() != nil {
			return 0, nil, fmt.Errorf("%s request failed: %w", a.Name, ctx.Err())
		}
		return 0, nil, fmt.Errorf("%s request failed", a.Name)
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := ReadBody(resp.Body)
	if err != nil {
		return resp.StatusCode, nil, fmt.Errorf("%s: %w", a.Name, err)
	}
	return resp.StatusCode, body, nil
}

func (a *API) count() {
	if a.Recorder != nil {
		a.Recorder.ProviderError(a.Name)
	}
}
