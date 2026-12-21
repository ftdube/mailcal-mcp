package provider

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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
}

func (e *StatusError) Error() string {
	if e.Status == http.StatusTooManyRequests || e.Status >= 500 {
		return fmt.Sprintf("%s unavailable (%d)", e.Provider, e.Status)
	}
	return fmt.Sprintf("%s request failed (%d)", e.Provider, e.Status)
}

// API sends authorised GET requests to one provider.
type API struct {
	Name     string
	Client   *http.Client
	Tokens   Tokens
	Recorder Recorder
}

// GetJSON fetches rawURL and decodes its JSON body into out. A 401 forces
// one token refresh and one retry; nothing else is retried, 429 and 5xx
// included.
func (a *API) GetJSON(ctx context.Context, rawURL string, header http.Header, out any) error {
	tok, err := a.Tokens.Token(ctx)
	if err != nil {
		return err
	}
	// The status decides, even when the body was over the cap, so an
	// oversized 401 still refreshes and an oversized 503 still reads as
	// unavailable.
	status, body, err := a.get(ctx, rawURL, header, tok)
	if status == http.StatusUnauthorized {
		if tok, err = a.Tokens.Refresh(ctx, tok); err != nil {
			return err
		}
		status, body, err = a.get(ctx, rawURL, header, tok)
	}
	if status != 0 && (status < 200 || status > 299) {
		a.count()
		return &StatusError{Provider: a.Name, Status: status}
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
