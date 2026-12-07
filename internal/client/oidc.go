package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// TokenSource gives the bearer token for the next request to the portal.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
}

// StaticToken is an organisation API token (azt_…): the same for every request.
type StaticToken string

func (t StaticToken) Token(context.Context) (string, error) { return string(t), nil }

// invalidator is a TokenSource that can drop its cached token after the portal refused it (401).
type invalidator interface{ Invalidate() }

// Token exchange (RFC 8693) parameters, as the portal's POST /api/v1/token takes them.
const (
	TokenExchangeGrant = "urn:ietf:params:oauth:grant-type:token-exchange"
	JWTTokenType       = "urn:ietf:params:oauth:token-type:jwt"
	// DefaultOIDCAudience is the audience trusted identities expect unless an admin set another.
	DefaultOIDCAudience = "https://agentzap.io"
)

// OIDCTokenSource trades a GitHub Actions OIDC token for a short-lived agent-zap access token (azs_…, 15 minutes)
// at the portal's token endpoint, and does it again shortly before the access token expires, so a long apply keeps
// working. It needs a job with `permissions: id-token: write` (GitHub then sets ACTIONS_ID_TOKEN_REQUEST_URL and
// ACTIONS_ID_TOKEN_REQUEST_TOKEN) and a trusted identity in the organisation that matches the job.
type OIDCTokenSource struct {
	Portal   string
	Org      string
	Audience string
	// RequestURL and RequestToken: ACTIONS_ID_TOKEN_REQUEST_URL and ACTIONS_ID_TOKEN_REQUEST_TOKEN
	RequestURL   string
	RequestToken string
	HTTP         *http.Client
	UserAgent    string
	// Now is the clock (tests); time.Now when nil.
	Now func() time.Time
	// Refresh is how long before its expiry an access token is exchanged again (default 2 minutes).
	Refresh time.Duration

	mu      sync.Mutex
	token   string
	expires time.Time
}

func (s *OIDCTokenSource) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *OIDCTokenSource) client() *http.Client {
	if s.HTTP != nil {
		return s.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

// Invalidate drops the cached access token: the next request exchanges a new one.
func (s *OIDCTokenSource) Invalidate() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.token = ""
}

func (s *OIDCTokenSource) Token(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	refresh := s.Refresh
	if refresh == 0 {
		refresh = 2 * time.Minute
	}
	if s.token != "" && s.now().Add(refresh).Before(s.expires) {
		return s.token, nil
	}
	idToken, err := s.githubIDToken(ctx)
	if err != nil {
		return "", err
	}
	tok, ttl, err := s.exchange(ctx, idToken)
	if err != nil {
		return "", err
	}
	s.token, s.expires = tok, s.now().Add(ttl)
	return tok, nil
}

// githubIDToken asks the Actions runtime for an OIDC token with the configured audience.
func (s *OIDCTokenSource) githubIDToken(ctx context.Context) (string, error) {
	u, err := url.Parse(s.RequestURL)
	if err != nil || s.RequestURL == "" || s.RequestToken == "" {
		return "", errors.New("no GitHub Actions OIDC token available: run in a GitHub Actions job with `permissions: id-token: write`")
	}
	aud := s.Audience
	if aud == "" {
		aud = DefaultOIDCAudience
	}
	q := u.Query()
	q.Set("audience", aud)
	u.RawQuery = q.Encode()
	req, err := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "bearer "+s.RequestToken)
	req.Header.Set("Accept", "application/json")
	res, err := s.client().Do(req)
	if err != nil {
		return "", fmt.Errorf("requesting a GitHub Actions OIDC token: %w", err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("requesting a GitHub Actions OIDC token: HTTP %d", res.StatusCode)
	}
	var r struct {
		Value string `json:"value"`
	}
	if err := json.Unmarshal(raw, &r); err != nil || r.Value == "" {
		return "", errors.New("requesting a GitHub Actions OIDC token: no token in the answer")
	}
	return r.Value, nil
}

// exchange trades the OIDC token at the portal (RFC 8693). Errors carry the portal's RFC 6749 error, never a token.
func (s *OIDCTokenSource) exchange(ctx context.Context, idToken string) (string, time.Duration, error) {
	form := url.Values{
		"grant_type":         {TokenExchangeGrant},
		"subject_token":      {idToken},
		"subject_token_type": {JWTTokenType},
		"org":                {s.Org},
	}
	req, err := http.NewRequestWithContext(ctx, "POST", strings.TrimRight(s.Portal, "/")+"/api/v1/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	if s.UserAgent != "" {
		req.Header.Set("User-Agent", s.UserAgent)
	}
	res, err := s.client().Do(req)
	if err != nil {
		return "", 0, fmt.Errorf("agent-zap token exchange: %w", err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	var r struct {
		AccessToken      string `json:"access_token"`
		ExpiresIn        int    `json:"expires_in"`
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	_ = json.Unmarshal(raw, &r)
	if res.StatusCode != http.StatusOK || r.AccessToken == "" {
		msg := r.Error
		if r.ErrorDescription != "" {
			msg += ": " + r.ErrorDescription
		}
		if msg == "" {
			msg = fmt.Sprintf("HTTP %d", res.StatusCode)
		}
		return "", 0, fmt.Errorf("agent-zap token exchange for organisation %q refused: %s", s.Org, msg)
	}
	ttl := time.Duration(r.ExpiresIn) * time.Second
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	return r.AccessToken, ttl, nil
}
