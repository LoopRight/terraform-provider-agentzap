package client

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// a stand-in for the Actions runtime's token service and the portal: the OIDC token, the exchange and an admin call
func oidcStubs(t *testing.T, exchangeStatus int) (actions, portal *httptest.Server, idRequests, exchanges, calls *int32) {
	t.Helper()
	idRequests, exchanges, calls = new(int32), new(int32), new(int32)
	actions = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(idRequests, 1)
		if r.Header.Get("Authorization") != "bearer runtime-request-token" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Query().Get("api-version") != "2.0" || r.URL.Query().Get("audience") != "https://agentzap.io" {
			t.Errorf("OIDC token request: %s", r.URL.RawQuery)
		}
		_, _ = w.Write([]byte(`{"value":"header.claims.signature"}`))
	}))
	portal = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/token":
			n := atomic.AddInt32(exchanges, 1)
			_ = r.ParseForm()
			if r.Form.Get("grant_type") != TokenExchangeGrant || r.Form.Get("subject_token_type") != JWTTokenType ||
				r.Form.Get("subject_token") != "header.claims.signature" || r.Form.Get("org") != "acme" {
				t.Errorf("exchange form: %v", r.Form)
			}
			w.Header().Set("Content-Type", "application/json")
			if exchangeStatus != http.StatusOK {
				w.WriteHeader(exchangeStatus)
				_, _ = w.Write([]byte(`{"error":"invalid_grant","error_description":"no trusted identity of acme matches this token"}`))
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"azs_` + strings.Repeat("x", 30) + string(rune('0'+n)) + `","issued_token_type":"urn:ietf:params:oauth:token-type:access_token","token_type":"Bearer","expires_in":900}`))
		case "/api/v1/admin/org":
			atomic.AddInt32(calls, 1)
			if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer azs_") {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"missing bearer token"}`))
				return
			}
			_, _ = w.Write([]byte(`{"slug":"acme","name":"Acme","domain":"acme.agentzap.io","mucDomain":"muc.acme.agentzap.io","orgPub":null,"orgKeyFingerprint":null}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(func() { actions.Close(); portal.Close() })
	return
}

func TestOIDCTokenSourceExchangesAndRefreshesBeforeExpiry(t *testing.T) {
	actions, portal, idRequests, exchanges, calls := oidcStubs(t, http.StatusOK)
	now := time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)
	src := &OIDCTokenSource{Portal: portal.URL, Org: "acme", RequestURL: actions.URL + "/token?api-version=2.0", RequestToken: "runtime-request-token", Now: func() time.Time { return now }}
	c := NewWithTokens(portal.URL, "acme", src)
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		if _, err := c.Org_(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if *exchanges != 1 || *idRequests != 1 || *calls != 3 {
		t.Fatalf("one exchange for three calls, got exchanges=%d id=%d calls=%d", *exchanges, *idRequests, *calls)
	}
	// 12 minutes on: still valid; 14 minutes on: inside the 2-minute refresh window, exchanged again
	now = now.Add(12 * time.Minute)
	first, _ := src.Token(ctx)
	now = now.Add(2 * time.Minute)
	second, err := src.Token(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if *exchanges != 2 || first == second {
		t.Fatalf("expected a fresh token before expiry: exchanges=%d", *exchanges)
	}
}

func TestOIDCTokenSourceReportsTheRefusalWithoutTheToken(t *testing.T) {
	actions, portal, _, _, _ := oidcStubs(t, http.StatusBadRequest)
	src := &OIDCTokenSource{Portal: portal.URL, Org: "acme", RequestURL: actions.URL + "/token?api-version=2.0", RequestToken: "runtime-request-token"}
	_, err := NewWithTokens(portal.URL, "acme", src).Org_(context.Background())
	if err == nil || !strings.Contains(err.Error(), "invalid_grant: no trusted identity of acme matches") {
		t.Fatalf("got %v", err)
	}
	if strings.Contains(err.Error(), "header.claims.signature") || strings.Contains(err.Error(), "runtime-request-token") {
		t.Fatalf("the error leaks a token: %v", err)
	}
}

func TestOIDCTokenSourceNeedsTheActionsRuntime(t *testing.T) {
	_, err := (&OIDCTokenSource{Portal: "http://127.0.0.1:1", Org: "acme"}).Token(context.Background())
	if err == nil || !strings.Contains(err.Error(), "id-token: write") {
		t.Fatalf("got %v", err)
	}
}

func TestClientRetriesOnceWithAFreshTokenAfter401(t *testing.T) {
	var exchanges, calls int32
	portal := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/token" {
			n := atomic.AddInt32(&exchanges, 1)
			_, _ = w.Write([]byte(`{"access_token":"azs_tok` + string(rune('0'+n)) + `","expires_in":900}`))
			return
		}
		atomic.AddInt32(&calls, 1)
		// the first access token was revoked server-side (its identity removed and added again)
		if r.Header.Get("Authorization") == "Bearer azs_tok1" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"invalid or expired access token"}`))
			return
		}
		_, _ = w.Write([]byte(`{"slug":"acme"}`))
	}))
	defer portal.Close()
	actions := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{"value":"jwt"}`)) }))
	defer actions.Close()
	src := &OIDCTokenSource{Portal: portal.URL, Org: "acme", RequestURL: actions.URL, RequestToken: "rt"}
	if _, err := NewWithTokens(portal.URL, "acme", src).Org_(context.Background()); err != nil {
		t.Fatal(err)
	}
	if exchanges != 2 || calls != 2 {
		t.Fatalf("exchanges=%d calls=%d", exchanges, calls)
	}
	// a static API token is not retried
	calls = 0
	_, err := New(portal.URL, "acme", "azs_tok1").Org_(context.Background())
	if err == nil || calls != 1 {
		t.Fatalf("err=%v calls=%d", err, calls)
	}
}
