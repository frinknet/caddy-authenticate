package authenticate

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func testInstance() *Authenticate {
	return &Authenticate{
		BasePath:  "/auth",
		Claims:    map[string][]string{},
		Providers: map[string]*ProviderConfig{},
	}
}

func TestClaimsAllowedGlobal(t *testing.T) {
	a := testInstance()
	a.Claims = map[string][]string{"email_domain": {"example.com"}}
	if !a.claimsAllowed("github", "user@example.com") {
		t.Error("expected allowed for matching domain")
	}
	if a.claimsAllowed("github", "user@evil.com") {
		t.Error("expected denied for non-matching domain")
	}
}

func TestClaimsAllowedPerProvider(t *testing.T) {
	a := testInstance()
	a.Providers["corp"] = &ProviderConfig{Claims: map[string][]string{"email": {"boss@corp.example"}}}
	if !a.claimsAllowed("corp", "boss@corp.example") {
		t.Error("expected allowed for matching provider email")
	}
	if a.claimsAllowed("corp", "other@corp.example") {
		t.Error("expected denied for non-matching provider email")
	}
	// other providers unaffected
	if !a.claimsAllowed("github", "anyone@wherever.test") {
		t.Error("other provider should be allowed")
	}
}

func TestServeHTTPPassesThroughWithoutHandshake(t *testing.T) {
	a := testInstance()
	r := httptest.NewRequest(http.MethodGet, "/private", nil)
	w := httptest.NewRecorder()
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		w.WriteHeader(http.StatusTeapot)
		return nil
	})
	if err := a.ServeHTTP(w, r, next); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if w.Code != http.StatusTeapot {
		t.Fatalf("code = %d, want pass-through to next", w.Code)
	}
}

func TestServeHTTPMagicStartDisabled(t *testing.T) {
	a := testInstance()
	r := httptest.NewRequest(http.MethodPost, "/auth/magic/start", nil)
	w := httptest.NewRecorder()
	err := a.ServeHTTP(w, r, nil)
	if err == nil {
		t.Fatal("expected error when email disabled")
	}
}

func TestLogoutClearsStateAndFallsThrough(t *testing.T) {
	a := testInstance()
	r := httptest.NewRequest(http.MethodGet, "/auth/logout", nil)
	w := httptest.NewRecorder()
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "next")
		return nil
	})
	if err := a.ServeHTTP(w, r, next); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if w.Code != http.StatusOK || w.Body.String() != "next" {
		t.Fatalf("logout = %d %q, want fallthrough to next", w.Code, w.Body.String())
	}
	var cleared bool
	for _, c := range w.Result().Cookies() {
		if c.Name == a.AuthenticateCookie() && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Error("logout should expire the OAuth state cookie")
	}
}
