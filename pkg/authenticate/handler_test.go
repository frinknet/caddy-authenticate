package authenticate

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func testInstance() *Authenticate {
	return &Authenticate{
		BasePath:       "/auth",
		CookieName:     "caddy_auth",
		DeniedRedirect: "/",
		Claims:         map[string][]string{},
		Providers:      map[string]*ProviderConfig{},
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

func TestServeHTTPRedirectsWhenNoSession(t *testing.T) {
	a := testInstance()
	r := httptest.NewRequest(http.MethodGet, "/private", nil)
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if w.Code != http.StatusFound {
		t.Fatalf("code = %d, want 302", w.Code)
	}
	loc := w.Header().Get("Location")
	if loc != "/auth/login?return_to=%2Fprivate" {
		t.Errorf("location = %q", loc)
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
