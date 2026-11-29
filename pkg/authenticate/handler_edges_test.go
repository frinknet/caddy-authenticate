package authenticate

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/frinknet/caddy-authenticate/pkg/magic"
)

func TestLoginUnknownAndGISProviders(t *testing.T) {
	a := testInstance()
	for _, target := range []string{"/auth/login?provider=nope", "/auth/login?provider=google"} {
		if target == "/auth/login?provider=google" {
			a.Providers["google"] = &ProviderConfig{UseGISPopup: true}
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest(http.MethodGet, target, nil)
		if err := a.ServeHTTP(w, r, nil); err != nil {
			t.Fatalf("serve %s: %v", target, err)
		}
		if w.Code != http.StatusBadRequest {
			t.Fatalf("%s code = %d, want 400", target, w.Code)
		}
	}
}

func TestMagicStartMethodAndInvalidEmail(t *testing.T) {
	a := testInstance()
	a.keys = [][]byte{testKey}
	a.Email = magic.Config{Enabled: true}
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/auth/magic/start", nil), nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("method code = %d", w.Code)
	}
	form := url.Values{"email": {"bad\x00"}}
	r := httptest.NewRequest(http.MethodPost, "/auth/magic/start", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w = httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if w.Code != http.StatusBadRequest {
		t.Fatalf("invalid email code = %d", w.Code)
	}
}

func TestMagicStartDeliveryFailure(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "not-a-dir")
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	a := testInstance()
	a.keys = [][]byte{testKey}
	a.Email = magic.Config{Enabled: true, From: "noreply@example.com", SpoolDir: f.Name(), TTL: time.Minute}
	form := url.Values{"email": {"user@example.com"}}
	r := httptest.NewRequest(http.MethodPost, "/auth/magic/start", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err == nil {
		t.Fatal("expected delivery error")
	}
}

func TestMagicStartUsesTemplate(t *testing.T) {
	dir := t.TempDir()
	tpl := filepath.Join(dir, "tpl.html")
	os.WriteFile(tpl, []byte("link={{.Link}} ttl={{.TTL}} host={{.Host}}"), 0o600)
	a := testInstance()
	a.keys = [][]byte{testKey}
	a.Email = magic.Config{Enabled: true, From: "noreply@example.com", SpoolDir: filepath.Join(dir, "spool"), TTL: time.Minute, TemplatePath: tpl}
	form := url.Values{"email": {"user@example.com"}}
	r := httptest.NewRequest(http.MethodPost, "/auth/magic/start", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	entries, _ := os.ReadDir(a.Email.SpoolDir)
	if len(entries) != 1 {
		t.Fatalf("spool entries = %d", len(entries))
	}
	body, _ := os.ReadFile(filepath.Join(a.Email.SpoolDir, entries[0].Name()))
	if !strings.Contains(string(body), "link=") || !strings.Contains(string(body), "host=") {
		t.Fatalf("template not used: %s", body)
	}
}

func TestDeniedWithoutHandlerPassesThrough(t *testing.T) {
	a := testInstance()
	w := httptest.NewRecorder()
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "next")
		return nil
	})
	if err := a.handleDenied(w, httptest.NewRequest(http.MethodGet, "/", nil), next, nil, "x"); err != nil {
		t.Fatalf("denied: %v", err)
	}
	if w.Body.String() != "next" {
		t.Fatalf("body = %q", w.Body.String())
	}
}
