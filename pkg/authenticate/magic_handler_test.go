package authenticate

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/frinknet/caddy-authenticate/pkg/magic"
)

func TestMagicStartAndVerifyHandsOff(t *testing.T) {
	spool := t.TempDir()
	a := testInstance()
	a.keys = [][]byte{testKey}
	a.Email = magic.Config{Enabled: true, From: "noreply@example.com", SpoolDir: spool, TTL: time.Minute}

	form := url.Values{"email": {"user@example.com"}, "return_to": {"/private"}}
	r := httptest.NewRequest(http.MethodPost, "/auth/magic/start", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("start: %v", err)
	}
	if w.Code != http.StatusOK {
		t.Fatalf("start code = %d", w.Code)
	}

	entries, err := os.ReadDir(spool)
	if err != nil || len(entries) != 1 {
		t.Fatalf("spool files = %v, err = %v", entries, err)
	}
	body, err := os.ReadFile(spool + "/" + entries[0].Name())
	if err != nil {
		t.Fatalf("read spool: %v", err)
	}
	token := magicTokenFromBody(string(body))
	if token == "" {
		t.Fatalf("no token in spool body: %s", body)
	}

	repl := testReplacer{}
	r = httptest.NewRequest(http.MethodGet, "/auth/magic/verify?token="+url.QueryEscape(token), nil)
	r = r.WithContext(context.WithValue(r.Context(), caddy.ReplacerCtxKey, repl))
	w = httptest.NewRecorder()
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "next")
		return nil
	})
	if err := a.ServeHTTP(w, r, next); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if w.Code != http.StatusOK || w.Body.String() != "next" {
		t.Fatalf("verify = %d %q, want handoff", w.Code, w.Body.String())
	}
	if repl["http.vars.auth.return_to"] != "/private" {
		t.Fatalf("return_to = %v", repl["http.vars.auth.return_to"])
	}
}

func TestMagicVerifyDeniesInvalidToken(t *testing.T) {
	a := testInstance()
	a.keys = [][]byte{testKey}
	a.Email = magic.Config{Enabled: true}
	a.deniedHandler = caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "denied")
		return nil
	})
	r := httptest.NewRequest(http.MethodGet, "/auth/magic/verify?token=bad", nil)
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if !strings.Contains(w.Body.String(), "denied") {
		t.Fatalf("invalid token should deny, body = %q", w.Body.String())
	}
}

func TestMagicVerifyDeniesDisabled(t *testing.T) {
	a := testInstance()
	a.deniedHandler = caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "denied")
		return nil
	})
	r := httptest.NewRequest(http.MethodGet, "/auth/magic/verify?token=bad", nil)
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if !strings.Contains(w.Body.String(), "denied") {
		t.Fatalf("disabled magic should deny, body = %q", w.Body.String())
	}
}

func magicTokenFromBody(body string) string {
	const marker = "token="
	i := strings.Index(body, marker)
	if i == -1 {
		return ""
	}
	rest := body[i+len(marker):]
	if j := strings.IndexAny(rest, "\"&<"); j != -1 {
		rest = rest[:j]
	}
	return rest
}
