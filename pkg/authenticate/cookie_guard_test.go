package authenticate

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNoCookieHandling fails if this package reads or writes a session cookie.
// Session sealing, opening, and gating belong to cguard; authenticate only
// performs the handshake and hands off. The single exception is the
// short-lived OAuth2 state cookie (a.AuthenticateCookie()), which is required to
// bind the authorization-code flow to the browser and is not a session cookie.
func TestNoCookieHandling(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read dir: %v", err)
	}
	for _, e := range entries {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		path := filepath.Join(".", name)
		src, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("read %s: %v", path, err)
		}
		body := string(src)
		for _, bad := range []string{
			"http.vars.cookie",
			"readSessionCookie",
			"writeSessionCookie",
		} {
			if strings.Contains(body, bad) {
				t.Errorf("%s contains %q; cookie handling belongs to cguard", path, bad)
			}
		}
		if strings.Contains(body, "http.SetCookie") && !strings.Contains(body, "AuthenticateCookie()") {
			t.Errorf("%s calls http.SetCookie without AuthenticateCookie(); session cookies belong to cguard", path)
		}
	}
}
