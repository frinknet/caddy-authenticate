package magic

import (
	"os"
	"strings"
	"testing"
	"time"
)

var testKey = []byte("0123456789abcdef0123456789abcdef") // 32 bytes

func TestSanitizeRelativeURL(t *testing.T) {
	cases := []struct {
		in, want string
	}{
		{"", "/"},
		{"/dashboard", "/dashboard"},
		{"//evil.com", "/"},
		{`/\\evil.com`, "/"},
		{"/ok\r\nInjected: 1", "/"},
		{"relative", "/"},
	}
	for _, c := range cases {
		if got := SanitizeRelativeURL(c.in); got != c.want {
			t.Errorf("SanitizeRelativeURL(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestSealOpenRoundTrip(t *testing.T) {
	tok, err := SealMagicToken(testKey, "user@example.com", "/next", time.Hour)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	p, err := OpenMagicToken(testKey, tok)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if p.Email != "user@example.com" {
		t.Errorf("email = %q", p.Email)
	}
	if p.ReturnTo != "/next" {
		t.Errorf("returnTo = %q", p.ReturnTo)
	}
	if p.ExpiresAt.Before(time.Now()) {
		t.Errorf("token already expired")
	}
}

func TestSealRejectsBadKey(t *testing.T) {
	if _, err := SealMagicToken([]byte("short"), "a@b.c", "/", time.Hour); err == nil {
		t.Fatal("expected error for short key")
	}
}

func TestSealRejectsControlChars(t *testing.T) {
	if _, err := SealMagicToken(testKey, "a\r\n@b.c", "/", time.Hour); err == nil {
		t.Fatal("expected error for control chars in email")
	}
}

func TestOpenRejectsExpired(t *testing.T) {
	tok, err := SealMagicToken(testKey, "user@example.com", "/", -time.Minute)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if _, err := OpenMagicToken(testKey, tok); err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("expected expired error, got %v", err)
	}
}

func TestOpenRejectsTampered(t *testing.T) {
	tok, _ := SealMagicToken(testKey, "user@example.com", "/", time.Hour)
	if _, err := OpenMagicToken(testKey, tok+"x"); err == nil {
		t.Fatal("expected error for tampered token")
	}
}

func TestHasControlChars(t *testing.T) {
	if !HasControlChars("a\nb") || HasControlChars("ab") {
		t.Fatal("HasControlChars mismatch")
	}
}

func TestDeliverMagicEmailSpool(t *testing.T) {
	dir := t.TempDir()
	cfg := Config{From: "noreply@example.com", SpoolDir: dir}
	if err := DeliverMagicEmail(cfg, "user@example.com", "Subject", "<p>body</p>"); err != nil {
		t.Fatalf("deliver: %v", err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("spool entries = %v, err = %v", entries, err)
	}
	body, err := os.ReadFile(dir + "/" + entries[0].Name())
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !strings.Contains(string(body), "To: user@example.com") || !strings.Contains(string(body), "Subject: Subject") {
		t.Fatalf("spool body missing headers: %s", body)
	}
}

func TestDeliverMagicEmailRejectsHeaderInjection(t *testing.T) {
	cfg := Config{From: "noreply@example.com", SpoolDir: t.TempDir()}
	if err := DeliverMagicEmail(cfg, "user\r\n@example.com", "Subject", "body"); err == nil {
		t.Fatal("expected header injection rejection")
	}
}

func TestOpenMagicTokenErrors(t *testing.T) {
	if _, err := OpenMagicToken([]byte("short"), "x"); err == nil {
		t.Fatal("expected short key error")
	}
	if _, err := OpenMagicToken(testKey, "!!!"); err == nil {
		t.Fatal("expected base64 error")
	}
	if _, err := OpenMagicToken(testKey, "a"); err == nil {
		t.Fatal("expected malformed token error")
	}
}

func TestDeliverMagicEmailSMTPFailure(t *testing.T) {
	cfg := Config{From: "noreply@example.com", SMTPHost: "127.0.0.1:1"}
	if err := DeliverMagicEmail(cfg, "user@example.com", "Subject", "body"); err == nil {
		t.Fatal("expected SMTP failure")
	}
}

func TestDeliverMagicEmailSpoolFailure(t *testing.T) {
	f, _ := os.CreateTemp(t.TempDir(), "file")
	f.Close()
	cfg := Config{From: "noreply@example.com", SpoolDir: f.Name()}
	if err := DeliverMagicEmail(cfg, "user@example.com", "Subject", "body"); err == nil {
		t.Fatal("expected spool failure")
	}
}
