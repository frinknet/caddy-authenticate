package oauthstate

import (
	"testing"
	"time"
)

func TestSealOpenRoundTrip(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	token, err := Seal(key, "github", "/private", time.Minute)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}

	state, err := Open(key, token)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if state.Provider != "github" || state.ReturnTo != "/private" {
		t.Fatalf("state = %+v", state)
	}
	if state.ExpiresAt.Before(time.Now()) {
		t.Fatalf("state already expired: %v", state.ExpiresAt)
	}
}

func TestOpenRejectsTamperedToken(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	token, err := Seal(key, "github", "/private", time.Minute)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if _, err := Open(key, token+"x"); err == nil {
		t.Fatal("expected tampered token to fail")
	}
}

func TestOpenRejectsExpiredToken(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	token, err := Seal(key, "github", "/private", -time.Minute)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if _, err := Open(key, token); err == nil {
		t.Fatal("expected expired token to fail")
	}
}

func TestSealPKCERoundTrip(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	token, err := SealPKCE(key, "google", "/private", time.Minute)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	state, err := Open(key, token)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if state.SID == "" || state.Verifier == "" || state.Nonce == "" {
		t.Fatalf("missing PKCE fields: %+v", state)
	}
	if CodeChallenge(state.Verifier) == "" {
		t.Fatal("empty code challenge")
	}
}

func TestSealWithSIDRoundTrip(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	token, err := SealWithSID(key, "test", "/", time.Minute)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	state, err := Open(key, token)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if state.SID == "" {
		t.Fatal("missing sid")
	}
}

func TestSealRejectsControlChars(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	if _, err := Seal(key, "bad\nprovider", "/", time.Minute); err == nil {
		t.Fatal("expected control character rejection")
	}
}

func TestOpenErrors(t *testing.T) {
	if _, err := Open([]byte("short"), "x"); err == nil {
		t.Fatal("expected short key error")
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	if _, err := Open(key, "!!!"); err == nil {
		t.Fatal("expected base64 error")
	}
	if _, err := Open(key, "a"); err == nil {
		t.Fatal("expected malformed state error")
	}
}
