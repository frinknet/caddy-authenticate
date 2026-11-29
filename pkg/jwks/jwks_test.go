package jwks

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func TestVerifyES256(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	kid := "k1"
	jwks := map[string]any{"keys": []map[string]any{{
		"kty": "EC", "kid": kid, "crv": "P-256",
		"x": b64(key.PublicKey.X.Bytes()), "y": b64(key.PublicKey.Y.Bytes()),
	}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jwks)
	}))
	defer srv.Close()

	header := b64([]byte(`{"alg":"ES256","kid":"` + kid + `"}`))
	claims := b64([]byte(`{"iss":"https://idp","aud":"client","exp":9999999999,"nonce":"n"}`))
	signing := header + "." + claims
	digest := sha256.Sum256([]byte(signing))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	idToken := signing + "." + b64(sig)

	v := New(nil, srv.URL, "https://idp", "client")
	if err := v.Verify(context.Background(), idToken, "n"); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestVerifyRejectsWrongAudience(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	jwks := map[string]any{"keys": []map[string]any{{
		"kty": "EC", "kid": "k1", "crv": "P-256",
		"x": b64(key.PublicKey.X.Bytes()), "y": b64(key.PublicKey.Y.Bytes()),
	}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jwks)
	}))
	defer srv.Close()

	header := b64([]byte(`{"alg":"ES256","kid":"k1"}`))
	claims := b64([]byte(`{"iss":"https://idp","aud":"other","exp":9999999999}`))
	signing := header + "." + claims
	digest := sha256.Sum256([]byte(signing))
	sig, _ := ecdsa.SignASN1(rand.Reader, key, digest[:])
	v := New(nil, srv.URL, "https://idp", "client")
	if err := v.Verify(context.Background(), signing+"."+b64(sig), ""); err == nil {
		t.Fatal("expected audience mismatch to fail")
	}
}

func TestVerifyRS256(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate: %v", err)
	}
	set := map[string]any{"keys": []map[string]any{{
		"kty": "RSA", "kid": "r1", "n": b64(key.PublicKey.N.Bytes()), "e": b64([]byte{1, 0, 1}),
	}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(set)
	}))
	defer srv.Close()
	header := b64([]byte(`{"alg":"RS256","kid":"r1"}`))
	claims := b64([]byte(`{"iss":"https://idp","aud":"client","exp":9999999999}`))
	signing := header + "." + claims
	digest := sha256.Sum256([]byte(signing))
	sig, _ := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
	v := New(nil, srv.URL, "https://idp", "client")
	if err := v.Verify(context.Background(), signing+"."+b64(sig), ""); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestVerifyRejectsExpired(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	set := map[string]any{"keys": []map[string]any{{"kty": "EC", "kid": "k1", "crv": "P-256", "x": b64(key.PublicKey.X.Bytes()), "y": b64(key.PublicKey.Y.Bytes())}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(set)
	}))
	defer srv.Close()
	header := b64([]byte(`{"alg":"ES256","kid":"k1"}`))
	claims := b64([]byte(`{"iss":"https://idp","aud":"client","exp":1}`))
	signing := header + "." + claims
	digest := sha256.Sum256([]byte(signing))
	sig, _ := ecdsa.SignASN1(rand.Reader, key, digest[:])
	v := New(nil, srv.URL, "https://idp", "client")
	if err := v.Verify(context.Background(), signing+"."+b64(sig), ""); err == nil {
		t.Fatal("expected expired token to fail")
	}
}

func TestVerifyRejectsMalformed(t *testing.T) {
	v := New(nil, "http://127.0.0.1:1/jwks", "https://idp", "client")
	if err := v.Verify(context.Background(), "not-a-token", ""); err == nil {
		t.Fatal("expected malformed token to fail")
	}
}

func TestVerifyRejectsUnsupportedAlg(t *testing.T) {
	header := b64([]byte(`{"alg":"HS256"}`))
	claims := b64([]byte(`{"iss":"https://idp","aud":"client","exp":9999999999}`))
	v := New(nil, "http://127.0.0.1:1/jwks", "https://idp", "client")
	if err := v.Verify(context.Background(), header+"."+claims+".sig", ""); err == nil {
		t.Fatal("expected unsupported alg error")
	}
}

func TestVerifyRejectsKidMismatch(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	set := map[string]any{"keys": []map[string]any{{"kty": "EC", "kid": "other", "crv": "P-256", "x": b64(key.PublicKey.X.Bytes()), "y": b64(key.PublicKey.Y.Bytes())}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(set)
	}))
	defer srv.Close()
	header := b64([]byte(`{"alg":"ES256","kid":"k1"}`))
	claims := b64([]byte(`{"iss":"https://idp","aud":"client","exp":9999999999}`))
	signing := header + "." + claims
	digest := sha256.Sum256([]byte(signing))
	sig, _ := ecdsa.SignASN1(rand.Reader, key, digest[:])
	v := New(nil, srv.URL, "https://idp", "client")
	if err := v.Verify(context.Background(), signing+"."+b64(sig), ""); err == nil {
		t.Fatal("expected kid mismatch error")
	}
}

func TestVerifyRejectsBadJWKS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("not json"))
	}))
	defer srv.Close()
	v := New(nil, srv.URL, "https://idp", "client")
	if err := v.Verify(context.Background(), "a.b.c", ""); err == nil {
		t.Fatal("expected malformed jwks error")
	}
}

func TestAudienceMatches(t *testing.T) {
	if !audienceMatches("client", "client") || !audienceMatches([]any{"x", "client"}, "client") {
		t.Fatal("expected audience match")
	}
	if audienceMatches("other", "client") || audienceMatches([]any{"x"}, "client") || audienceMatches(nil, "client") {
		t.Fatal("expected audience mismatch")
	}
}
