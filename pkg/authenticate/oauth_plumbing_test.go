package authenticate

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestResolveRequiresConfiguration(t *testing.T) {
	p := &ProviderConfig{}
	if _, err := p.resolve(context.Background(), nil); err == nil {
		t.Fatal("expected resolve error")
	}
	if _, err := p.resolveForVerify(context.Background(), nil); err == nil {
		t.Fatal("expected resolveForVerify error")
	}
}

func TestResolveDiscoveryFailures(t *testing.T) {
	for _, handler := range []http.HandlerFunc{
		func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "no", http.StatusInternalServerError) },
		func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte("not json")) },
		func(w http.ResponseWriter, _ *http.Request) { w.Write([]byte(`{"issuer":"x"}`)) },
	} {
		srv := httptest.NewServer(handler)
		p := &ProviderConfig{Issuer: srv.URL}
		if _, err := p.resolve(context.Background(), srv.Client()); err == nil {
			t.Errorf("expected resolve error for %v", handler)
		}
		srv.Close()
	}
}

func TestResolveForVerifyRequiresJWKS(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"issuer":"x"}`))
	}))
	defer srv.Close()
	p := &ProviderConfig{Issuer: srv.URL}
	if _, err := p.resolveForVerify(context.Background(), srv.Client()); err == nil {
		t.Fatal("expected missing jwks error")
	}
}

func TestExchangeCodeErrors(t *testing.T) {
	client := &http.Client{}
	if _, err := exchangeCode(context.Background(), client, &ProviderConfig{TokenURL: "://bad"}, "c", "r", ""); err == nil {
		t.Fatal("expected bad URL error")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "no", http.StatusBadRequest)
	}))
	defer srv.Close()
	if _, err := exchangeCode(context.Background(), client, &ProviderConfig{TokenURL: srv.URL}, "c", "r", ""); err == nil {
		t.Fatal("expected status error")
	}
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("not json"))
	}))
	defer srv2.Close()
	if _, err := exchangeCode(context.Background(), client, &ProviderConfig{TokenURL: srv2.URL}, "c", "r", ""); err == nil {
		t.Fatal("expected JSON error")
	}
	srv3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{}`))
	}))
	defer srv3.Close()
	if _, err := exchangeCode(context.Background(), client, &ProviderConfig{TokenURL: srv3.URL}, "c", "r", ""); err == nil {
		t.Fatal("expected missing access token error")
	}
}

func TestFetchUserInfoErrors(t *testing.T) {
	client := &http.Client{}
	if _, err := fetchUserInfo(context.Background(), client, &ProviderConfig{UserinfoURL: "://bad"}, "a"); err == nil {
		t.Fatal("expected bad URL error")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "no", http.StatusInternalServerError)
	}))
	defer srv.Close()
	if _, err := fetchUserInfo(context.Background(), client, &ProviderConfig{UserinfoURL: srv.URL}, "a"); err == nil {
		t.Fatal("expected status error")
	}
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte("not json"))
	}))
	defer srv2.Close()
	if _, err := fetchUserInfo(context.Background(), client, &ProviderConfig{UserinfoURL: srv2.URL}, "a"); err == nil {
		t.Fatal("expected JSON error")
	}
	srv3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Write([]byte(`{"sub":"x"}`))
	}))
	defer srv3.Close()
	if _, err := fetchUserInfo(context.Background(), client, &ProviderConfig{UserinfoURL: srv3.URL}, "a"); err == nil {
		t.Fatal("expected missing email error")
	}
}

func TestIDTokenClaimsErrors(t *testing.T) {
	for _, token := range []string{"bad", "a.b.c", "a.!!!.c"} {
		if _, err := idTokenClaims(token); err == nil {
			t.Errorf("expected claims error for %q", token)
		}
	}
}

func TestEmailVerifiedForms(t *testing.T) {
	for _, v := range []any{true, "true", "1"} {
		if !emailVerified(v) {
			t.Errorf("%v should verify", v)
		}
	}
	for _, v := range []any{false, "false", "0", nil, 1} {
		if emailVerified(v) {
			t.Errorf("%v should not verify", v)
		}
	}
}

func TestVerifyIDTokenRequiresJWKS(t *testing.T) {
	a := oauthTestInstance()
	if err := a.verifyIDToken(context.Background(), &ProviderConfig{}, "a.b.c", ""); err == nil || !strings.Contains(err.Error(), "jwks") {
		t.Fatalf("expected jwks error, got %v", err)
	}
}
