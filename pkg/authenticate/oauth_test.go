package authenticate

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/frinknet/caddy-authenticate/pkg/oauthstate"
)

var testKey = []byte("0123456789abcdef0123456789abcdef")

type testReplacer map[string]any

func (r testReplacer) Set(key string, value any) { r[key] = value }

func b64url(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func es256Token(t *testing.T, iss, aud, sub, email string, verified bool) (string, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	header := b64url([]byte(`{"alg":"ES256","kid":"k1"}`))
	claims := b64url([]byte(fmt.Sprintf(`{"iss":%q,"aud":%q,"exp":9999999999,"sub":%q,"email":%q,"email_verified":%t}`, iss, aud, sub, email, verified)))
	signing := header + "." + claims
	digest := sha256.Sum256([]byte(signing))
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return signing + "." + b64url(sig), key
}

func jwksServer(t *testing.T, key *ecdsa.PrivateKey) *httptest.Server {
	t.Helper()
	set := map[string]any{"keys": []map[string]any{{"kty": "EC", "kid": "k1", "crv": "P-256", "x": b64url(key.PublicKey.X.Bytes()), "y": b64url(key.PublicKey.Y.Bytes())}}}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(set)
	}))
}

func oauthTestInstance() *Authenticate {
	a := testInstance()
	a.keys = [][]byte{testKey}
	a.httpClient = &http.Client{Timeout: 2 * time.Second}
	return a
}

func TestProviderLoginSetsStateCookie(t *testing.T) {
	a := oauthTestInstance()
	a.Providers["test"] = &ProviderConfig{
		AuthorizeURL: "https://idp.example/authorize",
		TokenURL:     "https://idp.example/token",
		UserinfoURL:  "https://idp.example/userinfo",
		ClientID:     "client",
		Scopes:       []string{"openid", "email"},
	}

	r := httptest.NewRequest(http.MethodGet, "/auth/login?provider=test&return_to=/private", nil)
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if w.Code != http.StatusFound {
		t.Fatalf("code = %d, want 302", w.Code)
	}
	loc, err := url.Parse(w.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse location: %v", err)
	}
	q := loc.Query()
	if q.Get("code_challenge_method") != "S256" || q.Get("code_challenge") == "" {
		t.Fatalf("missing PKCE challenge: %v", q)
	}
	state, err := oauthstate.Open(testKey, q.Get("state"))
	if err != nil {
		t.Fatalf("open state: %v", err)
	}
	if state.Verifier == "" || state.Nonce == "" {
		t.Fatalf("state missing verifier/nonce: %+v", state)
	}
	if oauthstate.CodeChallenge(state.Verifier) != q.Get("code_challenge") {
		t.Fatal("code_challenge does not match sealed verifier")
	}
}

func TestCallbackExchangesCodeAndRunsApproved(t *testing.T) {
	var gotAuthorization string
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			if r.Method != http.MethodPost {
				t.Errorf("token method = %s", r.Method)
			}
			if err := r.ParseForm(); err != nil {
				t.Errorf("parse form: %v", err)
			}
			if r.Form.Get("code") != "abc" || r.Form.Get("grant_type") != "authorization_code" {
				t.Errorf("token form = %v", r.Form)
			}
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"access_token":"access","token_type":"Bearer"}`)
		case "/userinfo":
			gotAuthorization = r.Header.Get("Authorization")
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"sub":"user-1","email":"user@example.com","email_verified":true}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()

	a := oauthTestInstance()
	a.httpClient = idp.Client()
	a.Providers["test"] = &ProviderConfig{
		AuthorizeURL: idp.URL + "/authorize",
		TokenURL:     idp.URL + "/token",
		UserinfoURL:  idp.URL + "/userinfo",
		ClientID:     "client",
		ClientSecret: "secret",
		RedirectURI:  "http://caddy.example/auth/callback",
	}
	a.approvedHandler = caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "approved")
		return nil
	})

	state, err := oauthstate.Seal(testKey, "test", "/private", time.Minute)
	if err != nil {
		t.Fatalf("seal state: %v", err)
	}
	r := httptest.NewRequest(http.MethodGet, "/auth/callback?code=abc&state="+url.QueryEscape(state), nil)
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if w.Code != http.StatusOK || w.Body.String() != "approved" {
		t.Fatalf("response = %d %q", w.Code, w.Body.String())
	}
	if gotAuthorization != "Bearer access" {
		t.Fatalf("authorization = %q", gotAuthorization)
	}
}

func TestCallbackHandsOffToNextWithoutApprovedHandler(t *testing.T) {
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/token":
			fmt.Fprint(w, `{"access_token":"access"}`)
		case "/userinfo":
			fmt.Fprint(w, `{"sub":"user-1","email":"user@example.com","email_verified":true}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()

	a := oauthTestInstance()
	a.httpClient = idp.Client()
	a.Providers["test"] = &ProviderConfig{TokenURL: idp.URL + "/token", UserinfoURL: idp.URL + "/userinfo"}
	state, err := oauthstate.Seal(testKey, "test", "/private", time.Minute)
	if err != nil {
		t.Fatalf("seal state: %v", err)
	}
	r := httptest.NewRequest(http.MethodGet, "/auth/callback?code=abc&state="+url.QueryEscape(state), nil)
	repl := testReplacer{}
	r = r.WithContext(context.WithValue(r.Context(), caddy.ReplacerCtxKey, repl))
	w := httptest.NewRecorder()
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "next")
		return nil
	})
	if err := a.ServeHTTP(w, r, next); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if w.Code != http.StatusOK || w.Body.String() != "next" {
		t.Fatalf("callback = %d %q, want handoff to next", w.Code, w.Body.String())
	}
	if repl["http.vars.auth.return_to"] != "/private" {
		t.Fatalf("return_to = %v, want /private", repl["http.vars.auth.return_to"])
	}
}

func TestCallbackDeniesInvalidState(t *testing.T) {
	a := oauthTestInstance()
	a.deniedHandler = caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "denied")
		return nil
	})
	r := httptest.NewRequest(http.MethodGet, "/auth/callback?code=abc&state=bad", nil)
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if w.Code != http.StatusOK || w.Body.String() != "denied" {
		t.Fatalf("response = %d %q", w.Code, w.Body.String())
	}
	var cleared bool
	for _, c := range w.Result().Cookies() {
		if c.Name == a.AuthenticateCookie() && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Error("every callback should expire the tmp cookie")
	}
}

func TestCallbackDeniesMissingStateCookie(t *testing.T) {
	a := oauthTestInstance()
	a.Providers["test"] = &ProviderConfig{TokenURL: "https://idp.example/token", UserinfoURL: "https://idp.example/userinfo"}
	a.deniedHandler = caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "denied")
		return nil
	})
	state, _ := oauthstate.SealWithSID(testKey, "test", "/", time.Minute)
	r := httptest.NewRequest(http.MethodGet, "/auth/callback?code=abc&state="+url.QueryEscape(state), nil)
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if !strings.Contains(w.Body.String(), "denied") {
		t.Fatalf("missing state cookie should deny, body = %q", w.Body.String())
	}
}

func TestCallbackAcceptsMatchingStateCookie(t *testing.T) {
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/token":
			fmt.Fprint(w, `{"access_token":"access"}`)
		case "/userinfo":
			fmt.Fprint(w, `{"sub":"user-1","email":"user@example.com","email_verified":true}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()

	a := oauthTestInstance()
	a.httpClient = idp.Client()
	a.Providers["test"] = &ProviderConfig{TokenURL: idp.URL + "/token", UserinfoURL: idp.URL + "/userinfo"}
	a.approvedHandler = caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "approved")
		return nil
	})
	state, _ := oauthstate.SealWithSID(testKey, "test", "/", time.Minute)
	st, _ := oauthstate.Open(testKey, state)
	r := httptest.NewRequest(http.MethodGet, "/auth/callback?code=abc&state="+url.QueryEscape(state), nil)
	r.AddCookie(&http.Cookie{Name: a.AuthenticateCookie(), Value: st.SID})
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if w.Body.String() != "approved" {
		t.Fatalf("body = %q, want approved", w.Body.String())
	}
	var cleared bool
	for _, c := range w.Result().Cookies() {
		if c.Name == a.AuthenticateCookie() && c.MaxAge < 0 {
			cleared = true
		}
	}
	if !cleared {
		t.Error("callback success should expire the tmp cookie")
	}
}

func TestCallbackDeniesUnverifiedEmail(t *testing.T) {
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/token":
			fmt.Fprint(w, `{"access_token":"access"}`)
		case "/userinfo":
			fmt.Fprint(w, `{"sub":"user-1","email":"user@example.com","email_verified":false}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()

	a := oauthTestInstance()
	a.httpClient = idp.Client()
	a.Providers["test"] = &ProviderConfig{TokenURL: idp.URL + "/token", UserinfoURL: idp.URL + "/userinfo"}
	a.deniedHandler = caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "denied")
		return nil
	})
	state, _ := oauthstate.Seal(testKey, "test", "/", time.Minute)
	r := httptest.NewRequest(http.MethodGet, "/auth/callback?code=abc&state="+url.QueryEscape(state), nil)
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if !strings.Contains(w.Body.String(), "denied") {
		t.Fatalf("body = %q", w.Body.String())
	}
}

func TestCallbackDeniesMissingEmailVerified(t *testing.T) {
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/token":
			fmt.Fprint(w, `{"access_token":"access"}`)
		case "/userinfo":
			fmt.Fprint(w, `{"sub":"user-1","email":"user@example.com"}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()

	a := oauthTestInstance()
	a.httpClient = idp.Client()
	a.Providers["test"] = &ProviderConfig{TokenURL: idp.URL + "/token", UserinfoURL: idp.URL + "/userinfo"}
	a.deniedHandler = caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "denied")
		return nil
	})
	state, _ := oauthstate.Seal(testKey, "test", "/", time.Minute)
	r := httptest.NewRequest(http.MethodGet, "/auth/callback?code=abc&state="+url.QueryEscape(state), nil)
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if !strings.Contains(w.Body.String(), "denied") {
		t.Fatalf("missing email_verified should deny, body = %q", w.Body.String())
	}
}

func TestGISCallbackVerifiesIDTokenAndHandsOff(t *testing.T) {
	token, key := es256Token(t, "https://idp", "client", "user-1", "user@example.com", true)
	jwks := jwksServer(t, key)
	defer jwks.Close()

	a := oauthTestInstance()
	a.httpClient = jwks.Client()
	a.Providers["google"] = &ProviderConfig{
		UseGISPopup: true,
		Issuer:      "https://idp",
		ClientID:    "client",
		JWKSURL:     jwks.URL,
	}

	form := url.Values{"id_token": {token}, "g_csrf_token": {"csrf"}}
	r := httptest.NewRequest(http.MethodPost, "/auth/callback?provider=google&return_to=/private", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: "g_csrf_token", Value: "csrf"})
	repl := testReplacer{}
	r = r.WithContext(context.WithValue(r.Context(), caddy.ReplacerCtxKey, repl))
	w := httptest.NewRecorder()
	next := caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "next")
		return nil
	})
	if err := a.ServeHTTP(w, r, next); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if w.Code != http.StatusOK || w.Body.String() != "next" {
		t.Fatalf("gis callback = %d %q, want handoff to next", w.Code, w.Body.String())
	}
	if repl["http.vars.auth.return_to"] != "/private" {
		t.Fatalf("return_to = %v, want /private", repl["http.vars.auth.return_to"])
	}
}

func TestGISCallbackDeniesMissingCSRF(t *testing.T) {
	a := oauthTestInstance()
	a.Providers["google"] = &ProviderConfig{UseGISPopup: true}
	a.deniedHandler = caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "denied")
		return nil
	})
	form := url.Values{"id_token": {"token"}}
	r := httptest.NewRequest(http.MethodPost, "/auth/callback?provider=google", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if !strings.Contains(w.Body.String(), "denied") {
		t.Fatalf("missing CSRF should deny, body = %q", w.Body.String())
	}
}

func TestGISCallbackDeniesInvalidIDToken(t *testing.T) {
	a := oauthTestInstance()
	a.Providers["google"] = &ProviderConfig{UseGISPopup: true, JWKSURL: "https://idp/jwks"}
	a.deniedHandler = caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "denied")
		return nil
	})
	form := url.Values{"id_token": {"bad"}, "g_csrf_token": {"csrf"}}
	r := httptest.NewRequest(http.MethodPost, "/auth/callback?provider=google", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: "g_csrf_token", Value: "csrf"})
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if !strings.Contains(w.Body.String(), "denied") {
		t.Fatalf("invalid id_token should deny, body = %q", w.Body.String())
	}
}

func TestCallbackDeniesStateCookieMismatch(t *testing.T) {
	a := oauthTestInstance()
	a.Providers["test"] = &ProviderConfig{TokenURL: "https://idp.example/token", UserinfoURL: "https://idp.example/userinfo"}
	a.deniedHandler = caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "denied")
		return nil
	})
	state, _ := oauthstate.SealWithSID(testKey, "test", "/", time.Minute)
	r := httptest.NewRequest(http.MethodGet, "/auth/callback?code=abc&state="+url.QueryEscape(state), nil)
	r.AddCookie(&http.Cookie{Name: a.AuthenticateCookie(), Value: "wrong"})
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if !strings.Contains(w.Body.String(), "denied") {
		t.Fatalf("state cookie mismatch should deny, body = %q", w.Body.String())
	}
}

func TestCallbackDeniesExpiredState(t *testing.T) {
	a := oauthTestInstance()
	a.Providers["test"] = &ProviderConfig{TokenURL: "https://idp.example/token", UserinfoURL: "https://idp.example/userinfo"}
	a.deniedHandler = caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "denied")
		return nil
	})
	state, _ := oauthstate.Seal(testKey, "test", "/", -time.Minute)
	r := httptest.NewRequest(http.MethodGet, "/auth/callback?code=abc&state="+url.QueryEscape(state), nil)
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if !strings.Contains(w.Body.String(), "denied") {
		t.Fatalf("expired state should deny, body = %q", w.Body.String())
	}
}

func TestCallbackDeniesTokenExchangeFailure(t *testing.T) {
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "nope", http.StatusBadRequest)
	}))
	defer idp.Close()
	a := oauthTestInstance()
	a.httpClient = idp.Client()
	a.Providers["test"] = &ProviderConfig{TokenURL: idp.URL + "/token", UserinfoURL: idp.URL + "/userinfo"}
	a.deniedHandler = caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "denied")
		return nil
	})
	state, _ := oauthstate.Seal(testKey, "test", "/", time.Minute)
	r := httptest.NewRequest(http.MethodGet, "/auth/callback?code=abc&state="+url.QueryEscape(state), nil)
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if !strings.Contains(w.Body.String(), "denied") {
		t.Fatalf("token exchange failure should deny, body = %q", w.Body.String())
	}
}

func TestCallbackDeniesUserinfoFailure(t *testing.T) {
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			fmt.Fprint(w, `{"access_token":"access"}`)
		default:
			http.Error(w, "nope", http.StatusInternalServerError)
		}
	}))
	defer idp.Close()
	a := oauthTestInstance()
	a.httpClient = idp.Client()
	a.Providers["test"] = &ProviderConfig{TokenURL: idp.URL + "/token", UserinfoURL: idp.URL + "/userinfo"}
	a.deniedHandler = caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "denied")
		return nil
	})
	state, _ := oauthstate.Seal(testKey, "test", "/", time.Minute)
	r := httptest.NewRequest(http.MethodGet, "/auth/callback?code=abc&state="+url.QueryEscape(state), nil)
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if !strings.Contains(w.Body.String(), "denied") {
		t.Fatalf("userinfo failure should deny, body = %q", w.Body.String())
	}
}

func TestCallbackDeniesInvalidIDToken(t *testing.T) {
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			fmt.Fprint(w, `{"access_token":"access","id_token":"bad"}`)
		default:
			fmt.Fprint(w, `{"sub":"user-1","email":"user@example.com","email_verified":true}`)
		}
	}))
	defer idp.Close()
	a := oauthTestInstance()
	a.httpClient = idp.Client()
	a.Providers["test"] = &ProviderConfig{TokenURL: idp.URL + "/token", UserinfoURL: idp.URL + "/userinfo", JWKSURL: "https://idp/jwks"}
	a.deniedHandler = caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "denied")
		return nil
	})
	state, _ := oauthstate.Seal(testKey, "test", "/", time.Minute)
	r := httptest.NewRequest(http.MethodGet, "/auth/callback?code=abc&state="+url.QueryEscape(state), nil)
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if !strings.Contains(w.Body.String(), "denied") {
		t.Fatalf("invalid id_token should deny, body = %q", w.Body.String())
	}
}

func TestCallbackDeniesMissingClaim(t *testing.T) {
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/token":
			fmt.Fprint(w, `{"access_token":"access"}`)
		default:
			fmt.Fprint(w, `{"sub":"user-1","email":"user@other.example","email_verified":true}`)
		}
	}))
	defer idp.Close()
	a := oauthTestInstance()
	a.httpClient = idp.Client()
	a.Providers["test"] = &ProviderConfig{TokenURL: idp.URL + "/token", UserinfoURL: idp.URL + "/userinfo", Claims: map[string][]string{"email_domain": {"example.com"}}}
	a.deniedHandler = caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "denied")
		return nil
	})
	state, _ := oauthstate.Seal(testKey, "test", "/", time.Minute)
	r := httptest.NewRequest(http.MethodGet, "/auth/callback?code=abc&state="+url.QueryEscape(state), nil)
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if !strings.Contains(w.Body.String(), "denied") {
		t.Fatalf("missing claim should deny, body = %q", w.Body.String())
	}
}

func TestGISCallbackDeniesCSRFMismatch(t *testing.T) {
	a := oauthTestInstance()
	a.Providers["google"] = &ProviderConfig{UseGISPopup: true}
	a.deniedHandler = caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "denied")
		return nil
	})
	form := url.Values{"id_token": {"token"}, "g_csrf_token": {"wrong"}}
	r := httptest.NewRequest(http.MethodPost, "/auth/callback?provider=google", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: "g_csrf_token", Value: "csrf"})
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if !strings.Contains(w.Body.String(), "denied") {
		t.Fatalf("CSRF mismatch should deny, body = %q", w.Body.String())
	}
}

func TestGISCallbackDeniesMissingIDToken(t *testing.T) {
	a := oauthTestInstance()
	a.Providers["google"] = &ProviderConfig{UseGISPopup: true}
	a.deniedHandler = caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "denied")
		return nil
	})
	form := url.Values{"g_csrf_token": {"csrf"}}
	r := httptest.NewRequest(http.MethodPost, "/auth/callback?provider=google", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: "g_csrf_token", Value: "csrf"})
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if !strings.Contains(w.Body.String(), "denied") {
		t.Fatalf("missing id_token should deny, body = %q", w.Body.String())
	}
}

func TestGISCallbackDeniesUnverifiedEmail(t *testing.T) {
	token, key := es256Token(t, "https://idp", "client", "user-1", "user@example.com", false)
	jwks := jwksServer(t, key)
	defer jwks.Close()
	a := oauthTestInstance()
	a.httpClient = jwks.Client()
	a.Providers["google"] = &ProviderConfig{UseGISPopup: true, Issuer: "https://idp", ClientID: "client", JWKSURL: jwks.URL}
	a.deniedHandler = caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "denied")
		return nil
	})
	form := url.Values{"id_token": {token}, "g_csrf_token": {"csrf"}}
	r := httptest.NewRequest(http.MethodPost, "/auth/callback?provider=google", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: "g_csrf_token", Value: "csrf"})
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if !strings.Contains(w.Body.String(), "denied") {
		t.Fatalf("unverified email should deny, body = %q", w.Body.String())
	}
}

func TestGISCallbackDeniesMissingClaim(t *testing.T) {
	token, key := es256Token(t, "https://idp", "client", "user-1", "user@other.example", true)
	jwks := jwksServer(t, key)
	defer jwks.Close()
	a := oauthTestInstance()
	a.httpClient = jwks.Client()
	a.Providers["google"] = &ProviderConfig{UseGISPopup: true, Issuer: "https://idp", ClientID: "client", JWKSURL: jwks.URL, Claims: map[string][]string{"email_domain": {"example.com"}}}
	a.deniedHandler = caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "denied")
		return nil
	})
	form := url.Values{"id_token": {token}, "g_csrf_token": {"csrf"}}
	r := httptest.NewRequest(http.MethodPost, "/auth/callback?provider=google", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: "g_csrf_token", Value: "csrf"})
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if !strings.Contains(w.Body.String(), "denied") {
		t.Fatalf("missing claim should deny, body = %q", w.Body.String())
	}
}

func TestGISCallbackDeniesJWKSFailure(t *testing.T) {
	token, _ := es256Token(t, "https://idp", "client", "user-1", "user@example.com", true)
	a := oauthTestInstance()
	a.Providers["google"] = &ProviderConfig{UseGISPopup: true, Issuer: "https://idp", ClientID: "client", JWKSURL: "http://127.0.0.1:1/jwks"}
	a.deniedHandler = caddyhttp.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) error {
		fmt.Fprint(w, "denied")
		return nil
	})
	form := url.Values{"id_token": {token}, "g_csrf_token": {"csrf"}}
	r := httptest.NewRequest(http.MethodPost, "/auth/callback?provider=google", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: "g_csrf_token", Value: "csrf"})
	w := httptest.NewRecorder()
	if err := a.ServeHTTP(w, r, nil); err != nil {
		t.Fatalf("serve: %v", err)
	}
	if !strings.Contains(w.Body.String(), "denied") {
		t.Fatalf("JWKS failure should deny, body = %q", w.Body.String())
	}
}
