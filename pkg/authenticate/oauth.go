package authenticate

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/frinknet/caddy-authenticate/pkg/jwks"
	"github.com/frinknet/caddy-authenticate/pkg/magic"
	"github.com/frinknet/caddy-authenticate/pkg/oauthstate"
)

const oauthStateTTL = 10 * time.Minute

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	IDToken     string `json:"id_token"`
}

type userInfo struct {
	Subject       string `json:"sub"`
	Email         string `json:"email"`
	EmailVerified any    `json:"email_verified"`
}

func (a *Authenticate) client() *http.Client {
	if a.httpClient != nil {
		return a.httpClient
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func (a *Authenticate) handleProviderLogin(w http.ResponseWriter, r *http.Request, provider, returnTo string) error {
	p, ok := a.Providers[provider]
	if !ok || p == nil {
		http.Error(w, "unknown provider", http.StatusBadRequest)
		return nil
	}
	if p.UseGISPopup {
		http.Error(w, "google identity services uses its own popup flow", http.StatusBadRequest)
		return nil
	}

	resolved, err := p.resolve(r.Context(), a.client())
	if err != nil {
		return caddyhttp.Error(http.StatusInternalServerError, err)
	}

	state, err := oauthstate.SealPKCE(a.primaryKey(), provider, returnTo, oauthStateTTL)
	if err != nil {
		return caddyhttp.Error(http.StatusInternalServerError, err)
	}
	st, err := oauthstate.Open(a.primaryKey(), state)
	if err != nil {
		return caddyhttp.Error(http.StatusInternalServerError, err)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     a.AuthenticateCookie(),
		Value:    st.SID,
		Path:     a.BasePath,
		MaxAge:   int(oauthStateTTL.Seconds()),
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
	})

	authorizeURL, err := url.Parse(resolved.AuthorizeURL)
	if err != nil {
		return caddyhttp.Error(http.StatusInternalServerError, fmt.Errorf("invalid authorize_url: %w", err))
	}
	q := authorizeURL.Query()
	q.Set("response_type", "code")
	q.Set("client_id", resolved.ClientID)
	q.Set("redirect_uri", resolved.redirectURI(r, a.BasePath))
	q.Set("scope", strings.Join(resolved.Scopes, " "))
	q.Set("state", state)
	q.Set("code_challenge", oauthstate.CodeChallenge(st.Verifier))
	q.Set("code_challenge_method", "S256")
	authorizeURL.RawQuery = q.Encode()

	http.Redirect(w, r, authorizeURL.String(), http.StatusFound)
	return nil
}

func (a *Authenticate) handleCallback(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler, repl replacer) error {
	if r.Method == http.MethodPost && strings.TrimSpace(r.FormValue("id_token")) != "" {
		return a.handleGISCallback(w, r, next, repl)
	}

	a.clearTmpCookie(w, r)
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return nil
	}

	stateToken := r.FormValue("state")
	state, err := oauthstate.Open(a.primaryKey(), stateToken)
	if err != nil {
		return a.handleDenied(w, r, next, repl, "invalid_state")
	}

	p, ok := a.Providers[state.Provider]
	if !ok || p == nil {
		return a.handleDenied(w, r, next, repl, "invalid_state")
	}
	resolved, err := p.resolve(r.Context(), a.client())
	if err != nil {
		return a.handleDenied(w, r, next, repl, "provider_config")
	}

	code := strings.TrimSpace(r.FormValue("code"))
	if code == "" {
		return a.handleDenied(w, r, next, repl, "missing_code")
	}

	if state.SID != "" {
		cookie, err := r.Cookie(a.AuthenticateCookie())
		if err != nil || cookie.Value != state.SID {
			return a.handleDenied(w, r, next, repl, "invalid_state")
		}
	}

	token, err := exchangeCode(r.Context(), a.client(), resolved, code, resolved.redirectURI(r, a.BasePath), state.Verifier)
	if err != nil {
		return a.handleDenied(w, r, next, repl, "token_exchange")
	}

	if token.IDToken != "" {
		if err := a.verifyIDToken(r.Context(), resolved, token.IDToken, state.Nonce); err != nil {
			return a.handleDenied(w, r, next, repl, "invalid_id_token")
		}
	}

	info, err := fetchUserInfo(r.Context(), a.client(), resolved, token.AccessToken)
	if err != nil {
		return a.handleDenied(w, r, next, repl, "userinfo")
	}
	if !emailVerified(info.EmailVerified) {
		return a.handleDenied(w, r, next, repl, "email_unverified")
	}
	if !a.claimsAllowed(state.Provider, info.Email) {
		return a.handleDenied(w, r, next, repl, "missing_claim")
	}

	subject := info.Subject
	if subject == "" {
		subject = "mailto:" + info.Email
	}
	if repl != nil {
		repl.Set("http.vars.auth.return_to", state.ReturnTo)
	}
	return a.handleApproved(w, r, next, repl, state.Provider, subject, info.Email, "login")
}

func (a *Authenticate) handleGISCallback(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler, repl replacer) error {
	if r.Method != http.MethodPost {
		return a.handleDenied(w, r, next, repl, "invalid_method")
	}

	providerName := r.URL.Query().Get("provider")
	p, ok := a.Providers[providerName]
	if !ok || p == nil || !p.UseGISPopup {
		return a.handleDenied(w, r, next, repl, "invalid_provider")
	}

	cookie, err := r.Cookie("g_csrf_token")
	if err != nil || cookie.Value == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(r.FormValue("g_csrf_token"))) != 1 {
		return a.handleDenied(w, r, next, repl, "invalid_csrf")
	}

	idToken := strings.TrimSpace(r.FormValue("id_token"))
	if idToken == "" {
		return a.handleDenied(w, r, next, repl, "missing_id_token")
	}

	resolved, err := p.resolveForVerify(r.Context(), a.client())
	if err != nil {
		return a.handleDenied(w, r, next, repl, "provider_config")
	}
	if err := a.verifyIDToken(r.Context(), resolved, idToken, ""); err != nil {
		return a.handleDenied(w, r, next, repl, "invalid_id_token")
	}

	info, err := idTokenClaims(idToken)
	if err != nil {
		return a.handleDenied(w, r, next, repl, "invalid_id_token")
	}
	if !emailVerified(info.EmailVerified) {
		return a.handleDenied(w, r, next, repl, "email_unverified")
	}
	if !a.claimsAllowed(providerName, info.Email) {
		return a.handleDenied(w, r, next, repl, "missing_claim")
	}

	subject := info.Subject
	if subject == "" {
		subject = "mailto:" + info.Email
	}
	if repl != nil {
		repl.Set("http.vars.auth.return_to", magic.SanitizeRelativeURL(r.URL.Query().Get("return_to")))
	}
	return a.handleApproved(w, r, next, repl, providerName, subject, info.Email, "login")
}

func idTokenClaims(idToken string) (*userInfo, error) {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return nil, errors.New("invalid id_token format")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, errors.New("invalid id_token payload")
	}
	var info userInfo
	if err := json.Unmarshal(payload, &info); err != nil {
		return nil, errors.New("invalid id_token claims")
	}
	if strings.TrimSpace(info.Email) == "" || magic.HasControlChars(info.Email) {
		return nil, errors.New("id_token did not return a valid email")
	}
	return &info, nil
}

// clearTmpCookie expires the short-lived OAuth state cookie.
func (a *Authenticate) clearTmpCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     a.AuthenticateCookie(),
		Value:    "",
		Path:     a.BasePath,
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
	})
}

func (p *ProviderConfig) resolve(ctx context.Context, client *http.Client) (*ProviderConfig, error) {
	if p.TokenURL != "" && p.UserinfoURL != "" {
		return p, nil
	}
	resolved, err := p.discover(ctx, client)
	if err != nil {
		return nil, err
	}
	if resolved.AuthorizeURL == "" || resolved.TokenURL == "" || resolved.UserinfoURL == "" {
		return nil, errors.New("oidc discovery did not provide all endpoints")
	}
	return resolved, nil
}

func (p *ProviderConfig) resolveForVerify(ctx context.Context, client *http.Client) (*ProviderConfig, error) {
	if p.JWKSURL != "" {
		return p, nil
	}
	resolved, err := p.discover(ctx, client)
	if err != nil {
		return nil, err
	}
	if resolved.JWKSURL == "" {
		return nil, errors.New("provider has no jwks_url for id_token verification")
	}
	return resolved, nil
}

func (p *ProviderConfig) discover(ctx context.Context, client *http.Client) (*ProviderConfig, error) {
	if strings.TrimSpace(p.Issuer) == "" {
		return nil, errors.New("provider requires issuer or token_url/userinfo_url/jwks_url")
	}

	discoveryURL := strings.TrimRight(p.Issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discoveryURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("oidc discovery: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("oidc discovery: status %d", resp.StatusCode)
	}

	var doc struct {
		AuthorizeEndpoint string `json:"authorization_endpoint"`
		TokenEndpoint     string `json:"token_endpoint"`
		UserinfoEndpoint  string `json:"userinfo_endpoint"`
		JWKSURI           string `json:"jwks_uri"`
		Issuer            string `json:"issuer"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return nil, fmt.Errorf("oidc discovery: %w", err)
	}

	resolved := *p
	if resolved.AuthorizeURL == "" {
		resolved.AuthorizeURL = doc.AuthorizeEndpoint
	}
	if resolved.TokenURL == "" {
		resolved.TokenURL = doc.TokenEndpoint
	}
	if resolved.UserinfoURL == "" {
		resolved.UserinfoURL = doc.UserinfoEndpoint
	}
	if resolved.JWKSURL == "" {
		resolved.JWKSURL = doc.JWKSURI
	}
	if resolved.Issuer == "" {
		resolved.Issuer = doc.Issuer
	}
	return &resolved, nil
}

func (p *ProviderConfig) redirectURI(r *http.Request, basePath string) string {
	if p.RedirectURI != "" {
		return p.RedirectURI
	}
	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}
	return fmt.Sprintf("%s://%s%s/callback", scheme, r.Host, basePath)
}

func exchangeCode(ctx context.Context, client *http.Client, p *ProviderConfig, code, redirectURI, codeVerifier string) (*tokenResponse, error) {
	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", redirectURI)
	form.Set("client_id", p.ClientID)
	if codeVerifier != "" {
		form.Set("code_verifier", codeVerifier)
	}
	if p.ClientSecret != "" {
		form.Set("client_secret", p.ClientSecret)
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("token endpoint: status %d", resp.StatusCode)
	}

	var token tokenResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&token); err != nil {
		return nil, fmt.Errorf("token endpoint: %w", err)
	}
	if token.AccessToken == "" {
		return nil, errors.New("token endpoint did not return access_token")
	}
	return &token, nil
}

func fetchUserInfo(ctx context.Context, client *http.Client, p *ProviderConfig, accessToken string) (*userInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.UserinfoURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+accessToken)
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("userinfo endpoint: status %d", resp.StatusCode)
	}

	var info userInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&info); err != nil {
		return nil, fmt.Errorf("userinfo endpoint: %w", err)
	}
	if strings.TrimSpace(info.Email) == "" || magic.HasControlChars(info.Email) {
		return nil, errors.New("userinfo endpoint did not return a valid email")
	}
	return &info, nil
}

func emailVerified(value any) bool {
	switch v := value.(type) {
	case bool:
		return v
	case string:
		return strings.EqualFold(v, "true") || v == "1"
	default:
		return false
	}
}

func (a *Authenticate) verifyIDToken(ctx context.Context, p *ProviderConfig, idToken, nonce string) error {
	if p.JWKSURL == "" {
		return errors.New("provider has no jwks_url for id_token verification")
	}
	v := jwks.New(a.client(), p.JWKSURL, p.Issuer, p.ClientID)
	return v.Verify(ctx, idToken, nonce)
}
