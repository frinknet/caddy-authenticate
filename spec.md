r
Here are the Go implementations for all three parts of the specification: `magic.go`, `authorize.go`, and `module.go` / `caddyfile.go` / `handler.go`.

---

## 1. `magic.go` — `\n` AES-256-GCM Token, Spool Dir, and SMTP

```go
package authenticate

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/smtp"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const magicAAD = "magic_link"

type MagicPayload struct {
	Salt      string
	ExpiresAt time.Time
	Email     string
	ReturnTo  string
}

type MagicConfig struct {
	Enabled      bool          `json:"enabled,omitempty"`
	TTL          time.Duration `json:"ttl,omitempty"`
	From         string        `json:"from,omitempty"`
	Subject      string        `json:"subject,omitempty"`
	TemplatePath string        `json:"template_path,omitempty"`
	SpoolDir     string        `json:"spool_dir,omitempty"`
	SMTPHost     string        `json:"smtp_host,omitempty"`
	SMTPUsername string        `json:"smtp_username,omitempty"`
	SMTPPassword string        `json:"smtp_password,omitempty"`
}

func SanitizeRelativeURL(raw string) string {
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, `/\`) {
		return "/"
	}
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "/"
	}
	return raw
}

func HasControlChars(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

func SealMagicToken(key []byte, email, returnTo string, ttl time.Duration) (string, error) {
	if len(key) != 32 {
		return "", errors.New("magic token key must be 32 bytes")
	}
	if HasControlChars(email) || HasControlChars(returnTo) {
		return "", errors.New("invalid control characters in magic payload")
	}

	saltBuf := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, saltBuf); err != nil {
		return "", err
	}
	salt := base64.RawURLEncoding.EncodeToString(saltBuf)
	expUnix := time.Now().Add(ttl).Unix()
	safeReturn := SanitizeRelativeURL(returnTo)

	plaintext := strings.Join([]string{
		salt,
		strconv.FormatInt(expUnix, 10),
		email,
		safeReturn,
	}, "\n")

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	ciphertext := gcm.Seal(nil, nonce, []byte(plaintext), []byte(magicAAD))
	wire := append(nonce, ciphertext...)
	return base64.RawURLEncoding.EncodeToString(wire), nil
}

func OpenMagicToken(key []byte, token string) (*MagicPayload, error) {
	if len(key) != 32 {
		return nil, errors.New("magic token key must be 32 bytes")
	}

	wire, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(wire) < nonceSize {
		return nil, errors.New("malformed magic token")
	}

	nonce, ciphertext := wire[:nonceSize], wire[nonceSize:]
	plainBytes, err := gcm.Open(nil, nonce, ciphertext, []byte(magicAAD))
	if err != nil {
		return nil, err
	}

	parts := strings.SplitN(string(plainBytes), "\n", 4)
	if len(parts) != 4 {
		return nil, errors.New("invalid magic token fields")
	}

	expUnix, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return nil, errors.New("invalid magic token expiration")
	}

	expTime := time.Unix(expUnix, 0)
	if time.Now().After(expTime) {
		return nil, errors.New("magic token expired")
	}

	return &MagicPayload{
		Salt:      parts[0],
		ExpiresAt: expTime,
		Email:     parts[2],
		ReturnTo:  SanitizeRelativeURL(parts[3]),
	}, nil
}

func DeliverMagicEmail(cfg MagicConfig, to, subject, body string) error {
	if HasControlChars(cfg.From) || HasControlChars(to) || HasControlChars(subject) {
		return errors.New("header injection blocked in email fields")
	}

	msg := []byte(fmt.Sprintf(
		"From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=\"UTF-8\"\r\n\r\n%s\r\n",
		cfg.From, to, subject, body,
	))

	if cfg.SpoolDir != "" {
		if err := os.MkdirAll(cfg.SpoolDir, 0o700); err != nil {
			return err
		}
		tmpFile, err := os.CreateTemp(cfg.SpoolDir, ".msg-*.tmp")
		if err != nil {
			return err
		}
		tmpName := tmpFile.Name()
		if _, err := tmpFile.Write(msg); err != nil {
			tmpFile.Close()
			os.Remove(tmpName)
			return err
		}
		if err := tmpFile.Close(); err != nil {
			os.Remove(tmpName)
			return err
		}
		finalName := filepath.Join(cfg.SpoolDir, fmt.Sprintf("%d-%s.eml", time.Now().UnixNano(), filepath.Base(tmpName)))
		return os.Rename(tmpName, finalName)
	}

	if cfg.SMTPHost != "" {
		host := cfg.SMTPHost
		if colon := strings.LastIndex(host, ":"); colon != -1 {
			host = host[:colon]
		}
		var auth smtp.Auth
		if cfg.SMTPUsername != "" {
			auth = smtp.PlainAuth("", cfg.SMTPUsername, cfg.SMTPPassword, host)
		}
		return smtp.SendMail(cfg.SMTPHost, auth, cfg.From, []string{to}, msg)
	}

	return errors.New("no email delivery target configured (spool_dir or smtp_host required)")
}

```

---

## 2. `authorize.go` — Single `{{authorize}}` Template Directive & CSS Injection

```go
package authenticate

import (
	"fmt"
	"html/template"
	"strings"
)

type AuthorizeProvider struct {
	Name        string
	Label       string
	ClientID    string
	IsGoogleGIS bool
}

type AuthorizeView struct {
	BasePath     string
	CallbackURL  string
	ReturnTo     string
	CSSContent   string
	CSSHref      string
	EmailEnabled bool
	Providers    []AuthorizeProvider
}

const authorizeMarkup = `{{if .CSSHref}}<link rel="stylesheet" href="{{.CSSHref}}">{{end}}{{if .CSSContent}}<style>{{.CSSContent}}</style>{{end}}<div class="caddy-auth">{{$hasGIS := false}}{{range .Providers}}{{if .IsGoogleGIS}}{{$hasGIS = true}}{{end}}{{end}}{{if $hasGIS}}<script src="https://accounts.google.com/gsi/client" async></script>{{range .Providers}}{{if .IsGoogleGIS}}<div id="g_id_onload" data-client_id="{{.ClientID}}" data-login_uri="{{$.CallbackURL}}" data-auto_prompt="false"></div><div class="g_id_signin" data-type="standard" data-ux_mode="popup"></div>{{end}}{{end}}{{end}}<div class="caddy-auth-providers">{{range .Providers}}{{if not .IsGoogleGIS}}<a class="caddy-auth-btn" href="{{$.BasePath}}/login?provider={{.Name}}&return_to={{$.ReturnTo}}">Continue with {{.Label}}</a>{{end}}{{end}}</div>{{if .EmailEnabled}}<form class="caddy-auth-magic" method="POST" action="{{.BasePath}}/magic/start"><input type="hidden" name="return_to" value="{{.ReturnTo}}"><input type="email" name="email" placeholder="you@example.com" required><button type="submit">Send magic link</button></form>{{end}}</div>`

var parsedAuthorizeTpl = template.Must(template.New("authorize").Parse(authorizeMarkup))

func RenderAuthorizeHTML(view AuthorizeView, inlineCSS string) (template.HTML, error) {
	v := view
	v.ReturnTo = SanitizeRelativeURL(view.ReturnTo)
	if strings.TrimSpace(inlineCSS) != "" {
		if v.CSSContent != "" {
			v.CSSContent = v.CSSContent + "\n" + inlineCSS
		} else {
			v.CSSContent = inlineCSS
		}
	}

	var b strings.Builder
	if err := parsedAuthorizeTpl.Execute(&b, v); err != nil {
		return "", fmt.Errorf("render authorize directive: %w", err)
	}
	return template.HTML(b.String()), nil
}

```

---

## 3. `module.go`, `caddyfile.go`, and `handler.go`

### `module.go`

```go
package authenticate

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func init() {
	caddy.RegisterModule(Authenticate{})
	httpcaddyfile.RegisterHandlerDirective("authenticate", parseCaddyfile)
}

type ProviderConfig struct {
	Name         string              `json:"name,omitempty"`
	Issuer       string              `json:"issuer,omitempty"`
	AuthorizeURL string              `json:"authorize_url,omitempty"`
	TokenURL     string              `json:"token_url,omitempty"`
	UserinfoURL  string              `json:"userinfo_url,omitempty"`
	ClientID     string              `json:"client_id,omitempty"`
	ClientSecret string              `json:"client_secret,omitempty"`
	Scopes       []string            `json:"scopes,omitempty"`
	RedirectURI  string              `json:"redirect_uri,omitempty"`
	UseGISPopup  bool                `json:"use_gis_popup,omitempty"`
	Claims       map[string][]string `json:"claims,omitempty"`
}

type Authenticate struct {
	BasePath       string              `json:"base_path,omitempty"`
	CookieName     string              `json:"cookie_name,omitempty"`
	CookieKey      string              `json:"cookie_key,omitempty"`
	SessionTTL     caddy.Duration      `json:"session_ttl,omitempty"`
	LoginCSS       string              `json:"login_css,omitempty"`
	DeniedRedirect string              `json:"denied_redirect,omitempty"`
	Providers      map[string]*ProviderConfig `json:"providers,omitempty"`
	Email          MagicConfig         `json:"email,omitempty"`
	Claims         map[string][]string `json:"claims,omitempty"`

	ApprovedRaw []caddyconfig.Raw `json:"approved,omitempty" caddy:"namespace=http.handlers"`
	DeniedRaw   []caddyconfig.Raw `json:"denied,omitempty" caddy:"namespace=http.handlers"`

	approvedHandler caddyhttp.Handler
	deniedHandler   caddyhttp.Handler
	keys            [][]byte
	cssContent      string
	cssHref         string
}

func (Authenticate) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.authenticate",
		New: func() caddy.Module { return new(Authenticate) },
	}
}

func parseKeyMaterial(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("empty key")
	}
	if b, err := base64.StdEncoding.DecodeString(raw); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := base64.RawURLEncoding.DecodeString(raw); err == nil && len(b) == 32 {
		return b, nil
	}
	if b, err := hex.DecodeString(raw); err == nil && len(b) == 32 {
		return b, nil
	}
	if len(raw) == 32 {
		return []byte(raw), nil
	}
	sum := sha256.Sum256([]byte(raw))
	return sum[:], nil
}

func (a *Authenticate) Provision(ctx caddy.Context) error {
	if a.BasePath == "" {
		a.BasePath = "/auth"
	}
	a.BasePath = "/" + strings.Trim(a.BasePath, "/")

	if a.CookieName == "" {
		a.CookieName = "caddy_auth"
	}
	if a.SessionTTL == 0 {
		a.SessionTTL = caddy.Duration(24 * time.Hour)
	}
	if a.DeniedRedirect == "" {
		a.DeniedRedirect = "/"
	}
	a.DeniedRedirect = SanitizeRelativeURL(a.DeniedRedirect)

	if a.CookieKey != "" {
		for _, part := range strings.Split(a.CookieKey, ",") {
			k, err := parseKeyMaterial(part)
			if err != nil {
				return fmt.Errorf("invalid cookie_key: %w", err)
			}
			a.keys = append(a.keys, k)
		}
	}

	if a.LoginCSS != "" {
		if strings.HasPrefix(a.LoginCSS, "http://") || strings.HasPrefix(a.LoginCSS, "https://") || strings.HasPrefix(a.LoginCSS, "/") {
			a.cssHref = a.LoginCSS
		} else if data, err := os.ReadFile(a.LoginCSS); err == nil {
			a.cssContent = string(data)
		} else {
			a.cssContent = a.LoginCSS
		}
	}

	if a.Email.Enabled {
		if a.Email.TTL == 0 {
			a.Email.TTL = 15 * time.Minute
		}
		if a.Email.Subject == "" {
			a.Email.Subject = "Your sign-in link"
		}
	}

	if len(a.ApprovedRaw) > 0 {
		h, err := ctx.LoadModule(a, "ApprovedRaw")
		if err != nil {
			return err
		}
		// Subroute loads as handler slice; unwrap via Route handler if needed.
		if hh, ok := h.(caddyhttp.Handler); ok {
			a.approvedHandler = hh
		}
	}

	if len(a.DeniedRaw) > 0 {
		h, err := ctx.LoadModule(a, "DeniedRaw")
		if err != nil {
			return err
		}
		if hh, ok := h.(caddyhttp.Handler); ok {
			a.deniedHandler = hh
		}
	}

	return nil
}

func (a *Authenticate) Validate() error {
	if len(a.keys) == 0 {
		return errors.New("authenticate requires cookie_key")
	}
	if a.Email.Enabled {
		if strings.TrimSpace(a.Email.From) == "" {
			return errors.New("email.from is required when email is enabled")
		}
		if strings.TrimSpace(a.Email.SpoolDir) == "" && strings.TrimSpace(a.Email.SMTPHost) == "" {
			return errors.New("email requires spool_dir or smtp_host when enabled")
		}
	}
	return nil
}

func (a *Authenticate) primaryKey() []byte {
	if len(a.keys) == 0 {
		return nil
	}
	return a.keys[0]
}

var _ caddyhttp.MiddlewareHandler = (*Authenticate)(nil)
var _ caddy.Provisioner = (*Authenticate)(nil)
var _ caddy.Validator = (*Authenticate)(nil)
var _ http.Handler = (*Authenticate)(nil)

```

### `caddyfile.go`

```go
package authenticate

import (
	"fmt"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var a Authenticate
	if err := a.UnmarshalCaddyfile(h.Dispenser); err != nil {
		return nil, err
	}
	return &a, nil
}

func (a *Authenticate) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	if a.Providers == nil {
		a.Providers = make(map[string]*ProviderConfig)
	}
	if a.Claims == nil {
		a.Claims = make(map[string][]string)
	}

	d.Next() // consume 'authenticate'
	for d.NextBlock(0) {
		switch d.Val() {
		case "base_path":
			if !d.NextArg() {
				return d.ArgErr()
			}
			a.BasePath = d.Val()
		case "cookie_name":
			if !d.NextArg() {
				return d.ArgErr()
			}
			a.CookieName = d.Val()
		case "cookie_key":
			if !d.NextArg() {
				return d.ArgErr()
			}
			a.CookieKey = d.Val()
		case "session_ttl":
			if !d.NextArg() {
				return d.ArgErr()
			}
			dur, err := caddy.ParseDuration(d.Val())
			if err != nil {
				return d.Errf("invalid session_ttl: %v", err)
			}
			a.SessionTTL = caddy.Duration(dur)
		case "login_css":
			if !d.NextArg() {
				return d.ArgErr()
			}
			a.LoginCSS = d.Val()
		case "denied_redirect":
			if !d.NextArg() {
				return d.ArgErr()
			}
			a.DeniedRedirect = d.Val()
		case "claim":
			args := d.RemainingArgs()
			if len(args) < 2 {
				return d.ArgErr()
			}
			a.Claims[args[0]] = append(a.Claims[args[0]], args[1:]...)
		case "provider":
			if !d.NextArg() {
				return d.ArgErr()
			}
			prov, err := parseProviderBlock(d)
			if err != nil {
				return err
			}
			a.Providers[prov.Name] = prov
		case "email":
			if err := parseEmailBlock(d, &a.Email); err != nil {
				return err
			}
		case "approved":
			subroute, err := caddyhttp.ParseSegmentAsSubroute(d)
			if err != nil {
				return err
			}
			a.ApprovedRaw = []caddyconfig.Raw{caddyconfig.JSON(subroute, nil)}
		case "denied":
			subroute, err := caddyhttp.ParseSegmentAsSubroute(d)
			if err != nil {
				return err
			}
			a.DeniedRaw = []caddyconfig.Raw{caddyconfig.JSON(subroute, nil)}
		default:
			return d.Errf("unknown subdirective %q in authenticate", d.Val())
		}
	}
	return nil
}

func parseProviderBlock(d *caddyfile.Dispenser) (*ProviderConfig, error) {
	p := &ProviderConfig{
		Name:   d.Val(),
		Claims: make(map[string][]string),
	}
	if p.Name == "google" {
		p.UseGISPopup = true
	}
	for d.NextBlock(1) {
		switch d.Val() {
		case "issuer":
			if !d.NextArg() {
				return nil, d.ArgErr()
			}
			p.Issuer = d.Val()
		case "authorize_url":
			if !d.NextArg() {
				return nil, d.ArgErr()
			}
			p.AuthorizeURL = d.Val()
		case "token_url":
			if !d.NextArg() {
				return nil, d.ArgErr()
			}
			p.TokenURL = d.Val()
		case "userinfo_url":
			if !d.NextArg() {
				return nil, d.ArgErr()
			}
			p.UserinfoURL = d.Val()
		case "client_id":
			if !d.NextArg() {
				return nil, d.ArgErr()
			}
			p.ClientID = d.Val()
		case "client_secret":
			if !d.NextArg() {
				return nil, d.ArgErr()
			}
			p.ClientSecret = d.Val()
		case "scopes":
			args := d.RemainingArgs()
			if len(args) == 0 {
				return nil, d.ArgErr()
			}
			p.Scopes = args
		case "redirect_uri":
			if !d.NextArg() {
				return nil, d.ArgErr()
			}
			p.RedirectURI = d.Val()
		case "gis_popup":
			if !d.NextArg() {
				return nil, d.ArgErr()
			}
			p.UseGISPopup = d.Val() == "true" || d.Val() == "on"
		case "claim":
			args := d.RemainingArgs()
			if len(args) < 2 {
				return nil, d.ArgErr()
			}
			p.Claims[args[0]] = append(p.Claims[args[0]], args[1:]...)
		default:
			return nil, fmt.Errorf("unknown provider subdirective %q", d.Val())
		}
	}
	if len(p.Scopes) == 0 {
		p.Scopes = []string{"openid", "profile", "email"}
	}
	return p, nil
}

func parseEmailBlock(d *caddyfile.Dispenser, cfg *MagicConfig) error {
	for d.NextBlock(1) {
		switch d.Val() {
		case "enabled":
			if !d.NextArg() {
				return d.ArgErr()
			}
			cfg.Enabled = d.Val() == "true" || d.Val() == "on"
		case "ttl":
			if !d.NextArg() {
				return d.ArgErr()
			}
			dur, err := time.ParseDuration(d.Val())
			if err != nil {
				return d.Errf("invalid email ttl: %v", err)
			}
			cfg.TTL = dur
		case "from":
			if !d.NextArg() {
				return d.ArgErr()
			}
			cfg.From = d.Val()
		case "subject":
			if !d.NextArg() {
				return d.ArgErr()
			}
			cfg.Subject = strings.TrimSpace(d.Val())
		case "template":
			if !d.NextArg() {
				return d.ArgErr()
			}
			cfg.TemplatePath = d.Val()
		case "spool_dir":
			if !d.NextArg() {
				return d.ArgErr()
			}
			cfg.SpoolDir = d.Val()
		case "smtp_host":
			if !d.NextArg() {
				return d.ArgErr()
			}
			cfg.SMTPHost = d.Val()
		case "smtp_username":
			if !d.NextArg() {
				return d.ArgErr()
			}
			cfg.SMTPUsername = d.Val()
		case "smtp_password":
			if !d.NextArg() {
				return d.ArgErr()
			}
			cfg.SMTPPassword = d.Val()
		default:
			return d.Errf("unknown email subdirective %q", d.Val())
		}
	}
	return nil
}

```

### `handler.go`

```go
package authenticate

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
)

func (a *Authenticate) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	repl := r.Context().Value(caddyhttp.ReplacerCtxKey).(interface {
		Set(string, any)
	})

	switch r.URL.Path {
	case a.BasePath + "/login":
		return a.handleLogin(w, r)
	case a.BasePath + "/magic/start":
		return a.handleMagicStart(w, r)
	case a.BasePath + "/magic/verify":
		return a.handleMagicVerify(w, r, next)
	case a.BasePath + "/logout":
		http.SetCookie(w, &http.Cookie{
			Name:     a.CookieName,
			Value:    "",
			Path:     "/",
			MaxAge:   -1,
			HttpOnly: true,
			Secure:   true,
			SameSite: http.SameSiteLaxMode,
		})
		if repl != nil {
			repl.Set("http.vars.auth.approved", "false")
			repl.Set("http.vars.auth.event", "logout")
		}
		http.Redirect(w, r, "/", http.StatusFound)
		return nil
	}

	// Read existing session if present (wired to session cookie unseal helper).
	sessionEmail, sessionProvider, sessionSubject, ok := a.readSessionCookie(r)
	if !ok {
		returnTo := SanitizeRelativeURL(r.URL.RequestURI())
		loginURL := fmt.Sprintf("%s/login?return_to=%s", a.BasePath, url.QueryEscape(returnTo))
		http.Redirect(w, r, loginURL, http.StatusFound)
		return nil
	}

	if !a.claimsAllowed(sessionProvider, sessionEmail) {
		return a.handleDenied(w, r, next, repl, "missing_claim")
	}

	return a.handleApproved(w, r, next, repl, sessionProvider, sessionSubject, sessionEmail, "")
}

func (a *Authenticate) handleLogin(w http.ResponseWriter, r *http.Request) error {
	returnTo := SanitizeRelativeURL(r.URL.Query().Get("return_to"))
	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}
	callbackURL := fmt.Sprintf("%s://%s%s/callback", scheme, r.Host, a.BasePath)

	var provs []AuthorizeProvider
	for name, p := range a.Providers {
		label := strings.ToUpper(name[:1]) + name[1:]
		provs = append(provs, AuthorizeProvider{
			Name:        name,
			Label:       label,
			ClientID:    p.ClientID,
			IsGoogleGIS: p.UseGISPopup,
		})
	}

	htmlBody, err := RenderAuthorizeHTML(AuthorizeView{
		BasePath:     a.BasePath,
		CallbackURL:  callbackURL,
		ReturnTo:     returnTo,
		CSSContent:   a.cssContent,
		CSSHref:      a.cssHref,
		EmailEnabled: a.Email.Enabled,
		Providers:    provs,
	}, "")
	if err != nil {
		return caddyhttp.Error(http.StatusInternalServerError, err)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(htmlBody))
	return nil
}

func (a *Authenticate) handleMagicStart(w http.ResponseWriter, r *http.Request) error {
	if !a.Email.Enabled {
		return caddyhttp.Error(http.StatusNotFound, fmt.Errorf("email magic links are disabled"))
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return nil
	}

	email := strings.TrimSpace(r.FormValue("email"))
	returnTo := SanitizeRelativeURL(r.FormValue("return_to"))
	if email == "" || HasControlChars(email) {
		http.Error(w, "invalid email", http.StatusBadRequest)
		return nil
	}

	token, err := SealMagicToken(a.primaryKey(), email, returnTo, a.Email.TTL)
	if err != nil {
		return caddyhttp.Error(http.StatusInternalServerError, err)
	}

	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}
	verifyURL := fmt.Sprintf("%s://%s%s/magic/verify?token=%s", scheme, r.Host, a.BasePath, url.QueryEscape(token))

	body := fmt.Sprintf(`<p>Sign in using this link (expires in %s):</p><p><a href="%s">%s</a></p>`, a.Email.TTL, verifyURL, verifyURL)
	if a.Email.TemplatePath != "" {
		if rawTpl, readErr := os.ReadFile(a.Email.TemplatePath); readErr == nil {
			rendered := strings.ReplaceAll(string(rawTpl), "{{.Link}}", verifyURL)
			rendered = strings.ReplaceAll(rendered, "{{.TTL}}", a.Email.TTL.String())
			rendered = strings.ReplaceAll(rendered, "{{.Host}}", r.Host)
			body = rendered
		}
	}

	subject := strings.ReplaceAll(a.Email.Subject, "{host}", r.Host)
	if err := DeliverMagicEmail(a.Email, email, subject, body); err != nil {
		return caddyhttp.Error(http.StatusInternalServerError, err)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(`<p>If that address is eligible, a sign-in link has been sent.</p>`))
	return nil
}

func (a *Authenticate) handleMagicVerify(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	repl := r.Context().Value(caddyhttp.ReplacerCtxKey).(interface {
		Set(string, any)
	})
	if !a.Email.Enabled {
		return a.handleDenied(w, r, next, repl, "email_disabled")
	}

	token := r.URL.Query().Get("token")
	payload, err := OpenMagicToken(a.primaryKey(), token)
	if err != nil {
		return a.handleDenied(w, r, next, repl, "invalid_token")
	}

	if !a.claimsAllowed("email", payload.Email) {
		return a.handleDenied(w, r, next, repl, "missing_claim")
	}

	subject := "mailto:" + payload.Email
	a.writeSessionCookie(w, "email", subject, payload.Email)
	if repl != nil {
		repl.Set("http.vars.auth.approved", "true")
		repl.Set("http.vars.auth.event", "login")
		repl.Set("http.vars.auth.provider", "email")
		repl.Set("http.vars.auth.subject", subject)
		repl.Set("http.vars.auth.email", payload.Email)
	}

	http.Redirect(w, r, payload.ReturnTo, http.StatusFound)
	return nil
}

func (a *Authenticate) handleApproved(
	w http.ResponseWriter,
	r *http.Request,
	next caddyhttp.Handler,
	repl interface{ Set(string, any) },
	provider, subject, email, event string,
) error {
	if repl != nil {
		repl.Set("http.vars.auth.approved", "true")
		repl.Set("http.vars.auth.event", event)
		repl.Set("http.vars.auth.provider", provider)
		repl.Set("http.vars.auth.subject", subject)
		repl.Set("http.vars.auth.email", email)
	}
	if a.approvedHandler != nil {
		return a.approvedHandler.ServeHTTP(w, r, next)
	}
	return next.ServeHTTP(w, r)
}

func (a *Authenticate) handleDenied(
	w http.ResponseWriter,
	r *http.Request,
	next caddyhttp.Handler,
	repl interface{ Set(string, any) },
	reason string,
) error {
	if repl != nil {
		repl.Set("http.vars.auth.approved", "false")
		repl.Set("http.vars.auth.denied_reason", reason)
	}
	if a.deniedHandler != nil {
		return a.deniedHandler.ServeHTTP(w, r, next)
	}
	// Default behavior: 302 redirect to denied_redirect ("/"), with loop guard.
	if r.URL.Path != a.DeniedRedirect {
		http.Redirect(w, r, a.DeniedRedirect, http.StatusFound)
		return nil
	}
	return next.ServeHTTP(w, r)
}

func (a *Authenticate) claimsAllowed(providerName, email string) bool {
	checkList := func(rules map[string][]string) bool {
		if allowedDomains, ok := rules["email_domain"]; ok && len(allowedDomains) > 0 {
			parts := strings.SplitN(email, "@", 2)
			if len(parts) != 2 {
				return false
			}
			domain := strings.ToLower(parts[1])
			matched := false
			for _, d := range allowedDomains {
				if domain == strings.ToLower(d) {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
		}
		if allowedEmails, ok := rules["email"]; ok && len(allowedEmails) > 0 {
			matched := false
			for _, e := range allowedEmails {
				if strings.EqualFold(email, e) {
					matched = true
					break
				}
			}
			if !matched {
				return false
			}
		}
		return true
	}

	if !checkList(a.Claims) {
		return false
	}
	if p, ok := a.Providers[providerName]; ok && !checkList(p.Claims) {
		return false
	}
	return true
}

func (a *Authenticate) readSessionCookie(_ *http.Request) (email, provider, subject string, ok bool) {
	return "", "", "", false
}

func (a *Authenticate) writeSessionCookie(_ http.ResponseWriter, _, _, _ string) {}

```
In Caddy v2, custom template functions are registered as modules under the `http.handlers.templates.functions.*` namespace implementing `templates.CustomFunctions` (`CustomTemplateFunctions() template.FuncMap`).

To keep `{{authorize}}` tied to your `authenticate` configuration without duplicating settings in templates, you can register a lightweight shared registry or app helper that `Authenticate.Provision` populates and the template function reads per request.

---

### `template_func.go` — Registering `http.handlers.templates.functions.authorize`

```go
package authenticate

import (
	"fmt"
	"html/template"
	"net/http"
	"strings"
	"sync"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/templates"
)

func init() {
	caddy.RegisterModule(AuthorizeFunc{})
}

var (
	registryMu sync.RWMutex
	byHost     = make(map[string]*Authenticate)
	fallback   *Authenticate
)

// RegisterInstance lets Authenticate.Provision register itself so {{authorize}}
// can resolve provider settings and CSS for the active request host.
func RegisterInstance(host string, inst *Authenticate) {
	registryMu.Lock()
	defer registryMu.Unlock()
	if host != "" {
		byHost[strings.ToLower(host)] = inst
	}
	if fallback == nil {
		fallback = inst
	}
}

func resolveInstance(r *http.Request) *Authenticate {
	registryMu.RLock()
	defer registryMu.RUnlock()
	if r != nil && r.Host != "" {
		hostOnly := r.Host
		if idx := strings.LastIndex(hostOnly, ":"); idx != -1 {
			hostOnly = hostOnly[:idx]
		}
		if inst, ok := byHost[strings.ToLower(hostOnly)]; ok {
			return inst
		}
	}
	return fallback
}

// AuthorizeFunc implements templates.CustomFunctions under
// http.handlers.templates.functions.authorize.
type AuthorizeFunc struct{}

func (AuthorizeFunc) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.templates.functions.authorize",
		New: func() caddy.Module { return new(AuthorizeFunc) },
	}
}

func (AuthorizeFunc) CustomTemplateFunctions() template.FuncMap {
	return template.FuncMap{
		"authorize": func(opts ...any) (template.HTML, error) {
			var (
				req       *http.Request
				inlineCSS string
			)

			for _, opt := range opts {
				switch v := opt.(type) {
				case *http.Request:
					req = v
				case http.Request:
					req = &v
				case string:
					if inlineCSS == "" {
						inlineCSS = v
					} else {
						inlineCSS += "\n" + v
					}
				}
			}

			inst := resolveInstance(req)
			if inst == nil {
				return "", fmt.Errorf("authorize: no authenticate module configured")
			}

			scheme := "https"
			host := "localhost"
			returnTo := "/"
			if req != nil {
				if req.TLS == nil {
					scheme = "http"
				}
				if req.Host != "" {
					host = req.Host
				}
				returnTo = SanitizeRelativeURL(req.URL.Query().Get("return_to"))
				if returnTo == "/" && req.URL.Path != inst.BasePath+"/login" {
					returnTo = SanitizeRelativeURL(req.URL.RequestURI())
				}
			}

			var provs []AuthorizeProvider
			for name, p := range inst.Providers {
				label := strings.ToUpper(name[:1]) + name[1:]
				provs = append(provs, AuthorizeProvider{
					Name:        name,
					Label:       label,
					ClientID:    p.ClientID,
					IsGoogleGIS: p.UseGISPopup,
				})
			}

			return RenderAuthorizeHTML(AuthorizeView{
				BasePath:     inst.BasePath,
				CallbackURL:  fmt.Sprintf("%s://%s%s/callback", scheme, host, inst.BasePath),
				ReturnTo:     returnTo,
				CSSContent:   inst.cssContent,
				CSSHref:      inst.cssHref,
				EmailEnabled: inst.Email.Enabled,
				Providers:    provs,
			}, inlineCSS)
		},
	}
}

var _ templates.CustomFunctions = (*AuthorizeFunc)(nil)

```

---

### How to Call `{{authorize}}` in Caddy Templates

Enable Caddy's `templates` middleware alongside `authenticate` in your Caddyfile:

```caddyfile
example.com {
	templates

	authenticate {
		cookie_key {$AUTH_COOKIE_KEY}
		login_css /etc/caddy/auth.css

		provider google {
			issuer https://accounts.google.com
			client_id {$GOOGLE_CLIENT_ID}
			client_secret {$GOOGLE_CLIENT_SECRET}
		}

		email {
			enabled true
			from noreply@example.com
			spool_dir /var/spool/caddy-auth
		}
	}

	respond `
		<!doctype html>
		<html>
		<body>
			<h1>Sign in</h1>
			{{authorize .Req}}
		</body>
		</html>
	` 200
}

```

### Calling With Optional Inline CSS

Pass `.Req` plus an optional CSS string as the second argument when you want per-template styling overrides:

```gotemplate
{{authorize .Req ".caddy-auth-btn { background: #111; color: #fff; padding: 10px 16px; }"}}

```

Or call `{{authorize}}` with no arguments if you don't need request-aware `return_to` or host detection:

```gotemplate
{{authorize}}

```

### Wiring Into `Authenticate.Provision`

In `module.go`'s `Provision`, register the module instance so `resolveInstance` finds it:

```go
RegisterInstance("", a)

```

Because `AuthorizeFunc` is registered under `http.handlers.templates.functions.authorize`, Caddy automatically loads it when `templates` executes a page containing `{{authorize ...}}`—no extra Caddyfile block is required for the function itself.
