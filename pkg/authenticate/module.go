// Package authenticate implements the Caddy authenticate module: a handler
// that delegates authentication to OAuth2/OIDC providers and passwordless
// email magic links, plus its Caddyfile parser.
package authenticate

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/frinknet/caddy-authenticate/pkg/magic"
)

func init() {
	caddy.RegisterModule(Authenticate{})
	httpcaddyfile.RegisterHandlerDirective("authenticate", parseCaddyfile)
	httpcaddyfile.RegisterDirectiveOrder("authenticate", "before", "templates")
}

// ProviderConfig configures one OAuth2/OIDC identity provider.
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

// Authenticate is the Caddy module that authenticates requests.
type Authenticate struct {
	BasePath       string                     `json:"base_path,omitempty"`
	CookieName     string                     `json:"cookie_name,omitempty"`
	CookieKey      string                     `json:"cookie_key,omitempty"`
	SessionTTL     caddy.Duration             `json:"session_ttl,omitempty"`
	LoginCSS       string                     `json:"login_css,omitempty"`
	DeniedRedirect string                     `json:"denied_redirect,omitempty"`
	Providers      map[string]*ProviderConfig `json:"providers,omitempty"`
	Email          magic.Config               `json:"email,omitempty"`
	Claims         map[string][]string        `json:"claims,omitempty"`

	ApprovedRaw []json.RawMessage `json:"approved,omitempty" caddy:"namespace=http.handlers"`
	DeniedRaw   []json.RawMessage `json:"denied,omitempty" caddy:"namespace=http.handlers"`

	approvedHandler caddyhttp.Handler
	deniedHandler   caddyhttp.Handler
	keys            [][]byte
	cssContent      string
	cssHref         string
}

// CaddyModule returns the Caddy module information.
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

// Provision sets defaults and loads nested handlers.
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
	a.DeniedRedirect = magic.SanitizeRelativeURL(a.DeniedRedirect)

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

	RegisterInstance("", a)

	return nil
}

// Validate checks required configuration.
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
