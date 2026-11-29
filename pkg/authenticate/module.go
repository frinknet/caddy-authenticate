// Package authenticate implements the Caddy authenticate module: a handler
// that delegates authentication to OAuth2/OIDC providers and passwordless
// email magic links, plus its Caddyfile parser.
package authenticate

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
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
	JWKSURL      string              `json:"jwks_url,omitempty"`
	ClientID     string              `json:"client_id,omitempty"`
	ClientSecret string              `json:"client_secret,omitempty"`
	Scopes       []string            `json:"scopes,omitempty"`
	RedirectURI  string              `json:"redirect_uri,omitempty"`
	UseGISPopup  bool                `json:"use_gis_popup,omitempty"`
	Claims       map[string][]string `json:"claims,omitempty"`
}

// Authenticate is the Caddy module that authenticates requests.
type Authenticate struct {
	BasePath               string                     `json:"base_path,omitempty"`
	AuthenticateCookieName string                     `json:"authenticate,omitempty"`
	LoginCSS               string                     `json:"login_css,omitempty"`
	Providers              map[string]*ProviderConfig `json:"providers,omitempty"`
	Email                  magic.Config               `json:"email,omitempty"`
	Claims                 map[string][]string        `json:"claims,omitempty"`

	ApprovedRaw []json.RawMessage `json:"approved,omitempty" caddy:"namespace=http.handlers inline_key=handler"`
	DeniedRaw   []json.RawMessage `json:"denied,omitempty" caddy:"namespace=http.handlers inline_key=handler"`

	approvedHandler caddyhttp.Handler
	deniedHandler   caddyhttp.Handler
	httpClient      *http.Client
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

// AuthenticateCookie is the name of the cookie that carries the OAuth2 state sid.
func (a *Authenticate) AuthenticateCookie() string {
	if a.AuthenticateCookieName != "" {
		return a.AuthenticateCookieName
	}
	return "caddy_authenticate"
}

// Provision sets defaults and loads nested handlers.
func (a *Authenticate) Provision(ctx caddy.Context) error {
	if a.BasePath == "" {
		a.BasePath = "/auth"
	}
	a.BasePath = "/" + strings.Trim(a.BasePath, "/")

	if a.httpClient == nil {
		a.httpClient = &http.Client{Timeout: 10 * time.Second}
	}

	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return fmt.Errorf("generate key: %w", err)
	}
	a.keys = [][]byte{key}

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
		var sub caddyhttp.Subroute
		if err := json.Unmarshal(a.ApprovedRaw[0], &sub); err != nil {
			return err
		}
		if err := sub.Provision(ctx); err != nil {
			return err
		}
		a.approvedHandler = caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			return sub.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { return nil }))
		})
	}

	if len(a.DeniedRaw) > 0 {
		var sub caddyhttp.Subroute
		if err := json.Unmarshal(a.DeniedRaw[0], &sub); err != nil {
			return err
		}
		if err := sub.Provision(ctx); err != nil {
			return err
		}
		a.deniedHandler = caddyhttp.HandlerFunc(func(w http.ResponseWriter, r *http.Request) error {
			return sub.ServeHTTP(w, r, caddyhttp.HandlerFunc(func(http.ResponseWriter, *http.Request) error { return nil }))
		})
	}

	RegisterInstance("", a)

	return nil
}

// Validate checks required configuration.
func (a *Authenticate) Validate() error {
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
