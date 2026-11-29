package authenticate

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"strings"
	"sync"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp/templates"

	"github.com/frinknet/caddy-authenticate/pkg/authenticateview"
	"github.com/frinknet/caddy-authenticate/pkg/magic"
)

func init() {
	caddy.RegisterModule(AuthenticateFunc{})
}

var (
	registryMu sync.RWMutex
	byHost     = make(map[string]*Authenticate)
	fallback   *Authenticate
)

// RegisterInstance lets Provision register the module so {{authenticate}} can
// resolve provider settings and CSS for the active request host.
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

// AuthenticateFunc implements templates.CustomFunctions under
// http.handlers.templates.functions.authenticate.
type AuthenticateFunc struct{}

// CaddyModule returns the Caddy module information.
func (AuthenticateFunc) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.templates.functions.authenticate",
		New: func() caddy.Module { return new(AuthenticateFunc) },
	}
}

// CustomTemplateFunctions returns the {{authenticate}} template function.
func (AuthenticateFunc) CustomTemplateFunctions() template.FuncMap {
	return template.FuncMap{
		"authenticate": func(opts ...any) (template.HTML, error) {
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
				return "", fmt.Errorf("authenticate: no authenticate module configured")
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
				returnTo = magic.SanitizeRelativeURL(req.URL.Query().Get("return_to"))
				if returnTo == "/" && req.URL.Path != inst.BasePath+"/login" {
					returnTo = magic.SanitizeRelativeURL(req.URL.RequestURI())
				}
			}

			var provs []authenticateview.Provider
			callbackURL := fmt.Sprintf("%s://%s%s/callback", scheme, host, inst.BasePath)
			for name, p := range inst.Providers {
				label := strings.ToUpper(name[:1]) + name[1:]
				providerCallback := ""
				if p.UseGISPopup {
					providerCallback = callbackURL + "?provider=" + url.QueryEscape(name) + "&return_to=" + url.QueryEscape(returnTo)
				}
				provs = append(provs, authenticateview.Provider{
					Name:        name,
					Label:       label,
					ClientID:    p.ClientID,
					CallbackURL: providerCallback,
					IsGoogleGIS: p.UseGISPopup,
				})
			}

			return authenticateview.Render(authenticateview.View{
				BasePath:     inst.BasePath,
				CallbackURL:  callbackURL,
				ReturnTo:     returnTo,
				CSSContent:   template.CSS(inst.cssContent),
				CSSHref:      inst.cssHref,
				EmailEnabled: inst.Email.Enabled,
				Providers:    provs,
			}, inlineCSS)
		},
	}
}

var _ templates.CustomFunctions = (*AuthenticateFunc)(nil)
