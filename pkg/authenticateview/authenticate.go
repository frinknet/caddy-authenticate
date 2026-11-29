// Package authenticateview renders the sign-in UI used by the authenticate
// module and its {{authenticate}} template directive.
package authenticateview

import (
	"fmt"
	"html/template"
	"strings"

	"github.com/frinknet/caddy-authenticate/pkg/magic"
)

// Provider describes one login provider button.
type Provider struct {
	Name        string
	Label       string
	ClientID    string
	CallbackURL string
	IsGoogleGIS bool
}

// View is the data rendered by the authenticate template.
type View struct {
	BasePath     string
	CallbackURL  string
	ReturnTo     string
	CSSContent   template.CSS
	CSSHref      string
	EmailEnabled bool
	Providers    []Provider
}

const authorizeMarkup = `{{if .CSSHref}}<link rel="stylesheet" href="{{.CSSHref}}">{{end}}{{if .CSSContent}}<style>{{.CSSContent}}</style>{{end}}<div class="caddy-auth">{{$hasGIS := false}}{{range .Providers}}{{if .IsGoogleGIS}}{{$hasGIS = true}}{{end}}{{end}}{{if $hasGIS}}<script src="https://accounts.google.com/gsi/client" async></script>{{range .Providers}}{{if .IsGoogleGIS}}<div id="g_id_onload" data-client_id="{{.ClientID}}" data-login_uri="{{.CallbackURL}}" data-auto_prompt="false"></div><div class="g_id_signin" data-type="standard" data-ux_mode="popup"></div>{{end}}{{end}}{{end}}<div class="caddy-auth-providers">{{range .Providers}}{{if not .IsGoogleGIS}}<a class="caddy-auth-btn" href="{{$.BasePath}}/login?provider={{.Name}}&return_to={{$.ReturnTo}}">Continue with {{.Label}}</a>{{end}}{{end}}</div>{{if .EmailEnabled}}<form class="caddy-auth-magic" method="POST" action="{{$.BasePath}}/magic/start"><input type="hidden" name="return_to" value="{{.ReturnTo}}"><input type="email" name="email" placeholder="you@example.com" required><button type="submit">Send magic link</button></form>{{end}}</div>`

var parsedAuthorizeTpl = template.Must(template.New("authenticate").Parse(authorizeMarkup))

// Render produces the sign-in HTML, appending inlineCSS to any configured CSS.
func Render(view View, inlineCSS string) (template.HTML, error) {
	v := view
	v.ReturnTo = magic.SanitizeRelativeURL(view.ReturnTo)
	if strings.TrimSpace(inlineCSS) != "" {
		if v.CSSContent != "" {
			v.CSSContent = v.CSSContent + "\n" + template.CSS(inlineCSS)
		} else {
			v.CSSContent = template.CSS(inlineCSS)
		}
	}

	var b strings.Builder
	if err := parsedAuthorizeTpl.Execute(&b, v); err != nil {
		return "", fmt.Errorf("render authenticate directive: %w", err)
	}
	return template.HTML(b.String()), nil
}
