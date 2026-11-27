package authenticate

import (
	"fmt"
	"html/template"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/frinknet/caddy-authenticate/pkg/authenticateview"
	"github.com/frinknet/caddy-authenticate/pkg/magic"
)

type replacer interface {
	Set(string, any)
}

func (a *Authenticate) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	repl, _ := r.Context().Value(caddy.ReplacerCtxKey).(replacer)

	switch r.URL.Path {
	case a.BasePath + "/login":
		return a.handleLogin(w, r)
	case a.BasePath + "/magic/start":
		return a.handleMagicStart(w, r)
	case a.BasePath + "/magic/verify":
		return a.handleMagicVerify(w, r, next, repl)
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

	sessionEmail, sessionProvider, sessionSubject, ok := a.readSessionCookie(r)
	if !ok {
		returnTo := magic.SanitizeRelativeURL(r.URL.RequestURI())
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
	returnTo := magic.SanitizeRelativeURL(r.URL.Query().Get("return_to"))
	scheme := "https"
	if r.TLS == nil {
		scheme = "http"
	}
	callbackURL := fmt.Sprintf("%s://%s%s/callback", scheme, r.Host, a.BasePath)

	var provs []authenticateview.Provider
	for name, p := range a.Providers {
		label := strings.ToUpper(name[:1]) + name[1:]
		provs = append(provs, authenticateview.Provider{
			Name:        name,
			Label:       label,
			ClientID:    p.ClientID,
			IsGoogleGIS: p.UseGISPopup,
		})
	}

	htmlBody, err := authenticateview.Render(authenticateview.View{
		BasePath:     a.BasePath,
		CallbackURL:  callbackURL,
		ReturnTo:     returnTo,
		CSSContent:   template.CSS(a.cssContent),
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
	returnTo := magic.SanitizeRelativeURL(r.FormValue("return_to"))
	if email == "" || magic.HasControlChars(email) {
		http.Error(w, "invalid email", http.StatusBadRequest)
		return nil
	}

	token, err := magic.SealMagicToken(a.primaryKey(), email, returnTo, a.Email.TTL)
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
	if err := magic.DeliverMagicEmail(a.Email, email, subject, body); err != nil {
		return caddyhttp.Error(http.StatusInternalServerError, err)
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(`<p>If that address is eligible, a sign-in link has been sent.</p>`))
	return nil
}

func (a *Authenticate) handleMagicVerify(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler, repl replacer) error {
	if !a.Email.Enabled {
		return a.handleDenied(w, r, next, repl, "email_disabled")
	}

	token := r.URL.Query().Get("token")
	payload, err := magic.OpenMagicToken(a.primaryKey(), token)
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
	repl replacer,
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
		return a.approvedHandler.ServeHTTP(w, r)
	}
	return next.ServeHTTP(w, r)
}

func (a *Authenticate) handleDenied(
	w http.ResponseWriter,
	r *http.Request,
	next caddyhttp.Handler,
	repl replacer,
	reason string,
) error {
	if repl != nil {
		repl.Set("http.vars.auth.approved", "false")
		repl.Set("http.vars.auth.denied_reason", reason)
	}
	if a.deniedHandler != nil {
		return a.deniedHandler.ServeHTTP(w, r)
	}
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
