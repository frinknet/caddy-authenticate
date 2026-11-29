package authenticate

import (
	"encoding/json"
	"fmt"
	"strings"
	"time"

	"github.com/caddyserver/caddy/v2/caddyconfig"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"

	"github.com/frinknet/caddy-authenticate/pkg/magic"
)

func parseCaddyfile(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var a Authenticate
	if err := a.UnmarshalCaddyfile(h); err != nil {
		return nil, err
	}
	return &a, nil
}

// UnmarshalCaddyfile parses the authenticate directive and its blocks.
func (a *Authenticate) UnmarshalCaddyfile(h httpcaddyfile.Helper) error {
	d := h.Dispenser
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
		case "authenticate":
			if !d.NextArg() {
				return d.ArgErr()
			}
			a.AuthenticateCookieName = d.Val()
		case "login_css":
			if !d.NextArg() {
				return d.ArgErr()
			}
			a.LoginCSS = d.Val()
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
			raw, err := parseHandlerBlock(h)
			if err != nil {
				return err
			}
			a.ApprovedRaw = raw
		case "denied":
			raw, err := parseHandlerBlock(h)
			if err != nil {
				return err
			}
			a.DeniedRaw = raw
		default:
			return d.Errf("unknown subdirective %q in authenticate", d.Val())
		}
	}
	return nil
}

func parseHandlerBlock(h httpcaddyfile.Helper) ([]json.RawMessage, error) {
	d := h.Dispenser
	seg := d.NextSegment()
	open, close := -1, -1
	for i, tok := range seg {
		if tok.Text == "{" && open == -1 {
			open = i
		}
		if tok.Text == "}" {
			close = i
		}
	}
	if open == -1 || close == -1 || close < open {
		return nil, fmt.Errorf("invalid handler block")
	}

	first := seg[0]
	synthetic := caddyfile.Segment{
		{Text: "route", Line: first.Line, File: first.File},
		{Text: "{", Line: first.Line, File: first.File},
	}
	synthetic = append(synthetic, seg[open+1:close]...)
	synthetic = append(synthetic, caddyfile.Token{Text: "}", Line: seg[close].Line, File: seg[close].File})

	subroute, err := httpcaddyfile.ParseSegmentAsSubroute(h.WithDispenser(caddyfile.NewDispenser(synthetic)))
	if err != nil {
		return nil, err
	}
	return []json.RawMessage{caddyconfig.JSONModuleObject(subroute, "handler", "subroute", nil)}, nil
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

func parseEmailBlock(d *caddyfile.Dispenser, cfg *magic.Config) error {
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
