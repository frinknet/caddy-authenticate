package authenticate

import (
	"testing"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"

	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/frinknet/caddy-authenticate/pkg/magic"
)

func helper(input string) httpcaddyfile.Helper {
	return httpcaddyfile.Helper{Dispenser: caddyfile.NewTestDispenser(input)}
}

func TestUnmarshalCaddyfile(t *testing.T) {
	input := `authenticate {
		base_path /auth
		claim email_domain example.com
		provider google {
			client_id gid
			client_secret gsecret
		}
		provider github {
			client_id gh
		}
		email {
			enabled true
			from noreply@example.com
			spool_dir /tmp/spool
		}
	}`
	var a Authenticate
	if err := a.UnmarshalCaddyfile(helper(input)); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if a.BasePath != "/auth" {
		t.Errorf("base_path = %q", a.BasePath)
	}
	if len(a.Providers) != 2 {
		t.Fatalf("providers = %d, want 2", len(a.Providers))
	}
	if !a.Providers["google"].UseGISPopup {
		t.Error("google should default to GIS popup")
	}
	if a.Email.From != "noreply@example.com" || !a.Email.Enabled {
		t.Errorf("email not parsed: %+v", a.Email)
	}
	if len(a.Claims["email_domain"]) != 1 {
		t.Errorf("claims not parsed: %+v", a.Claims)
	}
}

func TestUnmarshalUnknownSubdirective(t *testing.T) {
	var a Authenticate
	if err := a.UnmarshalCaddyfile(helper("authenticate {\n\tbogus x\n}")); err == nil {
		t.Fatal("expected error for unknown subdirective")
	}
}

func TestUnmarshalRejectsRemovedCookieConfig(t *testing.T) {
	for _, input := range []string{
		"authenticate {\n\tcookie_name caddy_auth\n}",
		"authenticate {\n\tsession_ttl 24h\n}",
	} {
		var a Authenticate
		if err := a.UnmarshalCaddyfile(helper(input)); err == nil {
			t.Errorf("expected %q to be rejected", input)
		}
	}
}

func TestProvisionGeneratesEphemeralKey(t *testing.T) {
	var a Authenticate
	if err := a.UnmarshalCaddyfile(helper("authenticate {\n\tbase_path /auth\n}")); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if err := a.Provision(caddy.Context{}); err != nil {
		t.Fatalf("provision: %v", err)
	}
	if len(a.keys) != 1 || len(a.keys[0]) != 32 {
		t.Fatalf("expected one 32-byte key, got %d keys", len(a.keys))
	}
}

func TestParseCaddyfile(t *testing.T) {
	h, err := parseCaddyfile(helper("authenticate {\n\tbase_path /auth\n}"))
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if h == nil {
		t.Fatal("nil handler")
	}
}

func TestUnmarshalAllProviderAndEmailOptions(t *testing.T) {
	input := `authenticate {
		provider p {
			issuer https://idp
			authorize_url https://idp/a
			token_url https://idp/t
			userinfo_url https://idp/u
			client_id id
			client_secret secret
			scopes openid email
			redirect_uri https://app/cb
			gis_popup on
			claim email_domain example.com
		}
		email {
			enabled on
			ttl 5m
			from noreply@example.com
			subject "  Subject  "
			template /tmp/tpl
			spool_dir /tmp/spool
			smtp_host smtp:587
			smtp_username user
			smtp_password pass
		}
	}`
	var a Authenticate
	if err := a.UnmarshalCaddyfile(helper(input)); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	p := a.Providers["p"]
	if p.Issuer == "" || p.AuthorizeURL == "" || p.TokenURL == "" || p.UserinfoURL == "" || p.ClientID == "" || p.ClientSecret == "" || p.RedirectURI == "" || !p.UseGISPopup {
		t.Fatalf("provider not fully parsed: %+v", p)
	}
	if len(p.Scopes) != 2 || len(p.Claims["email_domain"]) != 1 {
		t.Fatalf("provider scopes/claims = %v/%v", p.Scopes, p.Claims)
	}
	if !a.Email.Enabled || a.Email.TTL == 0 || a.Email.From == "" || a.Email.Subject != "Subject" || a.Email.TemplatePath == "" || a.Email.SpoolDir == "" || a.Email.SMTPHost == "" || a.Email.SMTPUsername == "" || a.Email.SMTPPassword == "" {
		t.Fatalf("email not fully parsed: %+v", a.Email)
	}
}

func TestUnmarshalProviderAndEmailErrors(t *testing.T) {
	for _, input := range []string{
		"authenticate {\n\tprovider p {\n\t\tbogus x\n\t}\n}",
		"authenticate {\n\tprovider p {\n\t\tissuer\n\t}\n}",
		"authenticate {\n\tprovider p {\n\t\tscopes\n\t}\n}",
		"authenticate {\n\tprovider p {\n\t\tclaim email\n\t}\n}",
		"authenticate {\n\temail {\n\t\tbogus x\n\t}\n}",
		"authenticate {\n\temail {\n\t\tttl nope\n\t}\n}",
	} {
		var a Authenticate
		if err := a.UnmarshalCaddyfile(helper(input)); err == nil {
			t.Errorf("expected error for %q", input)
		}
	}
}

func TestValidateEmailRequirements(t *testing.T) {
	a := &Authenticate{Email: magic.Config{Enabled: true}}
	if err := a.Validate(); err == nil {
		t.Fatal("expected missing from error")
	}
	a.Email.From = "noreply@example.com"
	if err := a.Validate(); err == nil {
		t.Fatal("expected missing spool/smtp error")
	}
	a.Email.SpoolDir = "/tmp/spool"
	if err := a.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
}

func TestProvisionLoginCSSAndEmailDefaults(t *testing.T) {
	for _, css := range []string{"https://cdn/x.css", "/tmp/x.css", "body{}"} {
		a := &Authenticate{BasePath: "auth", LoginCSS: css, Email: magic.Config{Enabled: true}}
		if err := a.Provision(caddy.Context{}); err != nil {
			t.Fatalf("provision %q: %v", css, err)
		}
		if a.cssHref == "" && a.cssContent == "" {
			t.Fatalf("css %q not provisioned", css)
		}
		if a.Email.TTL == 0 || a.Email.Subject == "" {
			t.Fatalf("email defaults not set: %+v", a.Email)
		}
	}
}
