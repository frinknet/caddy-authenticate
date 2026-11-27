package authenticate

import (
	"testing"

	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
)

func helper(input string) httpcaddyfile.Helper {
	return httpcaddyfile.Helper{Dispenser: caddyfile.NewTestDispenser(input)}
}

func TestParseKeyMaterial(t *testing.T) {
	cases := []string{
		"0123456789abcdef0123456789abcdef",
		"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		"0000000000000000000000000000000000000000000000000000000000000000",
		"short",
	}
	for _, c := range cases {
		k, err := parseKeyMaterial(c)
		if err != nil {
			t.Fatalf("parseKeyMaterial(%q): %v", c, err)
		}
		if len(k) != 32 {
			t.Errorf("parseKeyMaterial(%q) len = %d, want 32", c, len(k))
		}
	}
}

func TestUnmarshalCaddyfile(t *testing.T) {
	input := `authenticate {
		base_path /auth
		cookie_key 0123456789abcdef0123456789abcdef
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
	if a.CookieKey != "0123456789abcdef0123456789abcdef" {
		t.Errorf("cookie_key = %q", a.CookieKey)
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
