# caddy-authenticate

A Caddy v2 plugin that authenticates users by delegating to external identity
providers: OAuth2/OIDC providers, Google Identity Services popup login, and
passwordless email magic links. App-level authorization is left to other
plugins; this one only establishes identity and exposes it to the request.

It renders a sign-in UI through a single Caddy `{{authenticate}}` template
directive and drops allow/deny hooks around the rest of the route.

> Status: the module, Caddyfile parser, `{{authenticate}}` renderer, magic-link
> tokens, and claim checks are implemented and unit-tested. The OAuth2/OIDC
> `/callback` exchange and signed session cookie are not yet implemented, so
> live provider login is not wired end to end; see `BACKLOG.md`.

## Module IDs

| Kind              | ID                                            |
| ----------------- | --------------------------------------------- |
| HTTP handler      | `http.handlers.authenticate`                  |
| Template function | `http.handlers.templates.functions.authenticate` |

The template function is loaded automatically by Caddy's `templates`
middleware; no extra Caddyfile block is required for it.

## Caddyfile surface

```caddyfile
example.com {
	templates

	authenticate {
		base_path /auth
		cookie_name caddy_auth
		cookie_key {$AUTH_COOKIE_KEY}
		session_ttl 24h
		login_css /etc/caddy/auth.css
		denied_redirect /

		claim email_domain example.com example.org
		claim email you@example.com

		provider google {
			issuer https://accounts.google.com
			client_id {$GOOGLE_CLIENT_ID}
			client_secret {$GOOGLE_CLIENT_SECRET}
			scopes openid profile email
			redirect_uri https://example.com/auth/callback
			gis_popup true
			claim email_domain example.com
		}

		provider github {
			authorize_url https://github.com/login/oauth/authorize
			token_url https://github.com/login/oauth/access_token
			userinfo_url https://github.com/user
			client_id {$GITHUB_CLIENT_ID}
			client_secret {$GITHUB_CLIENT_SECRET}
			scopes read:user user:email
		}

		email {
			enabled true
			ttl 15m
			from noreply@example.com
			subject "Your sign-in link"
			template /etc/caddy/magic.html
			spool_dir /var/spool/caddy-auth
			smtp_host smtp.example.com:587
			smtp_username user
			smtp_password secret
		}

		approved {
			# handler chain for authenticated requests
		}

		denied {
			# handler chain for rejected requests
		}
	}

	respond `
		<!doctype html>
		<html><body>
			<h1>Sign in</h1>
			{{authenticate .Req}}
		</body></html>
	` 200
}
```

### `authenticate` subdirectives

| Directive         | Meaning                                                        |
| ----------------- | -------------------------------------------------------------- |
| `base_path`       | Mount point for login/callback/magic routes (default `/auth`). |
| `cookie_name`     | Session cookie name (default `caddy_auth`).                    |
| `cookie_key`      | Comma-separated key material (base64, hex, or 32 raw bytes).   |
| `session_ttl`     | Session lifetime (default `24h`).                              |
| `login_css`       | URL/path to a stylesheet, a file path, or inline CSS.          |
| `denied_redirect` | Where denied requests go by default (default `/`).            |
| `claim`           | Global allow rule: `email_domain ...` or `email ...`.          |
| `provider`        | A named OAuth2/OIDC provider block.                            |
| `email`           | Magic-link email block.                                        |
| `approved`        | Handler chain to run for authenticated requests.               |
| `denied`          | Handler chain to run for rejected requests.                    |

### `provider` subdirectives

`issuer`, `authorize_url`, `token_url`, `userinfo_url`, `client_id`,
`client_secret`, `scopes`, `redirect_uri`, `gis_popup`, `claim`. The provider
named `google` defaults to GIS popup mode.

`authorize_url` is the IdP's OAuth2 authorization endpoint (the URL the user is
sent to); it is unrelated to app-level authorization.

### `email` subdirectives

`enabled`, `ttl`, `from`, `subject`, `template`, `spool_dir`, `smtp_host`,
`smtp_username`, `smtp_password`. Delivery uses `spool_dir` (write `.eml`
files) or `smtp_host` (SMTP send); one is required when enabled.

## Template directive

`{{authenticate}}` renders the sign-in UI (provider buttons, Google GIS markup,
and the magic-link form). It accepts an optional request and inline CSS:

```gotemplate
{{authenticate .Req}}
{{authenticate .Req ".caddy-auth-btn { background:#111; color:#fff; }"}}
{{authenticate}}
```

With `.Req` it derives the callback host, scheme, and `return_to` from the
request; with no arguments it falls back to the first configured instance.

## Magic links

Tokens are AES-256-GCM sealed (`nonce || ciphertext`, base64url) over a
newline-joined payload of `salt`, expiry, email, and a sanitized relative
`return_to`, with additional authenticated data `magic_link`. `return_to` is
forced to a same-origin relative path; control characters are rejected to block
header injection.

## Session and claims

On success the handler writes a session cookie and exposes request variables:
`http.vars.auth.approved`, `.event`, `.provider`, `.subject`, `.email`, and
`.denied_reason`. Claim rules (`email`, `email_domain`) are enforced to decide
whether a delegatable identity is acceptable; richer app-level authorization
belongs to other plugins.

## Layout

- Root `authenticate.go` blank-imports `pkg/authenticate` so `init()` runs.
- `pkg/authenticate` holds the module, Caddyfile parser, handler, and the
  `{{authenticate}}` template function.
- `pkg/authenticateview` renders the sign-in HTML.
- `pkg/magic` implements AES-256-GCM tokens, URL sanitization, and delivery.
- `test/unit.sh` runs `gofmt`/`go vet`/`go test` in the builder image.
- `test/e2e.sh` runs the image built by `build.sh` against fixtures.

## Build and test

```sh
sh test/unit.sh
./build.sh
sh test/e2e.sh
```

All Go tooling runs inside `caddy:2.11.9-builder-alpine`; no host toolchain is
used.