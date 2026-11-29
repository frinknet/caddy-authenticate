# caddy-authenticate

A Caddy v2 plugin that authenticates users by delegating to external identity
providers: OAuth2/OIDC providers, Google Identity Services popup login, and
passwordless email magic links. App-level authorization is left to other
plugins; this one only establishes identity and exposes it to the request.

It renders a sign-in UI through a single Caddy `{{authenticate}}` template
directive and drops allow/deny hooks around the rest of the route.

> Status: the module, Caddyfile parser, `{{authenticate}}` renderer, OAuth2/OIDC
> authorization-code callback, Google Identity Services popup callback, signed
> state, magic-link tokens, and claim checks are implemented and unit-tested.
> authenticate only performs the authentication handshake and hands off; it does
> no session cookie, token, or session management (that is cguard's job); see
> `BACKLOG.md`.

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
		login_css /etc/caddy/auth.css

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
| `authenticate`    | Name of the short-lived HttpOnly OAuth state cookie (default `caddy_authenticate`). |
| `login_css`       | URL/path to a stylesheet, a file path, or inline CSS.          |
| `claim`           | Global allow rule: `email_domain ...` or `email ...`.          |
| `provider`        | A named OAuth2/OIDC provider block.                            |
| `email`           | Magic-link email block.                                        |
| `approved`        | Handler chain to run for a verified identity.                  |
| `denied`          | Handler chain to run for a rejected identity.                  |

### `provider` subdirectives

`issuer`, `authorize_url`, `token_url`, `userinfo_url`, `client_id`,
`client_secret`, `scopes`, `redirect_uri`, `gis_popup`, `claim`. The provider
named `google` defaults to GIS popup mode.

`authorize_url` is the IdP's OAuth2 authorization endpoint (the URL the user is
sent to); it is unrelated to app-level authorization. For non-GIS providers,
`/auth/login?provider=<name>` redirects to that endpoint with a signed `state`;
`/auth/callback` verifies the state, exchanges the code at `token_url`, loads
`userinfo_url`, and applies claim rules.

For GIS providers, the sign-in page loads the Google script and posts
`id_token` plus `g_csrf_token` to `/auth/callback?provider=<name>`. The callback
verifies the CSRF double-submit cookie, verifies the ID token against the
provider JWKS (`iss`, `aud`, `exp`, signature), fails closed on missing
`email_verified`, applies claim rules, and hands off. Each GIS provider gets its
own `data-login_uri`, so multiple GIS providers do not collide.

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

## OAuth2 state

The authorization-code flow uses a short-lived AES-256-GCM state token sealed
`return_to`, an expiry, and a random session id (`sid`). `/login` sets the
`sid` in a short-lived HttpOnly `state` cookie (`authenticate`, default
`caddy_authenticate`); `/callback` requires the cookie to match the `sid` sealed
in the state before exchanging the code. This is the standard OAuth2 CSRF
check, done entirely server-side with no client-side code. The callback rejects
missing, tampered, expired, or cookie-mismatched state.

`email_verified` is fail-closed: a provider that omits the claim is denied.

### PKCE and ID-token verification

`/login` generates a PKCE `code_verifier`, seals it (plus an OIDC `nonce`) into
the state, and sends `code_challenge` (S256) to the IdP. `/callback` sends
`code_verifier` at the token exchange, so an intercepted `code` is useless
without the verifier. When the token response includes an `id_token`, it is
verified against the provider's JWKS (`jwks_url` from discovery): signature
(RS256/ES256), `iss`, `aud`, `exp`, and `nonce`.

## Handshake, not session

authenticate performs only the authentication handshake: it renders the sign-in
UI, runs the OIDC `/callback` (exchange the auth code for a token, call
userinfo, verify the email) or the magic-link verify, checks claims, and hands
off. It does **no** session cookie, token, or session management, and keeps no
database. The OIDC token is used once in-flight to verify identity and is never
stored. The only cookie it writes is the short-lived OAuth state cookie.

The handshake routes are `/login`, `/callback`, `/magic/*`, and `/logout`.
Logout clears the handshake vars and the OAuth state cookie, then falls through
to `next`; every other path passes straight to `next`. Gating and session
cookies are cguard's job (`cryptocookie` / `cryptocheck`).

On a verified identity it sets request variables: `http.vars.auth.approved`,
`.event`, `.provider`, `.subject`, `.email`, `.return_to`, and
`.denied_reason`, then runs the `approved` or `denied` handler chain. Claim
rules (`email`, `email_domain`) decide whether a verified email is acceptable;
richer app-level authorization belongs to other plugins.

## Layout

- Root `authenticate.go` blank-imports `pkg/authenticate` so `init()` runs.
- `pkg/authenticate` holds the module, Caddyfile parser, handler, and the
  `{{authenticate}}` template function.
- `pkg/authenticateview` renders the sign-in HTML.
- `pkg/magic` implements AES-256-GCM tokens, URL sanitization, and delivery.
- `pkg/oauthstate` seals and opens the OAuth2 authorization-code state token.
- `pkg/jwks` fetches provider JWKS and verifies ID-token signatures.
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