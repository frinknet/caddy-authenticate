// Package authenticate registers the Caddy authenticate module and its
// {{authenticate}} template function. It is imported for its side effects so
// the module init() functions run in an xcaddy build.
package authenticate

import (
	_ "github.com/frinknet/caddy-authenticate/pkg/authenticate"
)
