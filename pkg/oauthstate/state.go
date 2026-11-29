// Package oauthstate seals the short-lived state value used by the OAuth2
// authorization-code flow. authenticate keeps no server-side session, so the
// state is self-contained and integrity-protected with the configured key.
//
// The state carries a random session id (sid). /login sets that sid in a
// short-lived HttpOnly cookie, and /callback requires the cookie to match the
// sid sealed in the state. This is the standard OAuth2 CSRF check, done
// entirely server-side with no client-side code.
package oauthstate

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"
)

const stateAAD = "oauth_state"

// State is the decrypted contents of an OAuth2 state token.
type State struct {
	Provider  string
	ReturnTo  string
	ExpiresAt time.Time
	SID       string
	Verifier  string
	Nonce     string
}

// Seal encrypts an OAuth2 state value with key (must be 32 bytes) and returns
// a base64url token of nonce||ciphertext.
func Seal(key []byte, provider, returnTo string, ttl time.Duration) (string, error) {
	return seal(key, provider, returnTo, "", "", "", ttl)
}

// SealWithSID is Seal plus a random session id used to bind the flow to the
// browser that started it.
func SealWithSID(key []byte, provider, returnTo string, ttl time.Duration) (string, error) {
	sid, err := randomSID()
	if err != nil {
		return "", err
	}
	return seal(key, provider, returnTo, sid, "", "", ttl)
}

// SealPKCE is SealWithSID plus a PKCE code_verifier and an OIDC nonce.
func SealPKCE(key []byte, provider, returnTo string, ttl time.Duration) (string, error) {
	sid, err := randomSID()
	if err != nil {
		return "", err
	}
	verifier, err := randomVerifier()
	if err != nil {
		return "", err
	}
	nonce, err := randomNonce()
	if err != nil {
		return "", err
	}
	return seal(key, provider, returnTo, sid, verifier, nonce, ttl)
}

// CodeChallenge returns the S256 code_challenge for the state's verifier.
func CodeChallenge(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func seal(key []byte, provider, returnTo, sid, verifier, nonce string, ttl time.Duration) (string, error) {
	if len(key) != 32 {
		return "", errors.New("oauth state key must be 32 bytes")
	}
	for _, v := range []string{provider, returnTo, sid, verifier, nonce} {
		if strings.ContainsAny(v, "\r\n\x00") {
			return "", errors.New("invalid control characters in oauth state")
		}
	}

	safeReturn := sanitizeRelativeURL(returnTo)
	expUnix := time.Now().Add(ttl).Unix()
	plaintext := strings.Join([]string{
		provider,
		strconv.FormatInt(expUnix, 10),
		safeReturn,
		sid,
		verifier,
		nonce,
	}, "\n")

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonceBuf := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonceBuf); err != nil {
		return "", err
	}

	ciphertext := gcm.Seal(nil, nonceBuf, []byte(plaintext), []byte(stateAAD))
	return base64.RawURLEncoding.EncodeToString(append(nonceBuf, ciphertext...)), nil
}

// Open decrypts and validates a token produced by Seal.
func Open(key []byte, token string) (*State, error) {
	if len(key) != 32 {
		return nil, errors.New("oauth state key must be 32 bytes")
	}

	wire, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil {
		return nil, err
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(wire) < nonceSize {
		return nil, errors.New("malformed oauth state")
	}

	nonce, ciphertext := wire[:nonceSize], wire[nonceSize:]
	plainBytes, err := gcm.Open(nil, nonce, ciphertext, []byte(stateAAD))
	if err != nil {
		return nil, err
	}

	parts := strings.SplitN(string(plainBytes), "\n", 6)
	if len(parts) != 6 {
		return nil, errors.New("invalid oauth state fields")
	}

	expUnix, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return nil, errors.New("invalid oauth state expiration")
	}

	expTime := time.Unix(expUnix, 0)
	if time.Now().After(expTime) {
		return nil, errors.New("oauth state expired")
	}

	return &State{
		Provider:  parts[0],
		ReturnTo:  sanitizeRelativeURL(parts[2]),
		ExpiresAt: expTime,
		SID:       parts[3],
		Verifier:  parts[4],
		Nonce:     parts[5],
	}, nil
}

func randomSID() (string, error) {
	buf := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func randomVerifier() (string, error) {
	buf := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func randomNonce() (string, error) {
	buf := make([]byte, 16)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func sanitizeRelativeURL(raw string) string {
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, `/\`) {
		return "/"
	}
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "/"
	}
	return raw
}
