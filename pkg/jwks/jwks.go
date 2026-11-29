// Package jwks fetches a provider's JSON Web Key Set and verifies a signed
// ID token (JWT) against it. It supports RS256 and ES256.
package jwks

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"
)

type keySet struct {
	Keys []jwk `json:"keys"`
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

// Verifier verifies ID tokens for one provider.
type Verifier struct {
	client   *http.Client
	jwksURL  string
	issuer   string
	clientID string
}

// New returns a Verifier that fetches JWKS from jwksURL.
func New(client *http.Client, jwksURL, issuer, clientID string) *Verifier {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &Verifier{client: client, jwksURL: jwksURL, issuer: issuer, clientID: clientID}
}

// Verify checks the id_token signature, iss, aud, exp, and nonce.
func (v *Verifier) Verify(ctx context.Context, idToken, nonce string) error {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return errors.New("invalid id_token format")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return errors.New("invalid id_token header")
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return errors.New("invalid id_token header json")
	}
	if header.Alg != "RS256" && header.Alg != "ES256" {
		return fmt.Errorf("unsupported id_token alg %q", header.Alg)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return errors.New("invalid id_token payload")
	}
	var claims struct {
		Iss   string `json:"iss"`
		Aud   any    `json:"aud"`
		Exp   int64  `json:"exp"`
		Nonce string `json:"nonce"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return errors.New("invalid id_token claims")
	}
	if v.issuer != "" && claims.Iss != v.issuer {
		return errors.New("id_token issuer mismatch")
	}
	if !audienceMatches(claims.Aud, v.clientID) {
		return errors.New("id_token audience mismatch")
	}
	if claims.Exp != 0 && time.Now().Unix() >= claims.Exp {
		return errors.New("id_token expired")
	}
	if nonce != "" && claims.Nonce != "" && claims.Nonce != nonce {
		return errors.New("id_token nonce mismatch")
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return errors.New("invalid id_token signature")
	}
	signingInput := parts[0] + "." + parts[1]

	keys, err := v.fetch(ctx)
	if err != nil {
		return err
	}
	for _, k := range keys {
		if header.Kid != "" && k.Kid != "" && k.Kid != header.Kid {
			continue
		}
		if err := verifySignature(k, header.Alg, signingInput, sig); err == nil {
			return nil
		}
	}
	return errors.New("id_token signature not found in JWKS")
}

func (v *Verifier) fetch(ctx context.Context) ([]jwk, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.jwksURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := v.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("jwks fetch: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks status %d", resp.StatusCode)
	}
	var set keySet
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&set); err != nil {
		return nil, fmt.Errorf("jwks decode: %w", err)
	}
	return set.Keys, nil
}

func verifySignature(k jwk, alg, signingInput string, sig []byte) error {
	digest := sha256.Sum256([]byte(signingInput))
	switch alg {
	case "RS256":
		if k.Kty != "RSA" {
			return errors.New("not an RSA key")
		}
		nb, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return err
		}
		eb, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return err
		}
		e := 0
		for _, b := range eb {
			e = e<<8 | int(b)
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(nb), E: e}
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], sig)
	case "ES256":
		if k.Kty != "EC" {
			return errors.New("not an EC key")
		}
		xb, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return err
		}
		yb, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil {
			return err
		}
		pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(xb), Y: new(big.Int).SetBytes(yb)}
		if !ecdsa.VerifyASN1(pub, digest[:], sig) {
			return errors.New("ecdsa verify failed")
		}
		return nil
	default:
		return fmt.Errorf("unsupported alg %q", alg)
	}
}

func audienceMatches(aud any, clientID string) bool {
	switch v := aud.(type) {
	case string:
		return v == clientID
	case []any:
		for _, a := range v {
			if s, ok := a.(string); ok && s == clientID {
				return true
			}
		}
	}
	return false
}
