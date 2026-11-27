// Package magic implements the passwordless email "magic link" flow:
// AES-256-GCM sealed tokens, relative-URL sanitization, and email delivery
// via an SMTP host or a spool directory.
package magic

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/smtp"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const magicAAD = "magic_link"

// Config holds the email/magic-link settings for the authenticate module.
type Config struct {
	Enabled      bool          `json:"enabled,omitempty"`
	TTL          time.Duration `json:"ttl,omitempty"`
	From         string        `json:"from,omitempty"`
	Subject      string        `json:"subject,omitempty"`
	TemplatePath string        `json:"template_path,omitempty"`
	SpoolDir     string        `json:"spool_dir,omitempty"`
	SMTPHost     string        `json:"smtp_host,omitempty"`
	SMTPUsername string        `json:"smtp_username,omitempty"`
	SMTPPassword string        `json:"smtp_password,omitempty"`
}

// Payload is the decrypted contents of a magic token.
type Payload struct {
	Salt      string
	ExpiresAt time.Time
	Email     string
	ReturnTo  string
}

// SanitizeRelativeURL forces raw to a same-origin relative path, rejecting
// protocol-relative, backslash, and control-character inputs.
func SanitizeRelativeURL(raw string) string {
	if raw == "" || !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") || strings.HasPrefix(raw, `/\`) {
		return "/"
	}
	if strings.ContainsAny(raw, "\r\n\x00") {
		return "/"
	}
	return raw
}

// HasControlChars reports whether s contains CR, LF, or NUL.
func HasControlChars(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

// SealMagicToken encrypts a magic payload with key (must be 32 bytes) and
// returns a base64url token of nonce||ciphertext.
func SealMagicToken(key []byte, email, returnTo string, ttl time.Duration) (string, error) {
	if len(key) != 32 {
		return "", errors.New("magic token key must be 32 bytes")
	}
	if HasControlChars(email) || HasControlChars(returnTo) {
		return "", errors.New("invalid control characters in magic payload")
	}

	saltBuf := make([]byte, 12)
	if _, err := io.ReadFull(rand.Reader, saltBuf); err != nil {
		return "", err
	}
	salt := base64.RawURLEncoding.EncodeToString(saltBuf)
	expUnix := time.Now().Add(ttl).Unix()
	safeReturn := SanitizeRelativeURL(returnTo)

	plaintext := strings.Join([]string{
		salt,
		strconv.FormatInt(expUnix, 10),
		email,
		safeReturn,
	}, "\n")

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}

	ciphertext := gcm.Seal(nil, nonce, []byte(plaintext), []byte(magicAAD))
	wire := append(nonce, ciphertext...)
	return base64.RawURLEncoding.EncodeToString(wire), nil
}

// OpenMagicToken decrypts and validates a token produced by SealMagicToken.
func OpenMagicToken(key []byte, token string) (*Payload, error) {
	if len(key) != 32 {
		return nil, errors.New("magic token key must be 32 bytes")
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
		return nil, errors.New("malformed magic token")
	}

	nonce, ciphertext := wire[:nonceSize], wire[nonceSize:]
	plainBytes, err := gcm.Open(nil, nonce, ciphertext, []byte(magicAAD))
	if err != nil {
		return nil, err
	}

	parts := strings.SplitN(string(plainBytes), "\n", 4)
	if len(parts) != 4 {
		return nil, errors.New("invalid magic token fields")
	}

	expUnix, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil {
		return nil, errors.New("invalid magic token expiration")
	}

	expTime := time.Unix(expUnix, 0)
	if time.Now().After(expTime) {
		return nil, errors.New("magic token expired")
	}

	return &Payload{
		Salt:      parts[0],
		ExpiresAt: expTime,
		Email:     parts[2],
		ReturnTo:  SanitizeRelativeURL(parts[3]),
	}, nil
}

// DeliverMagicEmail sends an HTML email via the spool directory (writes a
// .eml file) or an SMTP host, whichever is configured.
func DeliverMagicEmail(cfg Config, to, subject, body string) error {
	if HasControlChars(cfg.From) || HasControlChars(to) || HasControlChars(subject) {
		return errors.New("header injection blocked in email fields")
	}

	msg := []byte(fmt.Sprintf(
		"From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=\"UTF-8\"\r\n\r\n%s\r\n",
		cfg.From, to, subject, body,
	))

	if cfg.SpoolDir != "" {
		if err := os.MkdirAll(cfg.SpoolDir, 0o700); err != nil {
			return err
		}
		tmpFile, err := os.CreateTemp(cfg.SpoolDir, ".msg-*.tmp")
		if err != nil {
			return err
		}
		tmpName := tmpFile.Name()
		if _, err := tmpFile.Write(msg); err != nil {
			tmpFile.Close()
			os.Remove(tmpName)
			return err
		}
		if err := tmpFile.Close(); err != nil {
			os.Remove(tmpName)
			return err
		}
		finalName := filepath.Join(cfg.SpoolDir, fmt.Sprintf("%d-%s.eml", time.Now().UnixNano(), filepath.Base(tmpName)))
		return os.Rename(tmpName, finalName)
	}

	if cfg.SMTPHost != "" {
		host := cfg.SMTPHost
		if colon := strings.LastIndex(host, ":"); colon != -1 {
			host = host[:colon]
		}
		var auth smtp.Auth
		if cfg.SMTPUsername != "" {
			auth = smtp.PlainAuth("", cfg.SMTPUsername, cfg.SMTPPassword, host)
		}
		return smtp.SendMail(cfg.SMTPHost, auth, cfg.From, []string{to}, msg)
	}

	return errors.New("no email delivery target configured (spool_dir or smtp_host required)")
}
