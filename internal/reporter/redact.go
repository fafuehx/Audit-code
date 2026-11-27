package reporter

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/fafuehx/audit-code/internal/model"
)

// Fingerprinter produces brute-force-resistant keyed HMAC-SHA256 fingerprints.
// Instead of hashing raw secrets directly with unsalted SHA-256, it binds the
// finding to (ruleID, filePath, secret) with a 256-bit local key and truncates
// to 16 hex characters.
type Fingerprinter struct {
	key []byte
}

// NewEphemeralFingerprinter creates a Fingerprinter backed by a random 32-byte key.
func NewEphemeralFingerprinter() *Fingerprinter {
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		// Fallback to non-empty deterministic slice only if OS RNG somehow failed.
		copy(k, []byte("auditcode-ephemeral-fallback-k"))
	}
	return &Fingerprinter{key: k}
}

// NewKeyedFingerprinter creates a Fingerprinter using an explicit key (for tests or baseline mode).
func NewKeyedFingerprinter(key []byte) *Fingerprinter {
	cp := append([]byte(nil), key...)
	return &Fingerprinter{key: cp}
}

// LoadOrCreateKeyedFingerprinter loads a persistent 32-byte local HMAC key from keyPath,
// creating it with restrictive 0600 permissions if it does not yet exist.
// Falls back to an ephemeral key if keyPath is empty or unwritable.
func LoadOrCreateKeyedFingerprinter(keyPath string) *Fingerprinter {
	if strings.TrimSpace(keyPath) == "" {
		return NewEphemeralFingerprinter()
	}
	if raw, err := os.ReadFile(keyPath); err == nil {
		if decoded, err := hex.DecodeString(strings.TrimSpace(string(raw))); err == nil && len(decoded) >= 32 {
			return NewKeyedFingerprinter(decoded[:32])
		}
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return NewEphemeralFingerprinter()
	}
	if err := os.MkdirAll(filepath.Dir(keyPath), 0o700); err == nil {
		_ = os.WriteFile(keyPath, []byte(hex.EncodeToString(k)), 0o600)
	}
	return NewKeyedFingerprinter(k)
}

// Fingerprint computes `acfp_<16hex>` for a finding.
func (f *Fingerprinter) Fingerprint(ruleID, filePath, secret string) string {
	mac := hmac.New(sha256.New, f.key)
	mac.Write([]byte(ruleID))
	mac.Write([]byte{0})
	mac.Write([]byte(filePath))
	mac.Write([]byte{0})
	mac.Write([]byte(secret))
	sum := mac.Sum(nil)
	return "acfp_" + hex.EncodeToString(sum[:8])
}

var jdbcPwdMaskRe = regexp.MustCompile(`(?i)(password=)([^\s;&'"` + "`" + `]+)`)
var dsnPwdMaskRe = regexp.MustCompile(`(?i)(\b(?:password|pwd)\s*=\s*)([^;\r\n'"` + "`" + `]+)`)

// MaskSecret redacts a raw secret according to its category so sensitive values
// are never displayed verbatim in reports or UI payloads.
func MaskSecret(secret string, category model.Category) string {
	switch category {
	case model.CategoryPrivateKey:
		if idx := strings.Index(secret, "-----"); idx != -1 {
			if end := strings.Index(secret[idx+5:], "-----"); end != -1 {
				header := secret[idx : idx+5+end+5]
				return header + " [REDACTED]"
			}
		}
		return "[REDACTED PRIVATE KEY]"

	case model.CategoryDatabase:
		return maskDatabaseSecret(secret)

	case model.CategoryPassword:
		n := len(secret)
		if n <= 8 {
			return "********"
		}
		return secret[:1] + "******" + secret[n-1:]

	default: // API keys and tokens
		n := len(secret)
		if n < 12 {
			return "********"
		}
		if n < 18 {
			return secret[:3] + "********" + secret[n-2:]
		}
		return secret[:4] + "************" + secret[n-4:]
	}
}

func maskDatabaseSecret(raw string) string {
	// URI form: scheme://user:pass@host/db
	if strings.Contains(raw, "://") && strings.Contains(raw, "@") {
		if u, err := url.Parse(raw); err == nil && u.User != nil {
			if pw, ok := u.User.Password(); ok && pw != "" {
				// Replace only the password occurrence in userinfo.
				schemeIdx := strings.Index(raw, "://")
				atIdx := strings.LastIndex(raw, "@")
				if schemeIdx != -1 && atIdx > schemeIdx {
					userInfo := raw[schemeIdx+3 : atIdx]
					if colon := strings.Index(userInfo, ":"); colon != -1 {
						return raw[:schemeIdx+3] + userInfo[:colon+1] + "****" + raw[atIdx:]
					}
				}
			}
		}
		// Fallback string masking for URIs with unescaped chars
		schemeIdx := strings.Index(raw, "://")
		atIdx := strings.LastIndex(raw, "@")
		if schemeIdx != -1 && atIdx > schemeIdx {
			userInfo := raw[schemeIdx+3 : atIdx]
			if colon := strings.Index(userInfo, ":"); colon != -1 {
				return raw[:schemeIdx+3] + userInfo[:colon+1] + "****" + raw[atIdx:]
			}
		}
	}
	if jdbcPwdMaskRe.MatchString(raw) {
		return jdbcPwdMaskRe.ReplaceAllString(raw, "${1}****")
	}
	if dsnPwdMaskRe.MatchString(raw) {
		return dsnPwdMaskRe.ReplaceAllString(raw, "${1}****")
	}
	return "********"
}

// MaskLine replaces every occurrence of rawSecret within a code line with maskedSecret.
func MaskLine(line, rawSecret, maskedSecret string) string {
	if rawSecret == "" {
		return line
	}
	return strings.ReplaceAll(line, rawSecret, maskedSecret)
}
