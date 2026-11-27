package server

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
)

const TokenHeader = "X-AuditCode-Token"

// GenerateSessionToken returns a cryptographically random 256-bit hex token.
func GenerateSessionToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// SecurityConfig defines strict localhost hardening parameters.
type SecurityConfig struct {
	Port      int
	Token     string
	DevOrigin string // optional explicit origin (e.g., http://localhost:5173) during Vite dev
}

// SecurityMiddleware enforces:
// 1. Strict Host header validation (anti-DNS-rebinding).
// 2. Strict Origin validation (anti-CSRF).
// 3. Per-launch random session token verification on all /api/* routes.
// 4. Hardened HTTP response security headers.
func SecurityMiddleware(cfg SecurityConfig, next http.Handler) http.Handler {
	allowedHosts := map[string]struct{}{
		fmt.Sprintf("127.0.0.1:%d", cfg.Port): {},
		fmt.Sprintf("localhost:%d", cfg.Port): {},
		fmt.Sprintf("[::1]:%d", cfg.Port):     {},
	}
	if cfg.Port == 80 {
		allowedHosts["127.0.0.1"] = struct{}{}
		allowedHosts["localhost"] = struct{}{}
	}

	allowedOrigins := map[string]struct{}{
		fmt.Sprintf("http://127.0.0.1:%d", cfg.Port): {},
		fmt.Sprintf("http://localhost:%d", cfg.Port): {},
		fmt.Sprintf("http://[::1]:%d", cfg.Port):     {},
	}
	if cfg.DevOrigin != "" {
		allowedOrigins[strings.TrimRight(cfg.DevOrigin, "/")] = struct{}{}
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Apply defense-in-depth security headers.
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy",
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")

		// 1. Anti-DNS-Rebinding: reject any unexpected Host header.
		host := strings.ToLower(strings.TrimSpace(r.Host))
		if _, ok := allowedHosts[host]; !ok {
			writeJSONError(w, http.StatusForbidden, "forbidden: invalid Host header")
			return
		}

		// 2. Origin verification (when Origin header is supplied by browser).
		origin := strings.TrimRight(strings.TrimSpace(r.Header.Get("Origin")), "/")
		if origin != "" {
			if _, ok := allowedOrigins[origin]; !ok {
				writeJSONError(w, http.StatusForbidden, "forbidden: disallowed Origin")
				return
			}
			if cfg.DevOrigin != "" && origin == strings.TrimRight(cfg.DevOrigin, "/") {
				w.Header().Set("Access-Control-Allow-Origin", origin)
				w.Header().Set("Vary", "Origin")
				w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
				w.Header().Set("Access-Control-Allow-Headers", "Content-Type, "+TokenHeader)
			}
		}

		// Allow CORS preflight only when Origin was already verified above.
		if r.Method == http.MethodOptions && strings.HasPrefix(r.URL.Path, "/api/") {
			w.WriteHeader(http.StatusNoContent)
			return
		}

		// 3. Session token enforcement for all /api/* routes.
		if strings.HasPrefix(r.URL.Path, "/api/") {
			provided := r.Header.Get(TokenHeader)
			if !constantTimeTokenMatch(provided, cfg.Token) {
				writeJSONError(w, http.StatusUnauthorized, "unauthorized: missing or invalid session token")
				return
			}
			w.Header().Set("Cache-Control", "no-store")
		}

		next.ServeHTTP(w, r)
	})
}

func constantTimeTokenMatch(a, b string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
