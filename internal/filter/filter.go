package filter

import (
	"path"
	"regexp"
	"strings"

	"github.com/fafuehx/audit-code/internal/entropy"
	"github.com/fafuehx/audit-code/internal/model"
)

var (
	uuidRe     = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	sriHashRe  = regexp.MustCompile(`^sha(?:256|384|512)-[A-Za-z0-9+/=]{20,}$`)
	envVarRe   = regexp.MustCompile(`^\$\{?[A-Za-z_][A-Za-z0-9_]*\}?$`)
	templateRe = regexp.MustCompile(`^\{\{.*\}\}$|^<%.*%>$|^<[^>]{1,40}>$|^%[A-Za-z0-9_]+%$`)
	envCallRe  = regexp.MustCompile(`(?i)(?:process\.env\.|os\.getenv|os\.environ|system\.getenv|env\[|\$_env|\$_server|config\.get|viper\.get|secrets\.|@value\()`)
)

// isRepeatedChar returns true if s has length >= 5 and consists solely of a single repeated byte.
func isRepeatedChar(s string) bool {
	if len(s) < 5 {
		return false
	}
	first := s[0]
	for i := 1; i < len(s); i++ {
		if s[i] != first {
			return false
		}
	}
	return true
}

// Exact lowercase placeholder strings that are never real secrets.
var exactPlaceholders = map[string]struct{}{
	"password": {}, "passwd": {}, "secret": {}, "changeme": {}, "change_me": {}, "change-me": {},
	"placeholder": {}, "example": {}, "sample": {}, "dummy": {}, "test": {}, "testing": {},
	"none": {}, "null": {}, "undefined": {}, "empty": {}, "todo": {}, "fixme": {},
	"replace_me": {}, "replace-me": {}, "insert_here": {}, "your_password": {}, "your-password": {},
	"your_password_here": {}, "your_api_key": {}, "your-api-key": {}, "your_api_key_here": {},
	"your_secret": {}, "your_secret_key": {}, "your_token": {}, "your_token_here": {},
	"my_secret_key": {}, "my_password": {}, "default": {}, "localhost": {}, "true": {}, "false": {},
	"redacted": {}, "masked": {}, "secret_value": {}, "api_key_here": {}, "token_here": {},
}

// Substrings indicating intentional placeholder / documentation examples.
var placeholderSubstrings = []string{
	"your_api_key", "your-api-key", "your_secret", "your-secret",
	"your_password", "your-password", "your_token", "your-token",
	"replace_with", "replace-with", "insert_your", "enter_your",
	"placeholder", "changeme", "example_key", "example-key",
	"example_secret", "example_token", "dummy_key", "dummy_secret",
	"dummy_password", "fake_key", "fake_token", "fake_password",
	"xxxx", "****", "00000000", "11111111", "aaaaaaaa",
	"<your", "<secret", "<password", "<token", "<api",
}

// HasInlineIgnore returns true if the current line contains `auditcode:ignore`
// or the previous line contains `auditcode:ignore-next-line`.
func HasInlineIgnore(prevLine, currentLine string) bool {
	if strings.Contains(strings.ToLower(currentLine), "auditcode:ignore") {
		return true
	}
	if prevLine != "" && strings.Contains(strings.ToLower(prevLine), "auditcode:ignore-next-line") {
		return true
	}
	return false
}

// IsTestOrDocPath identifies test, fixture, mock, or documentation file paths.
func IsTestOrDocPath(relPath string) bool {
	lower := strings.ToLower(strings.ReplaceAll(relPath, "\\", "/"))
	base := path.Base(lower)

	if strings.HasSuffix(base, "_test.go") ||
		strings.HasSuffix(base, ".test.ts") || strings.HasSuffix(base, ".test.tsx") ||
		strings.HasSuffix(base, ".test.js") || strings.HasSuffix(base, ".test.jsx") ||
		strings.HasSuffix(base, ".spec.ts") || strings.HasSuffix(base, ".spec.tsx") ||
		strings.HasSuffix(base, ".spec.js") || strings.HasSuffix(base, ".spec.jsx") ||
		strings.HasPrefix(base, "test_") ||
		base == "readme.md" || strings.HasSuffix(base, ".md") {
		return true
	}

	segments := strings.Split(lower, "/")
	for _, seg := range segments[:len(segments)-1] {
		switch seg {
		case "test", "tests", "__tests__", "spec", "specs", "mock", "mocks", "fixtures", "docs", "doc", "examples":
			return true
		}
	}
	return false
}

// IsEnvOrTemplateReference checks if the extracted value or assignment RHS reads
// dynamically from an environment variable or template placeholder.
func IsEnvOrTemplateReference(val, fullLine string) bool {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return true
	}
	if envVarRe.MatchString(trimmed) || templateRe.MatchString(trimmed) {
		return true
	}
	if strings.Contains(trimmed, "${") && strings.Contains(trimmed, "}") {
		return true
	}
	if envCallRe.MatchString(trimmed) {
		return true
	}
	// If the value is unquoted in the line and wrapped in an env call (e.g., password = os.Getenv("DB_PASSWORD"))
	if idx := strings.Index(fullLine, trimmed); idx > 0 {
		prefix := fullLine[:idx]
		if envCallRe.MatchString(prefix) {
			// Ensure we're inside a function call argument rather than an unrelated comment.
			if strings.Count(prefix, "(") > strings.Count(prefix, ")") {
				return true
			}
		}
	}
	return false
}

// IsFalsePositive evaluates whether candidate value checkVal is a known dummy/non-secret.
// Returns (true, reason) when the match should be suppressed.
func IsFalsePositive(checkVal string, fullLine string, category model.Category, isGeneric bool) (bool, string) {
	trimmed := strings.TrimSpace(checkVal)
	if trimmed == "" {
		return true, "empty"
	}
	if IsEnvOrTemplateReference(trimmed, fullLine) {
		return true, "env_or_template_ref"
	}

	lower := strings.ToLower(trimmed)
	if _, ok := exactPlaceholders[lower]; ok {
		return true, "exact_placeholder"
	}
	if isRepeatedChar(trimmed) {
		return true, "repeated_character"
	}
	for _, sub := range placeholderSubstrings {
		if strings.Contains(lower, sub) {
			return true, "placeholder_substring"
		}
	}

	// Non-secret high-entropy patterns (primarily guard generic/password rules).
	if isGeneric || category == model.CategoryPassword {
		if uuidRe.MatchString(trimmed) {
			return true, "uuid"
		}
		if sriHashRe.MatchString(trimmed) {
			return true, "sri_hash"
		}
		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") {
			if !strings.Contains(trimmed, "@") {
				return true, "public_url"
			}
		}
		if strings.HasPrefix(lower, "data:image/") {
			return true, "data_uri"
		}
		if strings.Contains(trimmed, "/") && strings.Count(trimmed, "/") >= 2 && !strings.Contains(trimmed, "=") && len(trimmed) < 64 {
			// Likely a filesystem or URL path (e.g., "/var/run/secrets/db_password")
			if strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "./") || strings.HasPrefix(trimmed, "../") {
				return true, "file_path"
			}
		}
	}

	// Well-known AWS documentation example key ID (AKIAIOSFODNN7EXAMPLE).
	if trimmed == "AKIAIOSFODNN7EXAMPLE" || trimmed == "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" {
		return true, "aws_official_doc_example"
	}

	return false, ""
}

// ScoreConfidence calculates confidence label and 0.0-1.0 score from rule specificity,
// entropy margin, and file context.
func ScoreConfidence(isGeneric bool, eval entropy.Evaluation, useEntropy bool, isTestFile bool) (model.Confidence, float64) {
	score := 0.85
	if !isGeneric {
		score = 0.94
	} else {
		score = 0.72
	}

	if useEntropy && eval.Threshold > 0 {
		margin := eval.Entropy - eval.Threshold
		if margin >= 0.6 {
			score += 0.14
		} else if margin >= 0.25 {
			score += 0.08
		} else if margin < 0.1 {
			score -= 0.05
		}
	}

	if isTestFile {
		score -= 0.25
	}

	if score > 0.99 {
		score = 0.99
	}
	if score < 0.20 {
		score = 0.20
	}

	switch {
	case score >= 0.80:
		return model.ConfidenceHigh, round2(score)
	case score >= 0.55:
		return model.ConfidenceMedium, round2(score)
	default:
		return model.ConfidenceLow, round2(score)
	}
}

func round2(v float64) float64 {
	if v < 0 {
		return 0
	}
	return float64(int(v*100+0.5)) / 100
}
