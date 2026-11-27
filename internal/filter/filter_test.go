package filter

import (
	"testing"

	"github.com/fafuehx/audit-code/internal/model"
)

func TestFalsePositiveSuppression(t *testing.T) {
	cases := []struct {
		name      string
		val       string
		line      string
		cat       model.Category
		isGeneric bool
		wantFP    bool
	}{
		{"env_placeholder", "${DB_PASSWORD}", `url := "postgres://u:${DB_PASSWORD}@h/db"`, model.CategoryDatabase, false, true},
		{"process_env", "process.env.API_KEY", `const apiKey = process.env.API_KEY`, model.CategoryAPIKey, true, true},
		{"os_getenv", "DB_PASS", `password := os.Getenv("DB_PASS")`, model.CategoryPassword, true, true},
		{"placeholder_text", "your_api_key_here", `api_key = "your_api_key_here"`, model.CategoryAPIKey, true, true},
		{"uuid_generic", "550e8400-e29b-41d4-a716-446655440000", `api_key = "550e8400-e29b-41d4-a716-446655440000"`, model.CategoryAPIKey, true, true},
		{"sri_hash", "sha384-oqVuAfXRKap7fdgcCY5uykM6+R9GqQ8K/uxy9rx7HNQlGYl1kPzQho1wx4JwY8wC", `secret_key = "sha384-..."`, model.CategoryAPIKey, true, true},
		{"aws_doc_example", "AKIAIOSFODNN7EXAMPLE", `key = "AKIAIOSFODNN7EXAMPLE"`, model.CategoryAPIKey, false, true},
		{"real_strong_password", "M@ilRelay#2026!Strong9", `smtp_password = "M@ilRelay#2026!Strong9"`, model.CategoryPassword, true, false},
		{"real_aws_synthetic", "AKIAZ7X9Q2M4N8P1R5T3", `aws_key = "AKIAZ7X9Q2M4N8P1R5T3"`, model.CategoryAPIKey, false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, reason := IsFalsePositive(tc.val, tc.line, tc.cat, tc.isGeneric)
			if got != tc.wantFP {
				t.Fatalf("IsFalsePositive(%q) = %v (reason=%q), want %v", tc.val, got, reason, tc.wantFP)
			}
		})
	}
}

func TestInlineIgnoreAndTestPathDetection(t *testing.T) {
	if !HasInlineIgnore("", `token := "abc" // auditcode:ignore`) {
		t.Fatal("expected inline auditcode:ignore to be detected")
	}
	if !HasInlineIgnore("// auditcode:ignore-next-line", `token := "abc"`) {
		t.Fatal("expected auditcode:ignore-next-line to be detected")
	}
	if HasInlineIgnore("// regular comment", `token := "abc"`) {
		t.Fatal("regular comment should not suppress line")
	}

	if !IsTestOrDocPath("pkg/auth/login_test.go") {
		t.Fatal("expected *_test.go to be classified as test path")
	}
	if !IsTestOrDocPath("web/src/__tests__/app.spec.ts") {
		t.Fatal("expected __tests__ path to be classified as test path")
	}
	if IsTestOrDocPath("internal/auth/service.go") {
		t.Fatal("production source file should not be classified as test path")
	}
}
