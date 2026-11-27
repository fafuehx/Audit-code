package scanner

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fafuehx/audit-code/internal/model"
	"github.com/fafuehx/audit-code/internal/reporter"
)

func TestScanTestdataAllCategoriesAndFalsePositives(t *testing.T) {
	sc := New()
	root := filepath.Join("..", "..", "testdata")
	cfg := model.DefaultScanConfig()
	cfg.Target = root
	cfg.IncludeTests = true

	report, err := sc.ScanPath(context.Background(), "test_scan", "local", root, cfg, nil)
	if err != nil {
		t.Fatalf("ScanPath failed: %v", err)
	}
	if report.Status != model.StatusCompleted {
		t.Fatalf("expected completed status, got %s", report.Status)
	}

	// Ensure false_positives.go produced ZERO findings!
	for _, f := range report.Findings {
		if strings.HasSuffix(f.FilePath, "false_positives.go") {
			t.Errorf("unexpected false positive in false_positives.go line %d: rule=%s masked=%s", f.Line, f.RuleID, f.MaskedSecret)
		}
	}

	// Ensure all 4 core categories were detected.
	for _, cat := range []model.Category{
		model.CategoryAPIKey,
		model.CategoryPrivateKey,
		model.CategoryDatabase,
		model.CategoryPassword,
	} {
		if report.Summary.ByCategory[cat] == 0 {
			t.Errorf("expected at least 1 finding in category %q, got 0", cat)
		}
	}

	// Verify short 18-char random API key was caught via length-adaptive entropy!
	foundShortKey := false
	foundPEM := false
	for _, f := range report.Findings {
		if f.FilePath == "secrets.env" && f.RuleID == "AC-API-012" {
			foundShortKey = true
		}
		if f.RuleID == "AC-KEY-001" && f.EndLine > f.Line {
			foundPEM = true
		}
	}
	if !foundShortKey {
		t.Errorf("expected short 18-char high-entropy key in secrets.env to be detected by AC-API-012")
	}
	if !foundPEM {
		t.Errorf("expected multi-line PEM private key block (AC-KEY-001) to be detected in keys_and_db.go")
	}

	// CRITICAL SECURITY INVARIANT: Raw secrets must NEVER appear unmasked in MaskedSecret or Snippet!
	rawSecrets := []string{
		"AKIAZ7X9Q2M4N8P1R5T3",
		"wK8rP2nV7xQ4mL9tY1bC6dF3gH5jK0sA8uE2zW4q",
		"ghp_a1B2c3D4e5F6g7H8i9J0k1L2m3N4o5P6q7R8",
		"sk_live_51Nx9Q2mK8vR4tY7wZ1aB3cD6eF9gH2jK",
		"Tr9!xK4#mQ7vP2nL",
		"M0ng0#Pr0d!88xZ",
		"S3cur3#Adm!n2026",
		"#Adm!n2026",
		"M@ilRelay#2026!Strong9",
		"#2026!Strong9",
		"JdbC#9xK4mQ7vP2n",
		"Ad0#N3t!7xK9mQ2v",
		"MIIEowIBAAKCAQEA7V5k9mP2xR8nQ4wL6tY1bC3dF5gH7jK9lM0nP2qR4sT6uV8w",
		"2oP4qR6sT8uV0wX2yZ4aB6cD8eF0gH2iJ4kL6mN8oP0qR2sT4uV6wX8yZ0aB2cD4",
	}
	for _, f := range report.Findings {
		for _, raw := range rawSecrets {
			if strings.Contains(f.MaskedSecret, raw) {
				t.Errorf("raw secret leaked in MaskedSecret for finding %s (%s)", f.ID, f.RuleID)
			}
			for _, ln := range f.Snippet {
				if strings.Contains(ln.Text, raw) {
					t.Errorf("raw secret leaked in Snippet line %d for finding %s (%s): %s", ln.Number, f.ID, f.RuleID, ln.Text)
				}
			}
		}
		if !strings.HasPrefix(f.Fingerprint, "acfp_") || len(f.Fingerprint) != 21 {
			t.Errorf("unexpected fingerprint format %q", f.Fingerprint)
		}
	}
}

func TestKeyedFingerprintPreventsUnsaltedCorrelation(t *testing.T) {
	fp1 := reporter.NewKeyedFingerprinter([]byte("key-one-000000000000000000000001"))
	fp2 := reporter.NewKeyedFingerprinter([]byte("key-two-000000000000000000000002"))

	a1 := fp1.Fingerprint("AC-PWD-001", "app.env", "S3cur3#Adm!n2026")
	a2 := fp1.Fingerprint("AC-PWD-001", "app.env", "S3cur3#Adm!n2026")
	b1 := fp2.Fingerprint("AC-PWD-001", "app.env", "S3cur3#Adm!n2026")

	if a1 != a2 {
		t.Fatalf("same key must produce deterministic fingerprint: %s vs %s", a1, a2)
	}
	if a1 == b1 {
		t.Fatalf("different keys must produce different fingerprints")
	}
}
