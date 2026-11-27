package scanner

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"

	"github.com/fafuehx/audit-code/internal/model"
)

func makeWritableOnCleanup(t *testing.T, dir string) {
	t.Helper()
	t.Cleanup(func() {
		_ = filepath.Walk(dir, func(p string, info os.FileInfo, err error) error {
			if err == nil && info != nil {
				_ = os.Chmod(p, 0o700)
			}
			return nil
		})
	})
}

func TestScanGitHistoryDetectsDeletedSecretsAcrossCommits(t *testing.T) {
	repoDir := t.TempDir()
	makeWritableOnCleanup(t, repoDir)
	repo, err := git.PlainInit(repoDir, false)
	if err != nil {
		t.Fatalf("PlainInit failed: %v", err)
	}
	wt, err := repo.Worktree()
	if err != nil {
		t.Fatalf("Worktree failed: %v", err)
	}

	sig := func(mins int) *object.Signature {
		return &object.Signature{
			Name:  "Alice Developer",
			Email: "alice@example.com",
			When:  time.Date(2026, 5, 1, 10, mins, 0, 0, time.UTC),
		}
	}

	// Commit 1: Developer accidentally commits AWS key & Postgres URI.
	envPath := filepath.Join(repoDir, ".env")
	c1Content := "APP_ENV=prod\nAWS_ACCESS_KEY_ID=AKIAZ7X9Q2M4N8P1R5T3\nDATABASE_URL=postgres://admin:H1st0ry#Pass99!@db.internal:5432/app\n"
	if err := os.WriteFile(envPath, []byte(c1Content), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}
	if _, err := wt.Add(".env"); err != nil {
		t.Fatalf("git add .env: %v", err)
	}
	c1Hash, err := wt.Commit("Initial config commit", &git.CommitOptions{Author: sig(0), Committer: sig(0)})
	if err != nil {
		t.Fatalf("commit 1: %v", err)
	}

	// Commit 2: Developer deletes the leaked secrets from HEAD (thinking they are safe now!).
	c2Content := "APP_ENV=prod\nAWS_ACCESS_KEY_ID=${AWS_ACCESS_KEY_ID}\nDATABASE_URL=${DATABASE_URL}\n"
	if err := os.WriteFile(envPath, []byte(c2Content), 0o600); err != nil {
		t.Fatalf("rewrite .env: %v", err)
	}
	if _, err := wt.Add(".env"); err != nil {
		t.Fatalf("git add .env c2: %v", err)
	}
	if _, err := wt.Commit("Remove hardcoded secrets from .env", &git.CommitOptions{Author: sig(10), Committer: sig(10)}); err != nil {
		t.Fatalf("commit 2: %v", err)
	}

	// Commit 3: Developer later adds a Stripe key in billing.ts.
	billingPath := filepath.Join(repoDir, "billing.ts")
	c3Content := "export const stripeKey = \"sk_live_51Nx9Q2mK8vR4tY7wZ1aB3cD6eF9gH2jK\";\n"
	if err := os.WriteFile(billingPath, []byte(c3Content), 0o600); err != nil {
		t.Fatalf("write billing.ts: %v", err)
	}
	if _, err := wt.Add("billing.ts"); err != nil {
		t.Fatalf("git add billing.ts: %v", err)
	}
	c3Hash, err := wt.Commit("Add Stripe billing integration", &git.CommitOptions{Author: sig(20), Committer: sig(20)})
	if err != nil {
		t.Fatalf("commit 3: %v", err)
	}

	sc := New()

	// Verify working-tree scan does NOT see the deleted .env secrets (only billing.ts).
	headCfg := model.DefaultScanConfig()
	headCfg.Target = repoDir
	headReport, err := sc.ScanPath(context.Background(), "head_scan", "local", repoDir, headCfg, nil)
	if err != nil {
		t.Fatalf("ScanPath failed: %v", err)
	}
	if headReport.Summary.TotalFindings != 1 {
		t.Fatalf("expected 1 finding in HEAD working tree, got %d", headReport.Summary.TotalFindings)
	}

	// Now verify Git History scan uncovers ALL 3 secrets (including the 2 deleted in Commit 2!).
	cfg := model.DefaultScanConfig()
	cfg.GitHistory = true
	cfg.MaxCommits = 50
	histReport, err := sc.ScanGitHistory(context.Background(), "git_scan", repoDir, cfg, nil)
	if err != nil {
		t.Fatalf("ScanGitHistory failed: %v", err)
	}
	if histReport.Status != model.StatusCompleted {
		t.Fatalf("expected completed status, got %s", histReport.Status)
	}
	if histReport.Summary.CommitsScanned != 3 {
		t.Fatalf("expected 3 commits scanned, got %d", histReport.Summary.CommitsScanned)
	}
	if histReport.Summary.TotalFindings != 3 {
		t.Fatalf("expected 3 historical findings (AWS + DB + Stripe), got %d", histReport.Summary.TotalFindings)
	}

	foundC1AWS := false
	foundC1DB := false
	foundC3Stripe := false
	for _, f := range histReport.Findings {
		if f.Commit == nil {
			t.Fatalf("expected Commit metadata on historical finding %s", f.ID)
		}
		if f.Commit.Author != "Alice Developer" {
			t.Errorf("unexpected commit author: %q", f.Commit.Author)
		}
		// Security invariant: raw secrets must never leak in MaskedSecret or Snippet.
		for _, raw := range []string{"AKIAZ7X9Q2M4N8P1R5T3", "H1st0ry#Pass99!", "sk_live_51Nx9Q2mK8vR4tY7wZ1aB3cD6eF9gH2jK"} {
			if strings.Contains(f.MaskedSecret, raw) {
				t.Errorf("raw secret leaked in MaskedSecret: %s", f.MaskedSecret)
			}
			for _, ln := range f.Snippet {
				if strings.Contains(ln.Text, raw) {
					t.Errorf("raw secret leaked in Snippet: %s", ln.Text)
				}
			}
		}

		if f.RuleID == "AC-API-001" && f.Commit.Hash == c1Hash.String() {
			foundC1AWS = true
		}
		if f.RuleID == "AC-DB-001" && f.Commit.Hash == c1Hash.String() {
			foundC1DB = true
		}
		if f.RuleID == "AC-API-004" && f.Commit.Hash == c3Hash.String() {
			foundC3Stripe = true
		}
	}

	if !foundC1AWS || !foundC1DB || !foundC3Stripe {
		t.Fatalf("missing expected commit findings: aws=%v db=%v stripe=%v", foundC1AWS, foundC1DB, foundC3Stripe)
	}
}
