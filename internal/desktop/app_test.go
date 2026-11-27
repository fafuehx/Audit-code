package desktop

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"

	"github.com/fafuehx/audit-code/internal/model"
	"github.com/fafuehx/audit-code/internal/scanner"
	"github.com/fafuehx/audit-code/internal/server"
)

func TestDesktopAppBindingsAndZipSlipDefense(t *testing.T) {
	histFile := filepath.Join(t.TempDir(), "history.json")
	app := NewAppWithStore("1.2.0-test", server.NewPersistentScanStore(histFile), scanner.New())

	health := app.Health()
	if health["mode"] != "desktop" || health["service"] != "Audit Code" {
		t.Fatalf("expected Audit Code desktop mode, got %+v", health)
	}
	if len(app.Rules()) < 18 {
		t.Fatalf("expected >=18 built-in rules, got %d", len(app.Rules()))
	}
	if len(app.Samples()) < 3 {
		t.Fatalf("expected >=3 demo samples, got %d", len(app.Samples()))
	}

	// 1. Snippet scan via desktop binding
	rep, err := app.ScanSnippet(SnippetRequest{
		Filename:     ".env",
		Content:      "AWS_KEY=AKIAZ7X9Q2M4N8P1R5T3\n",
		Sensitivity:  "balanced",
		IncludeTests: true,
	})
	if err != nil {
		t.Fatalf("ScanSnippet failed: %v", err)
	}
	if rep.Summary.TotalFindings != 1 {
		t.Fatalf("expected 1 finding, got %d", rep.Summary.TotalFindings)
	}

	// 2. Zip Slip defense inside Desktop StartUploadScan
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("../../evil.txt")
	_, _ = w.Write([]byte("nope"))
	_ = zw.Close()

	_, err = app.StartUploadScan(UploadScanRequest{
		Files: []UploadFilePayload{
			{Name: "attack.zip", ContentBase64: base64.StdEncoding.EncodeToString(buf.Bytes())},
		},
	})
	if !errors.Is(err, server.ErrZipSlip) {
		t.Fatalf("expected ErrZipSlip from desktop upload, got: %v", err)
	}

	// 3. Git History scan via desktop binding
	repoDir := t.TempDir()
	t.Cleanup(func() {
		_ = filepath.Walk(repoDir, func(p string, info os.FileInfo, err error) error {
			if err == nil && info != nil {
				_ = os.Chmod(p, 0o700)
			}
			return nil
		})
	})
	repo, err := git.PlainInit(repoDir, false)
	if err != nil {
		t.Fatalf("PlainInit: %v", err)
	}
	wt, _ := repo.Worktree()
	_ = os.WriteFile(filepath.Join(repoDir, "secret.env"), []byte("STRIPE=sk_live_51Nx9Q2mK8vR4tY7wZ1aB3cD6eF9gH2jK\n"), 0o600)
	_, _ = wt.Add("secret.env")
	sig := &object.Signature{Name: "Dev", Email: "dev@example.com", When: time.Now()}
	_, _ = wt.Commit("add leaked key", &git.CommitOptions{Author: sig, Committer: sig})

	initial, err := app.StartGitHistoryScan(GitHistoryRequest{
		Path:         repoDir,
		Sensitivity:  "balanced",
		IncludeTests: true,
		MaxCommits:   50,
	})
	if err != nil {
		t.Fatalf("StartGitHistoryScan: %v", err)
	}

	// Wait briefly for async scan goroutine to complete.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		got, err := app.GetScan(initial.ID)
		if err == nil && got.Status == model.StatusCompleted {
			if got.Summary.TotalFindings != 1 || got.Summary.CommitsScanned != 1 {
				t.Fatalf("unexpected git history result: findings=%d commits=%d", got.Summary.TotalFindings, got.Summary.CommitsScanned)
			}
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for desktop git history scan to complete")
}
