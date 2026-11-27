package server

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/fafuehx/audit-code/internal/model"
)

func TestPersistentScanStoreSurvivesRestart(t *testing.T) {
	histFile := filepath.Join(t.TempDir(), "AuditCode", "history.json")

	// Session 1: Create a completed scan and verify it writes to disk.
	store1 := NewPersistentScanStore(histFile)
	now := time.Now().UTC()
	rep1 := &model.ScanReport{
		ID:          "scan_persist_1",
		SourceType:  "snippet",
		TargetName:  ".env",
		Status:      model.StatusCompleted,
		StartedAt:   now,
		CompletedAt: &now,
		Config:      model.DefaultScanConfig(),
		Summary: model.ScanSummary{
			TotalFindings: 1,
			FilesScanned:  1,
			RiskScore:     45,
			RiskGrade:     "C",
		},
		Findings: []model.Finding{
			{
				ID:           "FND-0001",
				Fingerprint:  "acfp_1122334455667788",
				RuleID:       "AC-API-001",
				RuleName:     "AWS Access Key ID",
				Category:     model.CategoryAPIKey,
				Severity:     model.SeverityCritical,
				MaskedSecret: "AKIA************R5T3",
				FilePath:     ".env",
				Line:         1,
				EndLine:      1,
			},
		},
	}
	store1.Create(rep1, nil)

	rep2 := &model.ScanReport{
		ID:          "scan_persist_2",
		SourceType:  "local",
		TargetName:  "C:/projects/demo",
		Status:      model.StatusCompleted,
		StartedAt:   now.Add(5 * time.Second),
		CompletedAt: &now,
		Config:      model.DefaultScanConfig(),
		Summary:     model.ScanSummary{TotalFindings: 0, FilesScanned: 12, RiskGrade: "A"},
		Findings:    []model.Finding{},
	}
	store1.Create(rep2, nil)

	// Session 2: Simulate closing and reopening Audit Code.
	store2 := NewPersistentScanStore(histFile)
	summaries := store2.ListSummaries()
	if len(summaries) != 2 {
		t.Fatalf("expected 2 persisted scans after restart, got %d", len(summaries))
	}
	if summaries[0].ID != "scan_persist_2" {
		t.Fatalf("expected newest scan first, got %s", summaries[0].ID)
	}

	loaded, ok := store2.Get("scan_persist_1")
	if !ok {
		t.Fatalf("expected scan_persist_1 to exist after restart")
	}
	if len(loaded.Findings) != 1 || loaded.Findings[0].MaskedSecret != "AKIA************R5T3" {
		t.Fatalf("expected full redacted findings to survive restart, got %+v", loaded.Findings)
	}

	// Deleting one scan must persist across the next restart.
	_, existed := store2.CancelOrDelete("scan_persist_1")
	if !existed {
		t.Fatalf("expected scan_persist_1 to exist for delete")
	}

	store3 := NewPersistentScanStore(histFile)
	if len(store3.ListSummaries()) != 1 {
		t.Fatalf("expected 1 scan after persisted delete, got %d", len(store3.ListSummaries()))
	}

	// Clearing all history must persist empty history.
	if removed := store3.ClearCompleted(); removed != 1 {
		t.Fatalf("expected 1 scan cleared, got %d", removed)
	}
	store4 := NewPersistentScanStore(histFile)
	if len(store4.ListSummaries()) != 0 {
		t.Fatalf("expected 0 scans after ClearCompleted, got %d", len(store4.ListSummaries()))
	}
}
