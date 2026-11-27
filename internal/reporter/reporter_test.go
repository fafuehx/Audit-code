package reporter

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/fafuehx/audit-code/internal/model"
)

func TestMaskSecretByCategory(t *testing.T) {
	dbMasked := MaskSecret("postgresql://admin:Tr9!xK4#mQ7@db.prod:5432/app", model.CategoryDatabase)
	if strings.Contains(dbMasked, "Tr9!xK4#mQ7") {
		t.Fatalf("database password leaked in masked value: %s", dbMasked)
	}
	if !strings.Contains(dbMasked, "postgresql://admin:****@db.prod:5432/app") {
		t.Fatalf("unexpected masked database URI: %s", dbMasked)
	}

	pemMasked := MaskSecret("-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAK...", model.CategoryPrivateKey)
	if !strings.HasPrefix(pemMasked, "-----BEGIN RSA PRIVATE KEY-----") || strings.Contains(pemMasked, "MIIEow") {
		t.Fatalf("unexpected masked PEM key: %s", pemMasked)
	}

	pwdMasked := MaskSecret("S3cur3#Adm!n2026", model.CategoryPassword)
	if strings.Contains(pwdMasked, "Adm!n") {
		t.Fatalf("password body leaked in masked output: %s", pwdMasked)
	}

	apiMasked := MaskSecret("AKIAZ7X9Q2M4N8P1R5T3", model.CategoryAPIKey)
	if strings.Contains(apiMasked, "Z7X9Q2M4N8P1") {
		t.Fatalf("API key middle leaked in masked output: %s", apiMasked)
	}
}

func TestExportersProduceValidFormats(t *testing.T) {
	now := time.Now().UTC()
	report := &model.ScanReport{
		ID:          "scan_test",
		SourceType:  "local",
		TargetName:  "testdata",
		Status:      model.StatusCompleted,
		StartedAt:   now,
		CompletedAt: &now,
		Config:      model.DefaultScanConfig(),
		Summary: model.ScanSummary{
			TotalFindings: 1,
			BySeverity:    map[model.Severity]int{model.SeverityCritical: 1},
			ByCategory:    map[model.Category]int{model.CategoryAPIKey: 1},
			FilesScanned:  1,
			RiskScore:     42,
			RiskGrade:     "C",
		},
		Findings: []model.Finding{
			{
				ID:              "FND-0001",
				Fingerprint:     "acfp_0123456789abcdef",
				RuleID:          "AC-API-001",
				RuleName:        "AWS Access Key ID",
				Category:        model.CategoryAPIKey,
				Severity:        model.SeverityCritical,
				Confidence:      model.ConfidenceHigh,
				ConfidenceScore: 0.94,
				FilePath:        "config.env",
				Line:            4,
				EndLine:         4,
				Column:          10,
				MaskedSecret:    "AKIA************R5T3",
				Entropy:         3.82,
				Remediation:     "Rotate key immediately.",
			},
		},
	}

	var jsonBuf bytes.Buffer
	if err := WriteJSON(&jsonBuf, report); err != nil {
		t.Fatalf("WriteJSON error: %v", err)
	}
	var decoded model.ScanReport
	if err := json.Unmarshal(jsonBuf.Bytes(), &decoded); err != nil {
		t.Fatalf("WriteJSON invalid JSON: %v", err)
	}

	var sarifBuf bytes.Buffer
	if err := WriteSARIF(&sarifBuf, report, "1.0.0"); err != nil {
		t.Fatalf("WriteSARIF error: %v", err)
	}
	if !strings.Contains(sarifBuf.String(), `"version": "2.1.0"`) {
		t.Fatalf("expected SARIF 2.1.0 version header")
	}

	var csvBuf bytes.Buffer
	if err := WriteCSV(&csvBuf, report); err != nil {
		t.Fatalf("WriteCSV error: %v", err)
	}
	if !strings.Contains(csvBuf.String(), "acfp_0123456789abcdef") {
		t.Fatalf("expected fingerprint in CSV export")
	}

	var consoleBuf bytes.Buffer
	if err := WriteConsole(&consoleBuf, report, false); err != nil {
		t.Fatalf("WriteConsole error: %v", err)
	}
	if !strings.Contains(consoleBuf.String(), "Audit Code Scan Report") {
		t.Fatalf("expected English report header in console output")
	}
}
