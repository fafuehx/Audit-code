package reporter

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"

	"github.com/fafuehx/audit-code/internal/model"
)

// WriteConsole writes a clean, English-only human-readable scan report.
func WriteConsole(w io.Writer, report *model.ScanReport, useColor bool) error {
	cReset, cBold, cRed, cYellow, cCyan, cGreen, cGray := "", "", "", "", "", "", ""
	if useColor {
		cReset = "\033[0m"
		cBold = "\033[1m"
		cRed = "\033[31m"
		cYellow = "\033[33m"
		cCyan = "\033[36m"
		cGreen = "\033[32m"
		cGray = "\033[90m"
	}

	sevColor := func(sev model.Severity) string {
		switch sev {
		case model.SeverityCritical:
			return cRed + cBold
		case model.SeverityHigh:
			return cRed
		case model.SeverityMedium:
			return cYellow
		default:
			return cCyan
		}
	}

	fmt.Fprintf(w, "\n%sAudit Code Scan Report%s\n", cBold, cReset)
	fmt.Fprintf(w, "%s============================================================%s\n", cGray, cReset)
	fmt.Fprintf(w, "Target:        %s (%s)\n", report.TargetName, report.SourceType)
	fmt.Fprintf(w, "Status:        %s\n", report.Status)
	fmt.Fprintf(w, "Sensitivity:   %s\n", report.Config.Sensitivity)
	if report.Summary.CommitsScanned > 0 {
		fmt.Fprintf(w, "Commits:       %d scanned\n", report.Summary.CommitsScanned)
	}
	fmt.Fprintf(w, "Files Scanned: %d (skipped: %d)\n", report.Summary.FilesScanned, report.Summary.FilesSkipped)
	fmt.Fprintf(w, "Duration:      %d ms\n", report.Summary.DurationMs)
	fmt.Fprintf(w, "Risk Score:    %d/100 (Grade %s)\n", report.Summary.RiskScore, report.Summary.RiskGrade)
	fmt.Fprintf(w, "Findings:      %d  [Critical: %d | High: %d | Medium: %d | Low: %d]\n",
		report.Summary.TotalFindings,
		report.Summary.BySeverity[model.SeverityCritical],
		report.Summary.BySeverity[model.SeverityHigh],
		report.Summary.BySeverity[model.SeverityMedium],
		report.Summary.BySeverity[model.SeverityLow],
	)
	fmt.Fprintf(w, "%s============================================================%s\n\n", cGray, cReset)

	if len(report.Findings) == 0 {
		fmt.Fprintf(w, "%sNo secrets detected.%s\n\n", cGreen+cBold, cReset)
		return nil
	}

	for _, f := range report.Findings {
		lineSpan := fmt.Sprintf("%d", f.Line)
		if f.EndLine > f.Line {
			lineSpan = fmt.Sprintf("%d-%d", f.Line, f.EndLine)
		}
		fmt.Fprintf(w, "%s[%s]%s %s %s(%s)%s\n",
			sevColor(f.Severity), f.Severity, cReset,
			f.RuleName,
			cGray, f.RuleID, cReset,
		)
		fmt.Fprintf(w, "  Location:    %s:%s (col %d)\n", f.FilePath, lineSpan, f.Column)
		if f.Commit != nil {
			fmt.Fprintf(w, "  Git Commit:  %s | %s | %s | %s\n",
				f.Commit.ShortHash, f.Commit.Author, f.Commit.Date, f.Commit.Message)
		}
		fmt.Fprintf(w, "  Category:    %s | Confidence: %s (%.0f%%) | Entropy: %.2f\n",
			f.Category, f.Confidence, f.ConfidenceScore*100, f.Entropy)
		fmt.Fprintf(w, "  Secret:      %s\n", f.MaskedSecret)
		fmt.Fprintf(w, "  Fingerprint: %s\n", f.Fingerprint)
		if len(f.Snippet) > 0 {
			fmt.Fprintf(w, "  Snippet:\n")
			for _, ln := range f.Snippet {
				marker := "  "
				if ln.IsMatch {
					marker = "> "
				}
				fmt.Fprintf(w, "    %s%4d | %s\n", marker, ln.Number, ln.Text)
			}
		}
		fmt.Fprintf(w, "  Remediation: %s\n\n", f.Remediation)
	}
	return nil
}

// WriteJSON exports the full ScanReport as formatted JSON.
func WriteJSON(w io.Writer, report *model.ScanReport) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

// WriteCSV exports findings as RFC 4180 CSV.
func WriteCSV(w io.Writer, report *model.ScanReport) error {
	cw := csv.NewWriter(w)
	header := []string{
		"ID", "Fingerprint", "Severity", "Category", "RuleID", "RuleName",
		"Confidence", "ConfidenceScore", "FilePath", "Line", "EndLine", "Column",
		"MaskedSecret", "Entropy", "EntropyThreshold", "MatchType", "IsTestFile",
		"CommitHash", "CommitAuthor", "CommitDate", "CommitMessage", "Remediation",
	}
	if err := cw.Write(header); err != nil {
		return err
	}
	for _, f := range report.Findings {
		commitHash, commitAuthor, commitDate, commitMsg := "", "", "", ""
		if f.Commit != nil {
			commitHash = f.Commit.ShortHash
			commitAuthor = f.Commit.Author
			commitDate = f.Commit.Date
			commitMsg = f.Commit.Message
		}
		row := []string{
			f.ID,
			f.Fingerprint,
			string(f.Severity),
			string(f.Category),
			f.RuleID,
			f.RuleName,
			string(f.Confidence),
			fmt.Sprintf("%.2f", f.ConfidenceScore),
			f.FilePath,
			strconv.Itoa(f.Line),
			strconv.Itoa(f.EndLine),
			strconv.Itoa(f.Column),
			f.MaskedSecret,
			fmt.Sprintf("%.2f", f.Entropy),
			fmt.Sprintf("%.2f", f.EntropyThreshold),
			f.MatchType,
			strconv.FormatBool(f.IsTestFile),
			commitHash,
			commitAuthor,
			commitDate,
			commitMsg,
			f.Remediation,
		}
		if err := cw.Write(row); err != nil {
			return err
		}
	}
	cw.Flush()
	return cw.Error()
}

// WriteSARIF exports findings in SARIF 2.1.0 format for IDE & CI code-scanning integration.
func WriteSARIF(w io.Writer, report *model.ScanReport, version string) error {
	if version == "" {
		version = "1.0.0"
	}

	type sarifMsg struct {
		Text string `json:"text"`
	}
	type sarifRule struct {
		ID               string            `json:"id"`
		Name             string            `json:"name"`
		ShortDescription sarifMsg          `json:"shortDescription"`
		Help             sarifMsg          `json:"help"`
		Properties       map[string]string `json:"properties,omitempty"`
	}
	type sarifRegion struct {
		StartLine   int `json:"startLine"`
		EndLine     int `json:"endLine,omitempty"`
		StartColumn int `json:"startColumn,omitempty"`
	}
	type sarifArtifactLoc struct {
		URI string `json:"uri"`
	}
	type sarifPhysLoc struct {
		ArtifactLocation sarifArtifactLoc `json:"artifactLocation"`
		Region           sarifRegion      `json:"region"`
	}
	type sarifLoc struct {
		PhysicalLocation sarifPhysLoc `json:"physicalLocation"`
	}
	type sarifResult struct {
		RuleID              string            `json:"ruleId"`
		Level               string            `json:"level"`
		Message             sarifMsg          `json:"message"`
		Locations           []sarifLoc        `json:"locations"`
		PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
	}
	type sarifDriver struct {
		Name           string      `json:"name"`
		Version        string      `json:"version"`
		InformationURI string      `json:"informationUri"`
		Rules          []sarifRule `json:"rules"`
	}
	type sarifTool struct {
		Driver sarifDriver `json:"driver"`
	}
	type sarifRun struct {
		Tool    sarifTool     `json:"tool"`
		Results []sarifResult `json:"results"`
	}
	type sarifDoc struct {
		Version string     `json:"version"`
		Schema  string     `json:"$schema"`
		Runs    []sarifRun `json:"runs"`
	}

	ruleMap := make(map[string]sarifRule)
	var sarifRules []sarifRule
	results := make([]sarifResult, 0, len(report.Findings))

	for _, f := range report.Findings {
		if _, exists := ruleMap[f.RuleID]; !exists {
			r := sarifRule{
				ID:               f.RuleID,
				Name:             strings.ReplaceAll(f.RuleName, " ", ""),
				ShortDescription: sarifMsg{Text: f.RuleName},
				Help:             sarifMsg{Text: f.Remediation},
				Properties: map[string]string{
					"category": string(f.Category),
					"severity": string(f.Severity),
				},
			}
			ruleMap[f.RuleID] = r
			sarifRules = append(sarifRules, r)
		}

		level := "warning"
		if f.Severity == model.SeverityCritical || f.Severity == model.SeverityHigh {
			level = "error"
		} else if f.Severity == model.SeverityLow {
			level = "note"
		}

		results = append(results, sarifResult{
			RuleID: f.RuleID,
			Level:  level,
			Message: sarifMsg{
				Text: fmt.Sprintf("%s detected (%s, confidence %s). Redacted value: %s",
					f.RuleName, f.Category, f.Confidence, f.MaskedSecret),
			},
			Locations: []sarifLoc{
				{
					PhysicalLocation: sarifPhysLoc{
						ArtifactLocation: sarifArtifactLoc{URI: f.FilePath},
						Region: sarifRegion{
							StartLine:   f.Line,
							EndLine:     f.EndLine,
							StartColumn: f.Column,
						},
					},
				},
			},
			PartialFingerprints: map[string]string{
				"auditcode/v1": f.Fingerprint,
			},
		})
	}

	doc := sarifDoc{
		Version: "2.1.0",
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Runs: []sarifRun{
			{
				Tool: sarifTool{
					Driver: sarifDriver{
						Name:           "Audit Code",
						Version:        version,
						InformationURI: "https://github.com/fafuehx/audit-code",
						Rules:          sarifRules,
					},
				},
				Results: results,
			},
		},
	}

	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(doc)
}
