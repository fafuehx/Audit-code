package scanner

import (
	"bufio"
	"context"
	"fmt"
	"math"
	"os"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/fafuehx/audit-code/internal/config"
	"github.com/fafuehx/audit-code/internal/entropy"
	"github.com/fafuehx/audit-code/internal/filter"
	"github.com/fafuehx/audit-code/internal/model"
	"github.com/fafuehx/audit-code/internal/reporter"
	"github.com/fafuehx/audit-code/internal/rules"
	"github.com/fafuehx/audit-code/internal/walker"
)

const (
	maxScanLineBytes   = 1024 * 1024 // 1 MB per line max
	pemMaxWindowLines  = 64
	snippetContextSize = 2
)

var (
	pemBeginRe = regexp.MustCompile(`-----BEGIN ((?:RSA |DSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----`)
	pemEndRe   = regexp.MustCompile(`-----END ((?:RSA |DSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----`)
	pemBodyRe  = regexp.MustCompile(`^[A-Za-z0-9+/=]{24,}$`)
)

// ProgressCallback receives incremental scan updates.
type ProgressCallback func(model.ProgressEvent)

// Scanner executes Audit Code's 5-stage hybrid detection pipeline.
type Scanner struct {
	Registry      *rules.Registry
	Fingerprinter *reporter.Fingerprinter
}

// New creates a Scanner with default built-in rules and an ephemeral HMAC fingerprinter.
func New() *Scanner {
	return &Scanner{
		Registry:      rules.DefaultRegistry(),
		Fingerprinter: reporter.NewEphemeralFingerprinter(),
	}
}

// ScanPath scans a local directory or single file concurrently using a bounded worker pool.
func (s *Scanner) ScanPath(ctx context.Context, scanID, sourceType, targetName string, cfg model.ScanConfig, onProgress ProgressCallback) (*model.ScanReport, error) {
	started := time.Now().UTC()
	cfg = normalizeConfig(cfg)

	// Merge optional .auditcode.json if scanning a directory.
	if info, err := os.Stat(cfg.Target); err == nil && info.IsDir() {
		cfg = config.LoadProjectConfig(cfg.Target, cfg)
	}

	report := &model.ScanReport{
		ID:         scanID,
		SourceType: sourceType,
		TargetName: targetName,
		Status:     model.StatusRunning,
		StartedAt:  started,
		Config:     cfg,
		Findings:   []model.Finding{},
	}

	workers := cfg.Workers
	if workers <= 0 {
		workers = runtime.NumCPU()
		if workers < 2 {
			workers = 2
		}
		if workers > 16 {
			workers = 16
		}
	}

	jobs := make(chan walker.FileJob, 128)
	type fileResult struct {
		relPath  string
		bytes    int64
		findings []model.Finding
	}
	results := make(chan fileResult, 128)

	walkStats := &walker.Stats{}
	var walkErr error
	var walkWG sync.WaitGroup
	walkWG.Add(1)
	go func() {
		defer walkWG.Done()
		walkErr = walker.Walk(ctx, cfg.Target, cfg.MaxFileSizeBytes, cfg.IgnorePatterns, jobs, walkStats)
	}()

	var workerWG sync.WaitGroup
	for i := 0; i < workers; i++ {
		workerWG.Add(1)
		go func() {
			defer workerWG.Done()
			for job := range jobs {
				select {
				case <-ctx.Done():
					return
				default:
				}
				findings, err := s.scanFile(ctx, job.AbsPath, job.RelPath, cfg)
				if err != nil {
					walkStats.Skipped.Add(1)
					continue
				}
				select {
				case <-ctx.Done():
					return
				case results <- fileResult{
					relPath:  job.RelPath,
					bytes:    job.Size,
					findings: findings,
				}:
				}
			}
		}()
	}

	go func() {
		workerWG.Wait()
		close(results)
	}()

	var filesScanned atomic.Int64
	var bytesScanned atomic.Int64
	seen := make(map[string]struct{})
	var allFindings []model.Finding
	lastEmit := time.Now()

	for res := range results {
		filesScanned.Add(1)
		bytesScanned.Add(res.bytes)
		for _, f := range res.findings {
			dedupKey := fmt.Sprintf("%s:%d:%d", f.Fingerprint, f.Line, f.Column)
			if _, exists := seen[dedupKey]; exists {
				continue
			}
			seen[dedupKey] = struct{}{}
			allFindings = append(allFindings, f)
		}

		if onProgress != nil && time.Since(lastEmit) >= 80*time.Millisecond {
			lastEmit = time.Now()
			onProgress(model.ProgressEvent{
				ScanID:        scanID,
				Status:        model.StatusRunning,
				FilesScanned:  int(filesScanned.Load()),
				FilesSkipped:  int(walkStats.Skipped.Load()),
				FindingsCount: len(allFindings),
				CurrentFile:   res.relPath,
				Timestamp:     time.Now().UTC(),
			})
		}
	}

	walkWG.Wait()

	sortFindings(allFindings)
	assignIDs(allFindings)

	now := time.Now().UTC()
	report.CompletedAt = &now
	report.Findings = allFindings
	report.Summary = buildSummary(
		allFindings,
		int(filesScanned.Load()),
		int(walkStats.Skipped.Load()),
		bytesScanned.Load(),
		now.Sub(started),
	)

	if ctx.Err() != nil {
		report.Status = model.StatusCancelled
		report.Error = "scan cancelled"
	} else if walkErr != nil {
		report.Status = model.StatusFailed
		report.Error = walkErr.Error()
		return report, walkErr
	} else {
		report.Status = model.StatusCompleted
	}

	if onProgress != nil {
		onProgress(model.ProgressEvent{
			ScanID:        scanID,
			Status:        report.Status,
			FilesScanned:  report.Summary.FilesScanned,
			FilesSkipped:  report.Summary.FilesSkipped,
			FindingsCount: report.Summary.TotalFindings,
			Error:         report.Error,
			Timestamp:     now,
		})
	}

	return report, nil
}

// ScanContent synchronously scans an in-memory code snippet.
func (s *Scanner) ScanContent(ctx context.Context, scanID, filename, content string, cfg model.ScanConfig) *model.ScanReport {
	started := time.Now().UTC()
	cfg = normalizeConfig(cfg)
	if strings.TrimSpace(filename) == "" {
		filename = "snippet.txt"
	}

	lines := splitLines(content)
	findings := s.scanLines(ctx, filename, lines, cfg)
	sortFindings(findings)
	assignIDs(findings)

	now := time.Now().UTC()
	return &model.ScanReport{
		ID:          scanID,
		SourceType:  "snippet",
		TargetName:  filename,
		Status:      model.StatusCompleted,
		StartedAt:   started,
		CompletedAt: &now,
		Config:      cfg,
		Findings:    findings,
		Summary:     buildSummary(findings, 1, 0, int64(len(content)), now.Sub(started)),
	}
}

func (s *Scanner) scanFile(ctx context.Context, absPath, relPath string, cfg model.ScanConfig) ([]model.Finding, error) {
	f, err := os.Open(absPath)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var lines []string
	sc := bufio.NewScanner(f)
	buf := make([]byte, 0, 64*1024)
	sc.Buffer(buf, maxScanLineBytes)
	for sc.Scan() {
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		default:
		}
		lines = append(lines, sc.Text())
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return s.scanLines(ctx, relPath, lines, cfg), nil
}

type rawCandidate struct {
	rule       rules.Rule
	lineIdx    int
	col        int
	valStart   int
	valEnd     int
	rawSecret  string
	checkVal   string
	eval       entropy.Evaluation
	confidence model.Confidence
	confScore  float64
}

func (s *Scanner) scanLines(ctx context.Context, relPath string, lines []string, cfg model.ScanConfig) []model.Finding {
	isTestFile := filter.IsTestOrDocPath(relPath)
	if isTestFile && !cfg.IncludeTests {
		return nil
	}

	var findings []model.Finding
	redactedLines := append([]string(nil), lines...)

	// 1. Multi-line PEM / OpenSSH / PGP private key state machine.
	pemFindings, pemLines := s.detectMultilinePEM(relPath, lines, redactedLines, isTestFile)
	findings = append(findings, pemFindings...)

	// 2. Line-by-line hybrid detection (Keyword Prefilter -> RE2 -> Entropy -> Context Filter).
	for idx, line := range lines {
		select {
		case <-ctx.Done():
			return findings
		default:
		}

		if len(line) == 0 || pemLines[idx] {
			continue
		}

		prevLine := ""
		if idx > 0 {
			prevLine = lines[idx-1]
		}
		if filter.HasInlineIgnore(prevLine, line) {
			continue
		}

		lowerLine := strings.ToLower(line)
		var lineCandidates []rawCandidate

		for _, rule := range s.Registry.LineRules {
			if !rule.MatchesPrefilter(lowerLine) {
				continue
			}

			matches := rule.Regex.FindAllStringSubmatchIndex(line, -1)
			for _, loc := range matches {
				fullStart, fullEnd := loc[0], loc[1]
				if rule.RequireBound && !rules.HasValidBoundaries(line, fullStart, fullEnd) {
					continue
				}

				valStart, valEnd := fullStart, fullEnd
				if rule.SecretGroup > 0 {
					gi := rule.SecretGroup * 2
					if gi+1 >= len(loc) || loc[gi] == -1 {
						continue
					}
					valStart, valEnd = loc[gi], loc[gi+1]
				}

				if rule.CheckQuotePair && !rules.HasMatchingQuotes(line, valStart, valEnd) {
					continue
				}

				rawSecret := line[valStart:valEnd]
				checkVal := rawSecret
				if rule.ExtractCheck != nil {
					extracted, ok := rule.ExtractCheck(rawSecret)
					if !ok {
						continue
					}
					checkVal = extracted
				}

				if fp, _ := filter.IsFalsePositive(checkVal, line, rule.Category, rule.IsGeneric); fp {
					continue
				}

				eval := entropy.Evaluate(checkVal, rule.EntropyKind, cfg.Sensitivity)
				if rule.UseEntropy && !eval.Passes {
					continue
				}

				conf, confScore := filter.ScoreConfidence(rule.IsGeneric, eval, rule.UseEntropy, isTestFile)
				lineCandidates = append(lineCandidates, rawCandidate{
					rule:       rule,
					lineIdx:    idx,
					col:        valStart + 1,
					valStart:   valStart,
					valEnd:     valEnd,
					rawSecret:  rawSecret,
					checkVal:   checkVal,
					eval:       eval,
					confidence: conf,
					confScore:  confScore,
				})
			}
		}

		// Suppress generic matches overlapping with a more specific rule on the same line.
		filtered := suppressOverlappingGeneric(lineCandidates)

		for _, c := range filtered {
			masked := reporter.MaskSecret(c.rawSecret, c.rule.Category)
			// Redact into the shared file-wide buffer so adjacent context snippets never leak sibling secrets.
			redactedLines[c.lineIdx] = reporter.MaskLine(redactedLines[c.lineIdx], c.rawSecret, masked)
			findings = append(findings, model.Finding{
				Fingerprint:      s.Fingerprinter.Fingerprint(c.rule.ID, relPath, c.rawSecret),
				RuleID:           c.rule.ID,
				RuleName:         c.rule.Name,
				Category:         c.rule.Category,
				Severity:         c.rule.Severity,
				Confidence:       c.confidence,
				ConfidenceScore:  c.confScore,
				FilePath:         relPath,
				Line:             c.lineIdx + 1,
				EndLine:          c.lineIdx + 1,
				Column:           c.col,
				MaskedSecret:     masked,
				Entropy:          c.eval.Entropy,
				EntropyThreshold: c.eval.Threshold,
				MatchType:        c.rule.MatchMode,
				IsTestFile:       isTestFile,
				Remediation:      c.rule.Remediation,
			})
		}
	}

	// 3. Populate redacted code snippets for all findings from the fully-redacted file buffer.
	for i := range findings {
		isPEM := findings[i].MatchType == rules.ModeMultilinePEM
		findings[i].Snippet = buildRedactedSnippet(redactedLines, findings[i].Line-1, findings[i].EndLine-1, isPEM)
	}

	return findings
}

// detectMultilinePEM runs a stateful tracker for multi-line PEM/OpenSSH/PGP private key blocks.
// It distinguishes genuine private keys from prose or comments mentioning a BEGIN header alone.
func (s *Scanner) detectMultilinePEM(relPath string, lines []string, redactedLines []string, isTestFile bool) ([]model.Finding, map[int]bool) {
	var findings []model.Finding
	consumed := make(map[int]bool)

	for i := 0; i < len(lines); i++ {
		if !strings.Contains(lines[i], "-----BEGIN ") {
			continue
		}
		m := pemBeginRe.FindStringSubmatchIndex(lines[i])
		if m == nil {
			continue
		}
		prevLine := ""
		if i > 0 {
			prevLine = lines[i-1]
		}
		if filter.HasInlineIgnore(prevLine, lines[i]) {
			continue
		}

		headerFull := lines[i][m[0]:m[1]]
		keyKind := lines[i][m[2]:m[3]]
		isPGP := strings.Contains(keyKind, "PGP")

		bodyLines := 0
		longBodyLine := false
		endIdx := i
		foundEnd := false
		var keyMaterial strings.Builder
		keyMaterial.WriteString(headerFull)

		limit := i + pemMaxWindowLines
		if limit >= len(lines) {
			limit = len(lines) - 1
		}

		for j := i + 1; j <= limit; j++ {
			trimmed := strings.TrimSpace(lines[j])
			// Strip common comment prefixes inside code blocks (e.g., //, #, *)
			cleaned := stripCommentPrefix(trimmed)

			if pemEndRe.MatchString(cleaned) {
				endIdx = j
				foundEnd = true
				break
			}
			// Allow PEM/PGP armor metadata headers (e.g., Proc-Type:, DEK-Info:, Version:, empty line)
			if cleaned == "" || strings.HasPrefix(cleaned, "Proc-Type:") || strings.HasPrefix(cleaned, "DEK-Info:") ||
				strings.HasPrefix(cleaned, "Version:") || strings.HasPrefix(cleaned, "Comment:") {
				continue
			}
			if pemBodyRe.MatchString(cleaned) {
				bodyLines++
				if len(cleaned) >= 40 {
					longBodyLine = true
				}
				if bodyLines <= 4 {
					keyMaterial.WriteByte('\n')
					keyMaterial.WriteString(cleaned)
				}
				endIdx = j
				continue
			}
			// Encountered non-key text before seeing real key body -> abort block.
			break
		}

		// Require actual encoded key material (prevents false positives on comments mentioning BEGIN header).
		valid := bodyLines >= 2 || (foundEnd && longBodyLine)
		if !valid {
			continue
		}

		for k := i; k <= endIdx; k++ {
			consumed[k] = true
			if k > i && (k < endIdx || !foundEnd) {
				redactedLines[k] = "[REDACTED PRIVATE KEY MATERIAL]"
			}
		}

		ruleID := "AC-KEY-001"
		ruleName := "PEM / OpenSSH Private Key Block"
		remediation := "Revoke and regenerate the exposed cryptographic key pair immediately. Remove the key from source control and load private keys from secure runtime mounts or KMS."
		if isPGP {
			ruleID = "AC-KEY-002"
			ruleName = "PGP Private Key Block"
			remediation = "Revoke the compromised PGP key using your revocation certificate, publish the revocation, and never store private keyrings in code repositories."
		}

		conf := model.ConfidenceHigh
		confScore := 0.98
		if isTestFile {
			conf = model.ConfidenceMedium
			confScore = 0.73
		}

		masked := headerFull + " [REDACTED]"

		findings = append(findings, model.Finding{
			Fingerprint:      s.Fingerprinter.Fingerprint(ruleID, relPath, keyMaterial.String()),
			RuleID:           ruleID,
			RuleName:         ruleName,
			Category:         model.CategoryPrivateKey,
			Severity:         model.SeverityCritical,
			Confidence:       conf,
			ConfidenceScore:  confScore,
			FilePath:         relPath,
			Line:             i + 1,
			EndLine:          endIdx + 1,
			Column:           m[0] + 1,
			MaskedSecret:     masked,
			Entropy:          entropy.Calculate(keyMaterial.String()),
			EntropyThreshold: 0,
			MatchType:        rules.ModeMultilinePEM,
			IsTestFile:       isTestFile,
			Remediation:      remediation,
		})

		i = endIdx
	}

	return findings, consumed
}

func stripCommentPrefix(s string) string {
	// Never strip dashes from PEM/PGP armor headers/footers like "-----END ...-----".
	if strings.HasPrefix(s, "-----") {
		return strings.Trim(s, `"'`+"`"+`,`)
	}
	for _, prefix := range []string{"//", "#", "/*", "*", "-- "} {
		if strings.HasPrefix(s, prefix) {
			s = strings.TrimSpace(strings.TrimPrefix(s, prefix))
		}
	}
	return strings.Trim(s, `"'`+"`"+`,`)
}

func suppressOverlappingGeneric(candidates []rawCandidate) []rawCandidate {
	if len(candidates) <= 1 {
		return candidates
	}
	// Sort so specific rules come before generic rules, higher severity first, longer span first.
	sort.SliceStable(candidates, func(i, j int) bool {
		if candidates[i].rule.IsGeneric != candidates[j].rule.IsGeneric {
			return !candidates[i].rule.IsGeneric
		}
		if candidates[i].rule.Severity.Rank() != candidates[j].rule.Severity.Rank() {
			return candidates[i].rule.Severity.Rank() > candidates[j].rule.Severity.Rank()
		}
		return (candidates[i].valEnd - candidates[i].valStart) > (candidates[j].valEnd - candidates[j].valStart)
	})

	var kept []rawCandidate
	for _, c := range candidates {
		duplicate := false
		for _, k := range kept {
			if spansOverlap(c.valStart, c.valEnd, k.valStart, k.valEnd) {
				// Always suppress overlapping generic rules or overlapping rules covering the exact same secret.
				if c.rule.IsGeneric || (c.valStart == k.valStart && c.valEnd == k.valEnd) ||
					strings.Contains(k.rawSecret, c.rawSecret) || strings.Contains(c.rawSecret, k.rawSecret) {
					duplicate = true
					break
				}
			}
		}
		if !duplicate {
			kept = append(kept, c)
		}
	}
	return kept
}

func spansOverlap(aStart, aEnd, bStart, bEnd int) bool {
	return aStart < bEnd && bStart < aEnd
}

func buildRedactedSnippet(redactedLines []string, startIdx, endIdx int, isPEM bool) []model.CodeLine {
	if len(redactedLines) == 0 || startIdx < 0 || startIdx >= len(redactedLines) {
		return nil
	}
	if endIdx >= len(redactedLines) {
		endIdx = len(redactedLines) - 1
	}

	from := startIdx - snippetContextSize
	if from < 0 {
		from = 0
	}
	to := endIdx + snippetContextSize
	if to >= len(redactedLines) {
		to = len(redactedLines) - 1
	}

	// Keep multi-line PEM snippets compact while fully redacting every body line.
	if isPEM && endIdx-startIdx > 4 {
		var out []model.CodeLine
		for i := from; i <= startIdx; i++ {
			out = append(out, model.CodeLine{
				Number:  i + 1,
				Text:    truncateLine(redactedLines[i]),
				IsMatch: i == startIdx,
			})
		}
		out = append(out, model.CodeLine{
			Number:  startIdx + 2,
			Text:    fmt.Sprintf("[REDACTED %d PRIVATE KEY LINES]", endIdx-startIdx-1),
			IsMatch: true,
		})
		out = append(out, model.CodeLine{
			Number:  endIdx + 1,
			Text:    truncateLine(redactedLines[endIdx]),
			IsMatch: true,
		})
		for i := endIdx + 1; i <= to && i <= endIdx+snippetContextSize; i++ {
			out = append(out, model.CodeLine{
				Number:  i + 1,
				Text:    truncateLine(redactedLines[i]),
				IsMatch: false,
			})
		}
		return out
	}

	out := make([]model.CodeLine, 0, to-from+1)
	for i := from; i <= to; i++ {
		out = append(out, model.CodeLine{
			Number:  i + 1,
			Text:    truncateLine(redactedLines[i]),
			IsMatch: i >= startIdx && i <= endIdx,
		})
	}
	return out
}

func truncateLine(s string) string {
	const maxLen = 240
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen] + "…"
}

func splitLines(content string) []string {
	content = strings.ReplaceAll(content, "\r\n", "\n")
	return strings.Split(content, "\n")
}

func normalizeConfig(cfg model.ScanConfig) model.ScanConfig {
	def := model.DefaultScanConfig()
	if cfg.Sensitivity == "" {
		cfg.Sensitivity = def.Sensitivity
	} else {
		cfg.Sensitivity = model.ParseSensitivity(string(cfg.Sensitivity))
	}
	if cfg.MaxFileSizeBytes <= 0 {
		cfg.MaxFileSizeBytes = def.MaxFileSizeBytes
	}
	return cfg
}

func sortFindings(findings []model.Finding) {
	sort.Slice(findings, func(i, j int) bool {
		if findings[i].Severity.Rank() != findings[j].Severity.Rank() {
			return findings[i].Severity.Rank() > findings[j].Severity.Rank()
		}
		if findings[i].FilePath != findings[j].FilePath {
			return findings[i].FilePath < findings[j].FilePath
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].Column < findings[j].Column
	})
}

func assignIDs(findings []model.Finding) {
	for i := range findings {
		findings[i].ID = fmt.Sprintf("FND-%04d", i+1)
	}
}

func buildSummary(findings []model.Finding, filesScanned, filesSkipped int, bytesScanned int64, dur time.Duration) model.ScanSummary {
	bySev := map[model.Severity]int{
		model.SeverityCritical: 0,
		model.SeverityHigh:     0,
		model.SeverityMedium:   0,
		model.SeverityLow:      0,
	}
	byCat := map[model.Category]int{
		model.CategoryAPIKey:     0,
		model.CategoryPrivateKey: 0,
		model.CategoryDatabase:   0,
		model.CategoryPassword:   0,
	}
	byConf := map[model.Confidence]int{
		model.ConfidenceHigh:   0,
		model.ConfidenceMedium: 0,
		model.ConfidenceLow:    0,
	}

	rawRisk := 0.0
	for _, f := range findings {
		bySev[f.Severity]++
		byCat[f.Category]++
		byConf[f.Confidence]++

		weight := 5.0
		switch f.Severity {
		case model.SeverityCritical:
			weight = 25.0
		case model.SeverityHigh:
			weight = 14.0
		case model.SeverityMedium:
			weight = 7.0
		case model.SeverityLow:
			weight = 3.0
		}
		rawRisk += weight * f.ConfidenceScore
	}

	// Smooth saturation curve (0-100) so even 1 critical finding is clearly flagged.
	riskScore := 0
	if rawRisk > 0 {
		riskScore = int(math.Round(100 * (1 - math.Exp(-rawRisk/45.0))))
		if riskScore < 5 {
			riskScore = 5
		}
		if riskScore > 100 {
			riskScore = 100
		}
	}

	grade := "A"
	switch {
	case riskScore >= 75:
		grade = "F"
	case riskScore >= 50:
		grade = "D"
	case riskScore >= 25:
		grade = "C"
	case riskScore > 0:
		grade = "B"
	}

	return model.ScanSummary{
		TotalFindings: len(findings),
		BySeverity:    bySev,
		ByCategory:    byCat,
		ByConfidence:  byConf,
		FilesScanned:  filesScanned,
		FilesSkipped:  filesSkipped,
		BytesScanned:  bytesScanned,
		DurationMs:    dur.Milliseconds(),
		RiskScore:     riskScore,
		RiskGrade:     grade,
	}
}
