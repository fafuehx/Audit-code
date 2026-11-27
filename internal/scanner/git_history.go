package scanner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
	"time"

	"github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/format/diff"
	"github.com/go-git/go-git/v5/plumbing/object"

	"github.com/fafuehx/audit-code/internal/config"
	"github.com/fafuehx/audit-code/internal/model"
)

const binaryCheckBytes = 8192

// ScanGitHistory walks commit history of a Git repository purely in Go (no external git binary needed)
// and scans added/modified lines in each commit to uncover historical or previously deleted secrets.
func (s *Scanner) ScanGitHistory(ctx context.Context, scanID, repoPath string, cfg model.ScanConfig, onProgress ProgressCallback) (*model.ScanReport, error) {
	started := time.Now().UTC()
	cfg = normalizeConfig(cfg)
	cfg.GitHistory = true

	// Merge optional .auditcode.json at repository root.
	cfg = config.LoadProjectConfig(repoPath, cfg)

	report := &model.ScanReport{
		ID:         scanID,
		SourceType: "git_history",
		TargetName: repoPath,
		Status:     model.StatusRunning,
		StartedAt:  started,
		Config:     cfg,
		Findings:   []model.Finding{},
	}

	repo, err := git.PlainOpenWithOptions(repoPath, &git.PlainOpenOptions{DetectDotGit: true})
	if err != nil {
		now := time.Now().UTC()
		report.CompletedAt = &now
		report.Status = model.StatusFailed
		report.Error = fmt.Sprintf("not a valid Git repository: %v", err)
		return report, fmt.Errorf("failed to open git repository %q: %w", repoPath, err)
	}

	logOpts := &git.LogOptions{
		All:   cfg.GitAllBranches,
		Order: git.LogOrderCommitterTime,
	}
	iter, err := repo.Log(logOpts)
	if err != nil {
		now := time.Now().UTC()
		report.CompletedAt = &now
		report.Status = model.StatusFailed
		report.Error = fmt.Sprintf("failed to read git history (empty repository or detached HEAD): %v", err)
		return report, err
	}
	defer iter.Close()

	matcher := config.LoadIgnoreFiles(repoPath, cfg.IgnorePatterns)

	visitedCommits := make(map[plumbing.Hash]struct{})
	seenFingerprints := make(map[string]struct{})
	var allFindings []model.Finding

	commitsScanned := 0
	filesScanned := 0
	filesSkipped := 0
	var bytesScanned int64
	lastEmit := time.Now()

	for {
		select {
		case <-ctx.Done():
			goto finish
		default:
		}

		if cfg.MaxCommits > 0 && commitsScanned >= cfg.MaxCommits {
			break
		}

		commit, err := iter.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			now := time.Now().UTC()
			report.CompletedAt = &now
			report.Status = model.StatusFailed
			report.Error = fmt.Sprintf("error traversing git commits: %v", err)
			return report, err
		}

		if _, seen := visitedCommits[commit.Hash]; seen {
			continue
		}
		visitedCommits[commit.Hash] = struct{}{}
		commitsScanned++

		commitInfo := buildCommitInfo(commit)

		cFiles, cSkipped, cBytes, cFindings := s.scanSingleCommit(ctx, commit, commitInfo, matcher, cfg)
		filesScanned += cFiles
		filesSkipped += cSkipped
		bytesScanned += cBytes

		for _, f := range cFindings {
			// Deduplicate identical secret occurrences across commits so each leaked
			// secret is reported cleanly without spam across rebased/merge commits.
			if _, exists := seenFingerprints[f.Fingerprint]; exists {
				continue
			}
			seenFingerprints[f.Fingerprint] = struct{}{}
			allFindings = append(allFindings, f)
		}

		if onProgress != nil && time.Since(lastEmit) >= 80*time.Millisecond {
			lastEmit = time.Now()
			onProgress(model.ProgressEvent{
				ScanID:         scanID,
				Status:         model.StatusRunning,
				FilesScanned:   filesScanned,
				FilesSkipped:   filesSkipped,
				CommitsScanned: commitsScanned,
				FindingsCount:  len(allFindings),
				CurrentCommit:  fmt.Sprintf("%s — %s", commitInfo.ShortHash, commitInfo.Message),
				Timestamp:      time.Now().UTC(),
			})
		}
	}

finish:
	sortFindings(allFindings)
	assignIDs(allFindings)

	now := time.Now().UTC()
	report.CompletedAt = &now
	report.Findings = allFindings
	report.Summary = buildSummary(allFindings, filesScanned, filesSkipped, bytesScanned, now.Sub(started))
	report.Summary.CommitsScanned = commitsScanned

	if ctx.Err() != nil {
		report.Status = model.StatusCancelled
		report.Error = "scan cancelled"
	} else {
		report.Status = model.StatusCompleted
	}

	if onProgress != nil {
		onProgress(model.ProgressEvent{
			ScanID:         scanID,
			Status:         report.Status,
			FilesScanned:   report.Summary.FilesScanned,
			FilesSkipped:   report.Summary.FilesSkipped,
			CommitsScanned: report.Summary.CommitsScanned,
			FindingsCount:  report.Summary.TotalFindings,
			Error:          report.Error,
			Timestamp:      now,
		})
	}

	return report, nil
}

func (s *Scanner) scanSingleCommit(
	ctx context.Context,
	commit *object.Commit,
	info *model.GitCommitInfo,
	matcher *config.IgnoreMatcher,
	cfg model.ScanConfig,
) (filesScanned int, filesSkipped int, bytesScanned int64, findings []model.Finding) {
	commitTree, err := commit.Tree()
	if err != nil {
		return 0, 0, 0, nil
	}

	// Root commit (no parents): scan all non-ignored text files introduced in this commit.
	if commit.NumParents() == 0 {
		fileIter := commitTree.Files()
		defer fileIter.Close()
		_ = fileIter.ForEach(func(f *object.File) error {
			select {
			case <-ctx.Done():
				return ctx.Err()
			default:
			}
			relPath := strings.TrimPrefix(f.Name, "./")
			if shouldSkipGitPath(relPath, matcher) {
				filesSkipped++
				return nil
			}
			if f.Size <= 0 || f.Size > cfg.MaxFileSizeBytes {
				filesSkipped++
				return nil
			}
			content, ok := readTextBlob(f)
			if !ok {
				filesSkipped++
				return nil
			}
			filesScanned++
			bytesScanned += int64(len(content))

			lines := splitLines(content)
			fileFindings := s.scanLines(ctx, relPath, lines, cfg)
			for i := range fileFindings {
				attachCommitInfo(&fileFindings[i], info)
			}
			findings = append(findings, fileFindings...)
			return nil
		})
		return
	}

	// Non-root commit: diff against first parent and scan lines added in this commit.
	parent, err := commit.Parent(0)
	if err != nil {
		return 0, 0, 0, nil
	}
	parentTree, err := parent.Tree()
	if err != nil {
		return 0, 0, 0, nil
	}

	changes, err := object.DiffTreeWithOptions(ctx, parentTree, commitTree, &object.DiffTreeOptions{
		OnlyExactRenames: true,
	})
	if err != nil {
		return 0, 0, 0, nil
	}

	for _, change := range changes {
		select {
		case <-ctx.Done():
			return
		default:
		}

		// Skip deletions (no target file in this commit).
		if change.To.Name == "" {
			continue
		}
		relPath := strings.TrimPrefix(change.To.Name, "./")
		if shouldSkipGitPath(relPath, matcher) {
			filesSkipped++
			continue
		}

		_, toFile, err := change.Files()
		if err != nil || toFile == nil {
			filesSkipped++
			continue
		}
		if toFile.Size <= 0 || toFile.Size > cfg.MaxFileSizeBytes {
			filesSkipped++
			continue
		}

		content, ok := readTextBlob(toFile)
		if !ok {
			filesSkipped++
			continue
		}

		patch, err := change.PatchContext(ctx)
		if err != nil {
			filesSkipped++
			continue
		}

		addedLines := extractAddedLineNumbers(patch)
		if len(addedLines) == 0 {
			continue
		}

		filesScanned++
		bytesScanned += int64(len(content))

		lines := splitLines(content)
		fileFindings := s.scanLines(ctx, relPath, lines, cfg)
		for _, f := range fileFindings {
			if findingTouchesLines(f, addedLines) {
				attachCommitInfo(&f, info)
				findings = append(findings, f)
			}
		}
	}

	return
}

func shouldSkipGitPath(relPath string, matcher *config.IgnoreMatcher) bool {
	// Check every parent directory component against ignored directories.
	dir := path.Dir(relPath)
	for dir != "." && dir != "/" && dir != "" {
		if matcher.ShouldIgnoreDir(dir) {
			return true
		}
		next := path.Dir(dir)
		if next == dir {
			break
		}
		dir = next
	}
	return matcher.ShouldIgnoreFile(relPath)
}

func readTextBlob(f *object.File) (string, bool) {
	r, err := f.Reader()
	if err != nil {
		return "", false
	}
	defer r.Close()

	data, err := io.ReadAll(r)
	if err != nil {
		return "", false
	}
	checkLen := len(data)
	if checkLen > binaryCheckBytes {
		checkLen = binaryCheckBytes
	}
	if bytes.IndexByte(data[:checkLen], 0) != -1 {
		return "", false
	}
	return string(data), true
}

// extractAddedLineNumbers walks a go-git diff Patch and returns a 1-based set
// of all line numbers in the destination ("To") file that were added in this commit.
func extractAddedLineNumbers(p *object.Patch) map[int]bool {
	added := make(map[int]bool)
	for _, fp := range p.FilePatches() {
		if fp.IsBinary() {
			continue
		}
		toLine := 1
		for _, chunk := range fp.Chunks() {
			content := chunk.Content()
			if content == "" {
				continue
			}
			lineCount := strings.Count(content, "\n")
			if !strings.HasSuffix(content, "\n") {
				lineCount++
			}
			switch chunk.Type() {
			case diff.Equal:
				toLine += lineCount
			case diff.Add:
				for i := 0; i < lineCount; i++ {
					added[toLine+i] = true
				}
				toLine += lineCount
			case diff.Delete:
				// Deletions do not advance line numbers in the new ("To") file.
			}
		}
	}
	return added
}

func findingTouchesLines(f model.Finding, added map[int]bool) bool {
	end := f.EndLine
	if end < f.Line {
		end = f.Line
	}
	for ln := f.Line; ln <= end; ln++ {
		if added[ln] {
			return true
		}
	}
	return false
}

func buildCommitInfo(c *object.Commit) *model.GitCommitInfo {
	hash := c.Hash.String()
	short := hash
	if len(short) > 8 {
		short = short[:8]
	}
	msg := strings.TrimSpace(c.Message)
	if idx := strings.IndexAny(msg, "\r\n"); idx != -1 {
		msg = strings.TrimSpace(msg[:idx])
	}
	if len(msg) > 120 {
		msg = msg[:120] + "…"
	}
	return &model.GitCommitInfo{
		Hash:      hash,
		ShortHash: short,
		Author:    c.Author.Name,
		Email:     c.Author.Email,
		Date:      c.Author.When.UTC().Format(time.RFC3339),
		Message:   msg,
	}
}

func attachCommitInfo(f *model.Finding, info *model.GitCommitInfo) {
	cp := *info
	f.Commit = &cp
	if !strings.Contains(f.Remediation, "git-filter-repo") {
		f.Remediation += fmt.Sprintf(
			" (Exposed in Git commit %s: rotate the secret first, then purge it from Git history using git-filter-repo or BFG Repo-Cleaner.)",
			info.ShortHash,
		)
	}
}
