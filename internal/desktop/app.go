package desktop

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	wailsruntime "github.com/wailsapp/wails/v2/pkg/runtime"

	"github.com/fafuehx/audit-code/internal/model"
	"github.com/fafuehx/audit-code/internal/reporter"
	"github.com/fafuehx/audit-code/internal/scanner"
	"github.com/fafuehx/audit-code/internal/server"
)

// App exposes Audit Code backend operations over Wails v2 native IPC bindings
// (window.go.desktop.App.*) without opening any network port.
type App struct {
	ctx     context.Context
	Version string
	Scanner *scanner.Scanner
	Store   *server.ScanStore
}

// NewApp creates the Wails desktop backend controller with persistent per-user
// scan history (%APPDATA%\AuditCode\history.json) and a stable local HMAC key.
func NewApp(version string) *App {
	sc := scanner.New()
	sc.Fingerprinter = reporter.LoadOrCreateKeyedFingerprinter(server.DefaultKeyPath())
	return NewAppWithStore(version, server.NewPersistentScanStore(server.DefaultHistoryPath()), sc)
}

// NewAppWithStore creates a desktop controller backed by an explicit ScanStore (useful for tests).
func NewAppWithStore(version string, store *server.ScanStore, sc *scanner.Scanner) *App {
	return &App{
		Version: version,
		Scanner: sc,
		Store:   store,
	}
}

// Startup is invoked by Wails when the desktop window initializes.
func (a *App) Startup(ctx context.Context) {
	a.ctx = ctx
}

// Health returns runtime status metadata for the Desktop UI header badge.
func (a *App) Health() map[string]any {
	return map[string]any{
		"status":  "ok",
		"service": "Audit Code",
		"version": a.Version,
		"bind":    "Desktop App (Native IPC)",
		"mode":    "desktop",
	}
}

// Rules returns all built-in detection rules.
func (a *App) Rules() []model.RuleInfo {
	return a.Scanner.Registry.RuleInfos()
}

// Samples returns safe synthetic demo code snippets.
func (a *App) Samples() []server.DemoSample {
	return server.BuiltinSamples()
}

// ListScans returns all session scan summaries sorted newest first.
func (a *App) ListScans() []model.ScanReport {
	return a.Store.ListSummaries()
}

// GetScan returns the full report for scanID.
func (a *App) GetScan(scanID string) (*model.ScanReport, error) {
	report, ok := a.Store.Get(scanID)
	if !ok {
		return nil, fmt.Errorf("scan not found: %s", scanID)
	}
	return report, nil
}

// SnippetRequest defines parameters for synchronous snippet scanning.
type SnippetRequest struct {
	Filename     string `json:"filename"`
	Content      string `json:"content"`
	Sensitivity  string `json:"sensitivity"`
	IncludeTests bool   `json:"include_tests"`
}

// ScanSnippet scans pasted code immediately and stores the report in session history.
func (a *App) ScanSnippet(req SnippetRequest) (*model.ScanReport, error) {
	if strings.TrimSpace(req.Content) == "" {
		return nil, fmt.Errorf("content is required")
	}
	cfg := model.DefaultScanConfig()
	if req.Sensitivity != "" {
		cfg.Sensitivity = model.ParseSensitivity(req.Sensitivity)
	}
	cfg.IncludeTests = req.IncludeTests
	filename := strings.TrimSpace(req.Filename)
	if filename == "" {
		filename = "snippet.txt"
	}
	cfg.Target = filename

	scanID := newDesktopScanID()
	report := a.Scanner.ScanContent(a.baseCtx(), scanID, filename, req.Content, cfg)
	a.Store.Create(report, nil)
	return report, nil
}

// LocalScanRequest defines parameters for local directory/file scanning.
type LocalScanRequest struct {
	Path           string   `json:"path"`
	Sensitivity    string   `json:"sensitivity"`
	IncludeTests   bool     `json:"include_tests"`
	IgnorePatterns []string `json:"ignore_patterns"`
}

// StartLocalScan launches an asynchronous concurrent directory scan and emits
// "scan:progress" events to the Wails frontend.
func (a *App) StartLocalScan(req LocalScanRequest) (*model.ScanReport, error) {
	target := strings.TrimSpace(req.Path)
	if target == "" {
		return nil, fmt.Errorf("path is required")
	}
	absPath, err := filepath.Abs(target)
	if err != nil {
		return nil, fmt.Errorf("invalid path: %w", err)
	}
	if _, err := os.Stat(absPath); err != nil {
		return nil, fmt.Errorf("path not accessible: %w", err)
	}

	cfg := model.DefaultScanConfig()
	cfg.Target = absPath
	if req.Sensitivity != "" {
		cfg.Sensitivity = model.ParseSensitivity(req.Sensitivity)
	}
	cfg.IncludeTests = req.IncludeTests
	cfg.IgnorePatterns = req.IgnorePatterns

	scanID := newDesktopScanID()
	scanCtx, cancel := context.WithCancel(a.baseCtx())

	initial := &model.ScanReport{
		ID:         scanID,
		SourceType: "local",
		TargetName: absPath,
		Status:     model.StatusRunning,
		StartedAt:  time.Now().UTC(),
		Config:     cfg,
		Findings:   []model.Finding{},
	}
	a.Store.Create(initial, cancel)

	go func() {
		defer cancel()
		report, _ := a.Scanner.ScanPath(scanCtx, scanID, "local", absPath, cfg, func(ev model.ProgressEvent) {
			a.emitProgress(ev)
		})
		if report != nil {
			a.Store.Update(report)
		}
	}()

	return initial, nil
}

// GitHistoryRequest defines parameters for scanning Git commit history.
type GitHistoryRequest struct {
	Path           string   `json:"path"`
	Sensitivity    string   `json:"sensitivity"`
	IncludeTests   bool     `json:"include_tests"`
	AllBranches    bool     `json:"all_branches"`
	MaxCommits     int      `json:"max_commits"`
	IgnorePatterns []string `json:"ignore_patterns"`
}

// StartGitHistoryScan walks Git commits in pure Go to uncover historical and deleted secrets.
func (a *App) StartGitHistoryScan(req GitHistoryRequest) (*model.ScanReport, error) {
	target := strings.TrimSpace(req.Path)
	if target == "" {
		return nil, fmt.Errorf("repository path is required")
	}
	absPath, err := filepath.Abs(target)
	if err != nil {
		return nil, fmt.Errorf("invalid path: %w", err)
	}
	if _, err := os.Stat(absPath); err != nil {
		return nil, fmt.Errorf("path not accessible: %w", err)
	}

	cfg := model.DefaultScanConfig()
	cfg.Target = absPath
	cfg.GitHistory = true
	cfg.GitAllBranches = req.AllBranches
	if req.MaxCommits >= 0 {
		cfg.MaxCommits = req.MaxCommits
	}
	if req.Sensitivity != "" {
		cfg.Sensitivity = model.ParseSensitivity(req.Sensitivity)
	}
	cfg.IncludeTests = req.IncludeTests
	cfg.IgnorePatterns = req.IgnorePatterns

	scanID := newDesktopScanID()
	scanCtx, cancel := context.WithCancel(a.baseCtx())

	initial := &model.ScanReport{
		ID:         scanID,
		SourceType: "git_history",
		TargetName: absPath,
		Status:     model.StatusRunning,
		StartedAt:  time.Now().UTC(),
		Config:     cfg,
		Findings:   []model.Finding{},
	}
	a.Store.Create(initial, cancel)

	go func() {
		defer cancel()
		report, err := a.Scanner.ScanGitHistory(scanCtx, scanID, absPath, cfg, func(ev model.ProgressEvent) {
			a.emitProgress(ev)
		})
		if report != nil {
			a.Store.Update(report)
			if err != nil {
				a.emitProgress(model.ProgressEvent{
					ScanID:    scanID,
					Status:    model.StatusFailed,
					Error:     report.Error,
					Timestamp: time.Now().UTC(),
				})
			}
		}
	}()

	return initial, nil
}

// UploadFilePayload transfers a browser-dropped file over Wails IPC.
type UploadFilePayload struct {
	Name          string `json:"name"`
	ContentBase64 string `json:"content_base64"`
}

// UploadScanRequest holds dropped files or a single .zip archive for hardened extraction and scanning.
type UploadScanRequest struct {
	Files          []UploadFilePayload `json:"files"`
	Sensitivity    string              `json:"sensitivity"`
	IncludeTests   bool                `json:"include_tests"`
	IgnorePatterns []string            `json:"ignore_patterns"`
}

// StartUploadScan validates and scans dropped files or a .zip archive using the same
// Zip Slip, Zip Bomb, and symlink protections as the HTTP server.
func (a *App) StartUploadScan(req UploadScanRequest) (*model.ScanReport, error) {
	if len(req.Files) == 0 {
		return nil, fmt.Errorf("no files provided")
	}
	if len(req.Files) > server.MaxExtractedFiles {
		return nil, server.ErrZipBombFileCount
	}

	tmpDir, err := os.MkdirTemp("", "auditcode-desktop-upload-*")
	if err != nil {
		return nil, fmt.Errorf("failed to allocate temp workspace: %w", err)
	}

	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = os.RemoveAll(tmpDir)
		}
	}()

	var totalBytes int64
	var label string

	if len(req.Files) == 1 && strings.HasSuffix(strings.ToLower(req.Files[0].Name), ".zip") {
		label = filepath.Base(req.Files[0].Name)
		rawZip, err := base64.StdEncoding.DecodeString(req.Files[0].ContentBase64)
		if err != nil {
			return nil, fmt.Errorf("invalid base64 archive payload: %w", err)
		}
		if int64(len(rawZip)) > server.MaxUploadBytes {
			return nil, fmt.Errorf("archive exceeds 50 MB upload limit")
		}
		zipTmp, err := os.CreateTemp("", "auditcode-desktop-zip-*.zip")
		if err != nil {
			return nil, err
		}
		zipPath := zipTmp.Name()
		defer os.Remove(zipPath)
		if _, err := zipTmp.Write(rawZip); err != nil {
			_ = zipTmp.Close()
			return nil, err
		}
		_ = zipTmp.Close()

		if _, err := server.ExtractZipSafely(zipPath, tmpDir); err != nil {
			return nil, err
		}
	} else {
		label = fmt.Sprintf("%d uploaded file(s)", len(req.Files))
		if len(req.Files) == 1 {
			label = filepath.Base(req.Files[0].Name)
		}
		for _, f := range req.Files {
			raw, err := base64.StdEncoding.DecodeString(f.ContentBase64)
			if err != nil {
				return nil, fmt.Errorf("failed to decode file %s: %w", f.Name, err)
			}
			if _, err := server.SaveUploadedFileSafely(tmpDir, f.Name, bytes.NewReader(raw), &totalBytes); err != nil {
				return nil, err
			}
		}
	}

	cfg := model.DefaultScanConfig()
	cfg.Target = tmpDir
	if req.Sensitivity != "" {
		cfg.Sensitivity = model.ParseSensitivity(req.Sensitivity)
	}
	cfg.IncludeTests = req.IncludeTests
	cfg.IgnorePatterns = req.IgnorePatterns

	scanID := newDesktopScanID()
	scanCtx, cancel := context.WithCancel(a.baseCtx())

	initial := &model.ScanReport{
		ID:         scanID,
		SourceType: "upload",
		TargetName: label,
		Status:     model.StatusRunning,
		StartedAt:  time.Now().UTC(),
		Config:     cfg,
		Findings:   []model.Finding{},
	}
	initial.Config.Target = label
	a.Store.Create(initial, cancel)

	cleanupOnErr = false
	go func() {
		defer cancel()
		defer os.RemoveAll(tmpDir)
		report, _ := a.Scanner.ScanPath(scanCtx, scanID, "upload", label, cfg, func(ev model.ProgressEvent) {
			a.emitProgress(ev)
		})
		if report != nil {
			report.Config.Target = label
			a.Store.Update(report)
		}
	}()

	return initial, nil
}

// CancelOrDeleteScan cancels a running scan or removes a finished scan from memory and disk.
func (a *App) CancelOrDeleteScan(scanID string) (map[string]string, error) {
	cancelled, existed := a.Store.CancelOrDelete(scanID)
	if !existed {
		return nil, fmt.Errorf("scan not found: %s", scanID)
	}
	action := "deleted"
	if cancelled {
		action = "cancelled"
	}
	return map[string]string{"id": scanID, "action": action}, nil
}

// ClearHistory removes all completed/cancelled/failed scans from memory and disk.
func (a *App) ClearHistory() map[string]int {
	removed := a.Store.ClearCompleted()
	return map[string]int{"removed": removed}
}

// BrowseDirectory opens the native OS folder chooser dialog.
func (a *App) BrowseDirectory(title string) (string, error) {
	if a.ctx == nil {
		return "", fmt.Errorf("desktop runtime not initialized")
	}
	if strings.TrimSpace(title) == "" {
		title = "Select Project Directory"
	}
	return wailsruntime.OpenDirectoryDialog(a.ctx, wailsruntime.OpenDialogOptions{
		Title: title,
	})
}

// ExportScanNative opens the native OS Save File dialog and writes JSON, SARIF, or CSV.
func (a *App) ExportScanNative(scanID, format string) (string, error) {
	if a.ctx == nil {
		return "", fmt.Errorf("desktop runtime not initialized")
	}
	report, ok := a.Store.Get(scanID)
	if !ok {
		return "", fmt.Errorf("scan not found: %s", scanID)
	}
	format = strings.ToLower(strings.TrimSpace(format))
	if format == "" {
		format = "json"
	}

	var filter wailsruntime.FileFilter
	switch format {
	case "json":
		filter = wailsruntime.FileFilter{DisplayName: "JSON Report (*.json)", Pattern: "*.json"}
	case "sarif":
		filter = wailsruntime.FileFilter{DisplayName: "SARIF 2.1.0 Report (*.sarif)", Pattern: "*.sarif"}
	case "csv":
		filter = wailsruntime.FileFilter{DisplayName: "CSV Spreadsheet (*.csv)", Pattern: "*.csv"}
	default:
		return "", fmt.Errorf("unsupported export format: %s", format)
	}

	destPath, err := wailsruntime.SaveFileDialog(a.ctx, wailsruntime.SaveDialogOptions{
		Title:           "Export Audit Code Report",
		DefaultFilename: fmt.Sprintf("auditcode-%s.%s", scanID, format),
		Filters:         []wailsruntime.FileFilter{filter},
	})
	if err != nil {
		return "", err
	}
	if destPath == "" {
		// User cancelled save dialog.
		return "", nil
	}

	f, err := os.Create(destPath)
	if err != nil {
		return "", err
	}
	defer f.Close()

	switch format {
	case "json":
		err = reporter.WriteJSON(f, report)
	case "sarif":
		err = reporter.WriteSARIF(f, report, a.Version)
	case "csv":
		err = reporter.WriteCSV(f, report)
	}
	if err != nil {
		return "", err
	}
	return destPath, nil
}

func (a *App) emitProgress(ev model.ProgressEvent) {
	a.Store.Publish(ev)
	if a.ctx != nil {
		wailsruntime.EventsEmit(a.ctx, "scan:progress", ev)
	}
}

func (a *App) baseCtx() context.Context {
	if a.ctx != nil {
		return a.ctx
	}
	return context.Background()
}

func newDesktopScanID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "scan_" + hex.EncodeToString(b)
}
