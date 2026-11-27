package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/fafuehx/audit-code/internal/model"
	"github.com/fafuehx/audit-code/internal/reporter"
	"github.com/fafuehx/audit-code/internal/scanner"
	"github.com/fafuehx/audit-code/web"
)

// Server hosts Audit Code's hardened local REST/SSE API and embedded React UI.
type Server struct {
	Version   string
	Port      int
	Token     string
	DevOrigin string
	Scanner   *scanner.Scanner
	Store     *ScanStore
	uiFS      fs.FS
}

// New constructs a hardened localhost-only Server with a fresh random session token
// and an in-memory ScanStore. Use NewPersistent for disk-backed history persistence.
func New(port int, version, devOrigin string) (*Server, error) {
	return NewWithStore(port, version, devOrigin, NewScanStore(), scanner.New())
}

// NewPersistent constructs a Server backed by persistent per-user scan history
// (%APPDATA%\AuditCode\history.json) and a stable local HMAC fingerprint key.
func NewPersistent(port int, version, devOrigin string) (*Server, error) {
	sc := scanner.New()
	sc.Fingerprinter = reporter.LoadOrCreateKeyedFingerprinter(DefaultKeyPath())
	return NewWithStore(port, version, devOrigin, NewPersistentScanStore(DefaultHistoryPath()), sc)
}

// NewWithStore constructs a Server with an explicit ScanStore and Scanner.
func NewWithStore(port int, version, devOrigin string, store *ScanStore, sc *scanner.Scanner) (*Server, error) {
	tok, err := GenerateSessionToken()
	if err != nil {
		return nil, fmt.Errorf("failed to generate session token: %w", err)
	}
	subFS, err := fs.Sub(web.DistFS, "dist")
	if err != nil {
		return nil, fmt.Errorf("failed to mount embedded web/dist: %w", err)
	}
	return &Server{
		Version:   version,
		Port:      port,
		Token:     tok,
		DevOrigin: devOrigin,
		Scanner:   sc,
		Store:     store,
		uiFS:      subFS,
	}, nil
}

// Handler returns the fully wired HTTP handler wrapped with SecurityMiddleware.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	// API endpoints (protected by Host check + Origin check + X-AuditCode-Token)
	mux.HandleFunc("GET /api/health", s.handleHealth)
	mux.HandleFunc("GET /api/rules", s.handleRules)
	mux.HandleFunc("GET /api/samples", s.handleSamples)
	mux.HandleFunc("GET /api/scans", s.handleListScans)
	mux.HandleFunc("DELETE /api/scans", s.handleClearScans)
	mux.HandleFunc("POST /api/scans/local", s.handleLocalScan)
	mux.HandleFunc("POST /api/scans/git-history", s.handleGitHistoryScan)
	mux.HandleFunc("POST /api/scans/upload", s.handleUploadScan)
	mux.HandleFunc("POST /api/scans/snippet", s.handleSnippetScan)
	mux.HandleFunc("GET /api/scans/{id}", s.handleGetScan)
	mux.HandleFunc("GET /api/scans/{id}/events", s.handleScanEvents)
	mux.HandleFunc("GET /api/scans/{id}/export", s.handleExportScan)
	mux.HandleFunc("DELETE /api/scans/{id}", s.handleDeleteScan)

	// Embedded Web UI (SPA with dynamic session token injection into index.html)
	mux.HandleFunc("/", s.handleUI)

	return SecurityMiddleware(SecurityConfig{
		Port:      s.Port,
		Token:     s.Token,
		DevOrigin: s.DevOrigin,
	}, mux)
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"service": "Audit Code",
		"version": s.Version,
		"bind":    fmt.Sprintf("127.0.0.1:%d", s.Port),
	})
}

func (s *Server) handleRules(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"rules": s.Scanner.Registry.RuleInfos(),
	})
}

func (s *Server) handleSamples(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"samples": BuiltinSamples(),
	})
}

func (s *Server) handleListScans(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"scans": s.Store.ListSummaries(),
	})
}

func (s *Server) handleClearScans(w http.ResponseWriter, r *http.Request) {
	removed := s.Store.ClearCompleted()
	writeJSON(w, http.StatusOK, map[string]any{
		"removed": removed,
	})
}

type localScanRequest struct {
	Path           string   `json:"path"`
	Sensitivity    string   `json:"sensitivity"`
	IncludeTests   *bool    `json:"include_tests"`
	IgnorePatterns []string `json:"ignore_patterns"`
}

func (s *Server) handleLocalScan(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // 1 MB JSON body cap
	var req localScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON request body")
		return
	}
	target := strings.TrimSpace(req.Path)
	if target == "" {
		writeJSONError(w, http.StatusBadRequest, "path is required")
		return
	}
	absPath, err := filepath.Abs(target)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid path")
		return
	}
	if _, err := os.Stat(absPath); err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("path not accessible: %v", err))
		return
	}

	cfg := model.DefaultScanConfig()
	cfg.Target = absPath
	if req.Sensitivity != "" {
		cfg.Sensitivity = model.ParseSensitivity(req.Sensitivity)
	}
	if req.IncludeTests != nil {
		cfg.IncludeTests = *req.IncludeTests
	}
	cfg.IgnorePatterns = req.IgnorePatterns

	scanID := newScanID()
	scanCtx, cancel := context.WithCancel(context.Background())

	initial := &model.ScanReport{
		ID:         scanID,
		SourceType: "local",
		TargetName: absPath,
		Status:     model.StatusRunning,
		StartedAt:  time.Now().UTC(),
		Config:     cfg,
		Findings:   []model.Finding{},
	}
	s.Store.Create(initial, cancel)

	go func() {
		defer cancel()
		report, _ := s.Scanner.ScanPath(scanCtx, scanID, "local", absPath, cfg, func(ev model.ProgressEvent) {
			s.Store.Publish(ev)
		})
		if report != nil {
			s.Store.Update(report)
		}
	}()

	writeJSON(w, http.StatusAccepted, initial)
}

type gitHistoryScanRequest struct {
	Path           string   `json:"path"`
	Sensitivity    string   `json:"sensitivity"`
	IncludeTests   *bool    `json:"include_tests"`
	AllBranches    bool     `json:"all_branches"`
	MaxCommits     int      `json:"max_commits"`
	IgnorePatterns []string `json:"ignore_patterns"`
}

func (s *Server) handleGitHistoryScan(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	var req gitHistoryScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON request body")
		return
	}
	target := strings.TrimSpace(req.Path)
	if target == "" {
		writeJSONError(w, http.StatusBadRequest, "repository path is required")
		return
	}
	absPath, err := filepath.Abs(target)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid path")
		return
	}
	if _, err := os.Stat(absPath); err != nil {
		writeJSONError(w, http.StatusBadRequest, fmt.Sprintf("path not accessible: %v", err))
		return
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
	if req.IncludeTests != nil {
		cfg.IncludeTests = *req.IncludeTests
	}
	cfg.IgnorePatterns = req.IgnorePatterns

	scanID := newScanID()
	scanCtx, cancel := context.WithCancel(context.Background())

	initial := &model.ScanReport{
		ID:         scanID,
		SourceType: "git_history",
		TargetName: absPath,
		Status:     model.StatusRunning,
		StartedAt:  time.Now().UTC(),
		Config:     cfg,
		Findings:   []model.Finding{},
	}
	s.Store.Create(initial, cancel)

	go func() {
		defer cancel()
		report, err := s.Scanner.ScanGitHistory(scanCtx, scanID, absPath, cfg, func(ev model.ProgressEvent) {
			s.Store.Publish(ev)
		})
		if report != nil {
			s.Store.Update(report)
			if err != nil {
				s.Store.Publish(model.ProgressEvent{
					ScanID:    scanID,
					Status:    model.StatusFailed,
					Error:     report.Error,
					Timestamp: time.Now().UTC(),
				})
			}
		}
	}()

	writeJSON(w, http.StatusAccepted, initial)
}

func (s *Server) handleUploadScan(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, MaxUploadBytes)
	if err := r.ParseMultipartForm(16 << 20); err != nil {
		writeJSONError(w, http.StatusBadRequest, "upload exceeds 50 MB limit or invalid multipart form")
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}()

	files := r.MultipartForm.File["files"]
	if len(files) == 0 {
		writeJSONError(w, http.StatusBadRequest, "no files provided in multipart field 'files'")
		return
	}
	if len(files) > MaxExtractedFiles {
		writeJSONError(w, http.StatusBadRequest, ErrZipBombFileCount.Error())
		return
	}

	tmpDir, err := os.MkdirTemp("", "auditcode-upload-*")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to allocate temporary workspace")
		return
	}

	var totalBytes int64
	var label string
	cleanupOnErr := true
	defer func() {
		if cleanupOnErr {
			_ = os.RemoveAll(tmpDir)
		}
	}()

	if len(files) == 1 && strings.HasSuffix(strings.ToLower(files[0].Filename), ".zip") {
		label = filepath.Base(files[0].Filename)
		zipTmp, err := os.CreateTemp("", "auditcode-zip-*.zip")
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "failed to store uploaded archive")
			return
		}
		zipPath := zipTmp.Name()
		defer os.Remove(zipPath)

		src, err := files[0].Open()
		if err != nil {
			_ = zipTmp.Close()
			writeJSONError(w, http.StatusBadRequest, "failed to open uploaded zip")
			return
		}
		_, copyErr := io.Copy(zipTmp, io.LimitReader(src, MaxUploadBytes+1))
		_ = src.Close()
		_ = zipTmp.Close()
		if copyErr != nil {
			writeJSONError(w, http.StatusBadRequest, "failed to read uploaded zip")
			return
		}

		if _, err := ExtractZipSafely(zipPath, tmpDir); err != nil {
			status := http.StatusBadRequest
			if errors.Is(err, ErrZipSlip) || errors.Is(err, ErrZipBombTotalLimit) || errors.Is(err, ErrZipBombFileCount) {
				status = http.StatusUnprocessableEntity
			}
			writeJSONError(w, status, err.Error())
			return
		}
	} else {
		label = fmt.Sprintf("%d uploaded file(s)", len(files))
		if len(files) == 1 {
			label = filepath.Base(files[0].Filename)
		}
		for _, fh := range files {
			src, err := fh.Open()
			if err != nil {
				writeJSONError(w, http.StatusBadRequest, "failed to read uploaded file")
				return
			}
			_, saveErr := SaveUploadedFileSafely(tmpDir, fh.Filename, src, &totalBytes)
			_ = src.Close()
			if saveErr != nil {
				writeJSONError(w, http.StatusUnprocessableEntity, saveErr.Error())
				return
			}
		}
	}

	cfg := model.DefaultScanConfig()
	cfg.Target = tmpDir
	if sens := r.FormValue("sensitivity"); sens != "" {
		cfg.Sensitivity = model.ParseSensitivity(sens)
	}
	if inc := r.FormValue("include_tests"); inc == "false" {
		cfg.IncludeTests = false
	}
	if rawIgnore := strings.TrimSpace(r.FormValue("ignore_patterns")); rawIgnore != "" {
		for _, line := range strings.Split(rawIgnore, "\n") {
			if p := strings.TrimSpace(line); p != "" {
				cfg.IgnorePatterns = append(cfg.IgnorePatterns, p)
			}
		}
	}

	scanID := newScanID()
	scanCtx, cancel := context.WithCancel(context.Background())

	initial := &model.ScanReport{
		ID:         scanID,
		SourceType: "upload",
		TargetName: label,
		Status:     model.StatusRunning,
		StartedAt:  time.Now().UTC(),
		Config:     cfg,
		Findings:   []model.Finding{},
	}
	// Do not expose internal temp path in API payload.
	initial.Config.Target = label
	s.Store.Create(initial, cancel)

	cleanupOnErr = false
	go func() {
		defer cancel()
		defer os.RemoveAll(tmpDir)
		report, _ := s.Scanner.ScanPath(scanCtx, scanID, "upload", label, cfg, func(ev model.ProgressEvent) {
			s.Store.Publish(ev)
		})
		if report != nil {
			report.Config.Target = label
			s.Store.Update(report)
		}
	}()

	writeJSON(w, http.StatusAccepted, initial)
}

type snippetScanRequest struct {
	Filename     string `json:"filename"`
	Content      string `json:"content"`
	Sensitivity  string `json:"sensitivity"`
	IncludeTests *bool  `json:"include_tests"`
}

func (s *Server) handleSnippetScan(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 2<<20) // 2 MB snippet limit
	var req snippetScanRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON request body")
		return
	}
	if strings.TrimSpace(req.Content) == "" {
		writeJSONError(w, http.StatusBadRequest, "content is required")
		return
	}

	cfg := model.DefaultScanConfig()
	if req.Sensitivity != "" {
		cfg.Sensitivity = model.ParseSensitivity(req.Sensitivity)
	}
	if req.IncludeTests != nil {
		cfg.IncludeTests = *req.IncludeTests
	}
	filename := strings.TrimSpace(req.Filename)
	if filename == "" {
		filename = "snippet.txt"
	}
	cfg.Target = filename

	scanID := newScanID()
	report := s.Scanner.ScanContent(r.Context(), scanID, filename, req.Content, cfg)
	s.Store.Create(report, nil)

	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleGetScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	report, ok := s.Store.Get(id)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "scan not found")
		return
	}
	writeJSON(w, http.StatusOK, report)
}

func (s *Server) handleDeleteScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	cancelled, existed := s.Store.CancelOrDelete(id)
	if !existed {
		writeJSONError(w, http.StatusNotFound, "scan not found")
		return
	}
	action := "deleted"
	if cancelled {
		action = "cancelled"
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"id":     id,
		"action": action,
	})
}

func (s *Server) handleExportScan(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	report, ok := s.Store.Get(id)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "scan not found")
		return
	}

	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}

	switch format {
	case "json":
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="auditcode-%s.json"`, id))
		_ = reporter.WriteJSON(w, report)
	case "sarif":
		w.Header().Set("Content-Type", "application/sarif+json; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="auditcode-%s.sarif"`, id))
		_ = reporter.WriteSARIF(w, report, s.Version)
	case "csv":
		w.Header().Set("Content-Type", "text/csv; charset=utf-8")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="auditcode-%s.csv"`, id))
		_ = reporter.WriteCSV(w, report)
	default:
		writeJSONError(w, http.StatusBadRequest, "unsupported format; expected json, sarif, or csv")
	}
}

func (s *Server) handleScanEvents(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ch, lastEv, report, unsub, ok := s.Store.Subscribe(id)
	if !ok {
		writeJSONError(w, http.StatusNotFound, "scan not found")
		return
	}
	defer unsub()

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSONError(w, http.StatusInternalServerError, "streaming not supported")
		return
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Connection", "keep-alive")

	sendEvent := func(ev model.ProgressEvent) {
		data, err := json.Marshal(ev)
		if err != nil {
			return
		}
		_, _ = fmt.Fprintf(w, "event: progress\ndata: %s\n\n", data)
		flusher.Flush()
	}

	// If scan already finished before SSE connected, emit terminal event immediately.
	if report != nil && report.Status != model.StatusRunning && report.Status != model.StatusQueued {
		sendEvent(model.ProgressEvent{
			ScanID:        report.ID,
			Status:        report.Status,
			FilesScanned:  report.Summary.FilesScanned,
			FilesSkipped:  report.Summary.FilesSkipped,
			FindingsCount: report.Summary.TotalFindings,
			Error:         report.Error,
			Timestamp:     time.Now().UTC(),
		})
		return
	}

	if lastEv != nil {
		sendEvent(*lastEv)
	}

	ticker := time.NewTicker(15 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-ticker.C:
			_, _ = fmt.Fprint(w, ": heartbeat\n\n")
			flusher.Flush()
		case ev, open := <-ch:
			if !open {
				return
			}
			sendEvent(ev)
			if ev.Status == model.StatusCompleted || ev.Status == model.StatusCancelled || ev.Status == model.StatusFailed {
				return
			}
		}
	}
}

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	if strings.HasPrefix(r.URL.Path, "/api/") {
		writeJSONError(w, http.StatusNotFound, "API endpoint not found")
		return
	}

	reqPath := strings.TrimPrefix(filepath.ToSlash(r.URL.Path), "/")
	if reqPath == "" || reqPath == "index.html" {
		s.serveIndexWithToken(w)
		return
	}

	// Serve static asset if it exists in embedded web/dist; otherwise SPA fallback to index.html.
	if info, err := fs.Stat(s.uiFS, reqPath); err == nil && !info.IsDir() {
		http.FileServer(http.FS(s.uiFS)).ServeHTTP(w, r)
		return
	}
	s.serveIndexWithToken(w)
}

func (s *Server) serveIndexWithToken(w http.ResponseWriter) {
	raw, err := fs.ReadFile(s.uiFS, "index.html")
	if err != nil {
		http.Error(w, "UI bundle unavailable", http.StatusInternalServerError)
		return
	}
	metaTag := fmt.Sprintf(`<meta name="auditcode-token" content="%s" />`, s.Token)
	html := string(raw)
	if idx := strings.Index(strings.ToLower(html), "</head>"); idx != -1 {
		html = html[:idx] + "  " + metaTag + "\n  " + html[idx:]
	} else {
		html = metaTag + "\n" + html
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = w.Write([]byte(html))
}

func newScanID() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return "scan_" + hex.EncodeToString(b)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeJSONError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
