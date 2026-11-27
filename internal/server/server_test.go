package server

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/fafuehx/audit-code/internal/model"
)

func TestSecurityMiddlewareHostOriginAndToken(t *testing.T) {
	srv, err := New(8080, "1.0.0-test", "")
	if err != nil {
		t.Fatalf("server.New failed: %v", err)
	}
	h := srv.Handler()

	// 1. DNS Rebinding defense: spoofed Host header must be rejected with 403.
	req := httptest.NewRequest(http.MethodGet, "http://evil-rebind.attacker:8080/api/health", nil)
	req.Host = "evil-rebind.attacker:8080"
	req.Header.Set(TokenHeader, srv.Token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for spoofed Host header, got %d", rec.Code)
	}

	// 2. CSRF defense: disallowed Origin header must be rejected with 403.
	req = httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/scans/snippet", strings.NewReader(`{}`))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Origin", "https://malicious.example")
	req.Header.Set(TokenHeader, srv.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed Origin, got %d", rec.Code)
	}

	// 3. Missing session token must be rejected with 401.
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/health", nil)
	req.Host = "127.0.0.1:8080"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without session token, got %d", rec.Code)
	}

	// 4. Valid Host + valid session token succeeds.
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/health", nil)
	req.Host = "127.0.0.1:8080"
	req.Header.Set(TokenHeader, srv.Token)
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid Host and token, got %d", rec.Code)
	}

	// 5. Index HTML injects per-launch session token meta tag with Cache-Control: no-store.
	req = httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil)
	req.Host = "127.0.0.1:8080"
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for UI root, got %d", rec.Code)
	}
	if !strings.Contains(rec.Body.String(), srv.Token) {
		t.Fatalf("expected index.html to contain injected session token")
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on index.html, got %q", rec.Header().Get("Cache-Control"))
	}
}

func TestZipSlipAndSymlinkProtection(t *testing.T) {
	// Test 1: Zip Slip entry ("../../escape.txt") must be rejected.
	zipSlipPath := filepath.Join(t.TempDir(), "zipslip.zip")
	createZip(t, zipSlipPath, []zipEntry{
		{Name: "../../escape.txt", Body: []byte("malicious"), Mode: 0o644},
	})
	if _, err := ExtractZipSafely(zipSlipPath, t.TempDir()); err == nil {
		t.Fatalf("expected Zip Slip archive to be rejected")
	}

	// Test 2: Symlink entry must be skipped safely without error or creating symlink.
	symlinkZip := filepath.Join(t.TempDir(), "symlink.zip")
	createZip(t, symlinkZip, []zipEntry{
		{Name: "link.txt", Body: []byte("/etc/passwd"), Mode: os.ModeSymlink | 0o777},
		{Name: "safe/app.env", Body: []byte("APP_ENV=prod\n"), Mode: 0o644},
	})
	dest := t.TempDir()
	stats, err := ExtractZipSafely(symlinkZip, dest)
	if err != nil {
		t.Fatalf("unexpected error extracting zip with symlink: %v", err)
	}
	if stats.SkippedSymlinks != 1 {
		t.Fatalf("expected 1 skipped symlink, got %d", stats.SkippedSymlinks)
	}
	if _, err := os.Lstat(filepath.Join(dest, "link.txt")); !os.IsNotExist(err) {
		t.Fatalf("symlink entry must not be created on disk")
	}
	if _, err := os.Stat(filepath.Join(dest, "safe", "app.env")); err != nil {
		t.Fatalf("safe regular file should have been extracted: %v", err)
	}

	// Test 3: Oversized file (> MaxExtractedFileBytes) inside ZIP must be skipped safely without writing > 2MB.
	oversizeZip := filepath.Join(t.TempDir(), "oversize.zip")
	createZip(t, oversizeZip, []zipEntry{
		{Name: "huge.txt", Body: bytes.Repeat([]byte("A"), int(MaxExtractedFileBytes)+1024), Mode: 0o644},
		{Name: "ok.txt", Body: []byte("APP_NAME=demo\n"), Mode: 0o644},
	})
	dest2 := t.TempDir()
	stats2, err := ExtractZipSafely(oversizeZip, dest2)
	if err != nil {
		t.Fatalf("unexpected error extracting zip with oversized file: %v", err)
	}
	if stats2.SkippedOversize != 1 {
		t.Fatalf("expected 1 skipped oversized file, got %d", stats2.SkippedOversize)
	}
	if _, err := os.Stat(filepath.Join(dest2, "huge.txt")); !os.IsNotExist(err) {
		t.Fatalf("oversized file should not remain on disk")
	}
}

func TestSnippetAndExportEndpoints(t *testing.T) {
	srv, err := New(8080, "1.0.0-test", "")
	if err != nil {
		t.Fatalf("server.New failed: %v", err)
	}
	h := srv.Handler()

	payload := `{"filename":".env","content":"AWS_KEY=AKIAZ7X9Q2M4N8P1R5T3\nDB=postgres://admin:S3cr3t!Pass99@db.local:5432/app\n"}`
	req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/scans/snippet", strings.NewReader(payload))
	req.Host = "127.0.0.1:8080"
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(TokenHeader, srv.Token)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("snippet scan failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	var report model.ScanReport
	if err := json.Unmarshal(rec.Body.Bytes(), &report); err != nil {
		t.Fatalf("failed to decode snippet scan report: %v", err)
	}
	if report.Summary.TotalFindings < 2 {
		t.Fatalf("expected >=2 findings, got %d", report.Summary.TotalFindings)
	}

	// Verify SARIF and CSV exports work for the created scan ID.
	for _, format := range []string{"json", "sarif", "csv"} {
		expReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/scans/"+report.ID+"/export?format="+format, nil)
		expReq.Host = "127.0.0.1:8080"
		expReq.Header.Set(TokenHeader, srv.Token)
		expRec := httptest.NewRecorder()
		h.ServeHTTP(expRec, expReq)
		if expRec.Code != http.StatusOK {
			t.Fatalf("export format %s failed with status %d", format, expRec.Code)
		}
		if expRec.Body.Len() == 0 {
			t.Fatalf("export format %s returned empty body", format)
		}
	}

	// Verify multipart ZIP upload rejects Zip Slip over HTTP with 422.
	zipSlipPath := filepath.Join(t.TempDir(), "evil.zip")
	createZip(t, zipSlipPath, []zipEntry{{Name: "../outside.txt", Body: []byte("boom"), Mode: 0o644}})
	zipBytes, _ := os.ReadFile(zipSlipPath)

	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, _ := mw.CreateFormFile("files", "evil.zip")
	_, _ = io.Copy(part, bytes.NewReader(zipBytes))
	_ = mw.Close()

	upReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/scans/upload", &body)
	upReq.Host = "127.0.0.1:8080"
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upReq.Header.Set(TokenHeader, srv.Token)
	upRec := httptest.NewRecorder()
	h.ServeHTTP(upRec, upReq)
	if upRec.Code != http.StatusUnprocessableEntity {
		t.Fatalf("expected 422 for Zip Slip upload, got %d (%s)", upRec.Code, upRec.Body.String())
	}

	// Verify embedded production UI index.html and static asset serving work cleanly.
	uiReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/", nil)
	uiReq.Host = "127.0.0.1:8080"
	uiRec := httptest.NewRecorder()
	h.ServeHTTP(uiRec, uiReq)
	if uiRec.Code != http.StatusOK {
		t.Fatalf("UI root failed: %d", uiRec.Code)
	}
	html := uiRec.Body.String()
	if !strings.Contains(html, `<meta name="auditcode-token" content="`+srv.Token+`"`) {
		t.Fatalf("expected injected session token meta tag in embedded index.html")
	}
	// If production Vite bundle is built in web/dist, verify its JS asset is served with 200.
	if idx := strings.Index(html, "/assets/"); idx != -1 {
		end := strings.IndexAny(html[idx:], `"'>`)
		if end > 0 {
			assetPath := html[idx : idx+end]
			aReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080"+assetPath, nil)
			aReq.Host = "127.0.0.1:8080"
			aRec := httptest.NewRecorder()
			h.ServeHTTP(aRec, aReq)
			if aRec.Code != http.StatusOK || aRec.Body.Len() == 0 {
				t.Fatalf("embedded asset %s failed: status=%d len=%d", assetPath, aRec.Code, aRec.Body.Len())
			}
		}
	}
}

type zipEntry struct {
	Name string
	Body []byte
	Mode os.FileMode
}

func createZip(t *testing.T, path string, entries []zipEntry) {
	t.Helper()
	f, err := os.Create(path)
	if err != nil {
		t.Fatalf("create zip: %v", err)
	}
	defer f.Close()

	zw := zip.NewWriter(f)
	for _, e := range entries {
		hdr := &zip.FileHeader{
			Name:   e.Name,
			Method: zip.Deflate,
		}
		hdr.SetMode(e.Mode)
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatalf("zip create header: %v", err)
		}
		if _, err := w.Write(e.Body); err != nil {
			t.Fatalf("zip write body: %v", err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zip close: %v", err)
	}
}
