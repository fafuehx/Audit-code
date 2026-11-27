package server

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

const (
	MaxUploadBytes         int64 = 50 * 1024 * 1024  // 50 MB max HTTP upload body
	MaxExtractedTotalBytes int64 = 100 * 1024 * 1024 // 100 MB cumulative decompressed ceiling
	MaxExtractedFileBytes  int64 = 2 * 1024 * 1024   // 2 MB per extracted file
	MaxExtractedFiles      int   = 5000              // 5,000 max files per upload/archive
)

var (
	ErrZipSlip            = errors.New("archive contains unsafe path traversal entry")
	ErrZipBombTotalLimit  = errors.New("archive exceeds maximum decompressed size limit")
	ErrZipBombFileCount   = errors.New("archive exceeds maximum file count limit")
	ErrUnsafeUploadPath   = errors.New("uploaded filename contains unsafe path segments")
)

// ExtractStats summarizes what was extracted or skipped from an archive.
type ExtractStats struct {
	ExtractedFiles  int
	ExtractedBytes  int64
	SkippedSymlinks int
	SkippedOversize int
	SkippedSpecial  int
}

// ExtractZipSafely extracts zipPath into destDir with strict defenses against:
// - Zip Slip (path traversal, absolute paths, drive letters)
// - Zip Bombs (per-file cap, cumulative decompressed cap, max file count)
// - Symlinks & non-regular special files
func ExtractZipSafely(zipPath, destDir string) (ExtractStats, error) {
	var stats ExtractStats

	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return stats, err
	}

	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return stats, fmt.Errorf("invalid zip archive: %w", err)
	}
	defer zr.Close()

	if len(zr.File) > MaxExtractedFiles*2 {
		// Quick guard against archives with massive directory/header spam.
		return stats, ErrZipBombFileCount
	}

	for _, f := range zr.File {
		mode := f.Mode()

		// Reject symlinks explicitly.
		if mode&os.ModeSymlink != 0 {
			stats.SkippedSymlinks++
			continue
		}

		targetPath, err := safeJoin(absDest, f.Name)
		if err != nil {
			return stats, fmt.Errorf("%w: %s", ErrZipSlip, f.Name)
		}

		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(targetPath, 0o700); err != nil {
				return stats, err
			}
			continue
		}

		// Reject FIFOs, sockets, devices, or other non-regular files.
		if !mode.IsRegular() && mode != 0 {
			stats.SkippedSpecial++
			continue
		}

		stats.ExtractedFiles++
		if stats.ExtractedFiles > MaxExtractedFiles {
			return stats, ErrZipBombFileCount
		}

		// Skip files that openly declare > MaxExtractedFileBytes (scanner skips >2MB anyway).
		if f.UncompressedSize64 > uint64(MaxExtractedFileBytes) {
			stats.SkippedOversize++
			continue
		}

		if err := os.MkdirAll(filepath.Dir(targetPath), 0o700); err != nil {
			return stats, err
		}

		written, oversized, err := extractOneZipFile(f, targetPath, MaxExtractedTotalBytes-stats.ExtractedBytes)
		if err != nil {
			return stats, err
		}
		if oversized {
			_ = os.Remove(targetPath)
			stats.SkippedOversize++
			continue
		}
		stats.ExtractedBytes += written
		if stats.ExtractedBytes > MaxExtractedTotalBytes {
			return stats, ErrZipBombTotalLimit
		}
	}

	return stats, nil
}

func extractOneZipFile(f *zip.File, targetPath string, remainingTotal int64) (written int64, oversized bool, err error) {
	if remainingTotal <= 0 {
		return 0, false, ErrZipBombTotalLimit
	}

	rc, err := f.Open()
	if err != nil {
		return 0, false, err
	}
	defer rc.Close()

	out, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return 0, false, err
	}
	defer out.Close()

	// Limit read to min(MaxExtractedFileBytes+1, remainingTotal+1) to defeat forged ZIP headers.
	capBytes := MaxExtractedFileBytes
	exceedsTotal := false
	if remainingTotal < capBytes {
		capBytes = remainingTotal
		exceedsTotal = true
	}

	n, err := io.Copy(out, io.LimitReader(rc, capBytes+1))
	if err != nil {
		return n, false, err
	}
	if n > capBytes {
		if exceedsTotal {
			return n, false, ErrZipBombTotalLimit
		}
		return 0, true, nil
	}
	return n, false, nil
}

// SaveUploadedFileSafely writes an uploaded non-ZIP file into destDir while preventing
// path traversal and enforcing cumulative and per-file size limits.
func SaveUploadedFileSafely(destDir, rawName string, r io.Reader, totalBytes *int64) (skipped bool, err error) {
	absDest, err := filepath.Abs(destDir)
	if err != nil {
		return false, err
	}

	targetPath, err := safeJoin(absDest, rawName)
	if err != nil {
		return false, fmt.Errorf("%w: %s", ErrUnsafeUploadPath, rawName)
	}

	remaining := MaxExtractedTotalBytes - *totalBytes
	if remaining <= 0 {
		return false, ErrZipBombTotalLimit
	}

	if err := os.MkdirAll(filepath.Dir(targetPath), 0o700); err != nil {
		return false, err
	}

	out, err := os.OpenFile(targetPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return false, err
	}
	defer out.Close()

	limit := MaxExtractedFileBytes
	totalBound := false
	if remaining < limit {
		limit = remaining
		totalBound = true
	}

	n, err := io.Copy(out, io.LimitReader(r, limit+1))
	if err != nil {
		return false, err
	}
	if n > limit {
		_ = out.Close()
		_ = os.Remove(targetPath)
		if totalBound {
			return false, ErrZipBombTotalLimit
		}
		return true, nil
	}
	*totalBytes += n
	return false, nil
}

// safeJoin validates and joins a relative archive/upload path inside absDest.
func safeJoin(absDest, entryName string) (string, error) {
	normalized := strings.ReplaceAll(entryName, "\\", "/")
	normalized = strings.TrimSpace(normalized)
	if normalized == "" || strings.HasPrefix(normalized, "/") {
		return "", ErrZipSlip
	}

	// Reject Windows drive prefixes (e.g., "C:/...") or colon-embedded NTFS streams.
	if strings.Contains(normalized, ":") {
		return "", ErrZipSlip
	}

	segments := strings.Split(normalized, "/")
	for _, seg := range segments {
		if seg == ".." {
			return "", ErrZipSlip
		}
	}

	cleaned := filepath.Clean(filepath.FromSlash(normalized))
	if filepath.IsAbs(cleaned) || cleaned == "." || strings.HasPrefix(cleaned, "..") {
		return "", ErrZipSlip
	}

	target := filepath.Join(absDest, cleaned)
	rel, err := filepath.Rel(absDest, target)
	if err != nil {
		return "", ErrZipSlip
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) || filepath.IsAbs(rel) {
		return "", ErrZipSlip
	}
	return target, nil
}
