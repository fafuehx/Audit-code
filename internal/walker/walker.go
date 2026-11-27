package walker

import (
	"bytes"
	"context"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sync/atomic"

	"github.com/fafuehx/audit-code/internal/config"
)

const binarySniffBytes = 8192

// FileJob represents a validated text file ready for scanning.
type FileJob struct {
	AbsPath string
	RelPath string
	Size    int64
}

// Stats tracks discovery telemetry.
type Stats struct {
	Skipped atomic.Int64
}

// Walk discovers scannable files under root (which may be a directory or a single file)
// and sends them to out. It closes out when finished or cancelled.
func Walk(ctx context.Context, root string, maxFileSize int64, extraIgnore []string, out chan<- FileJob, stats *Stats) error {
	defer close(out)

	if maxFileSize <= 0 {
		maxFileSize = 2 * 1024 * 1024
	}

	info, err := os.Lstat(root)
	if err != nil {
		return err
	}

	// Single-file scan mode.
	if !info.IsDir() {
		if info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
			if stats != nil {
				stats.Skipped.Add(1)
			}
			return nil
		}
		if info.Size() == 0 || info.Size() > maxFileSize {
			if stats != nil {
				stats.Skipped.Add(1)
			}
			return nil
		}
		bin, err := IsBinaryFile(root)
		if err != nil || bin {
			if stats != nil {
				stats.Skipped.Add(1)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case out <- FileJob{
			AbsPath: root,
			RelPath: filepath.ToSlash(filepath.Base(root)),
			Size:    info.Size(),
		}:
		}
		return nil
	}

	matcher := config.LoadIgnoreFiles(root, extraIgnore)

	return filepath.WalkDir(root, func(absPath string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			if stats != nil {
				stats.Skipped.Add(1)
			}
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		rel, err := filepath.Rel(root, absPath)
		if err != nil {
			return nil
		}
		relSlash := filepath.ToSlash(rel)

		// Reject symlinks to avoid cycles and escaping root.
		if d.Type()&os.ModeSymlink != 0 {
			if d.IsDir() {
				return filepath.SkipDir
			}
			if stats != nil {
				stats.Skipped.Add(1)
			}
			return nil
		}

		if d.IsDir() {
			if relSlash != "." && matcher.ShouldIgnoreDir(relSlash) {
				return filepath.SkipDir
			}
			return nil
		}

		if !d.Type().IsRegular() {
			if stats != nil {
				stats.Skipped.Add(1)
			}
			return nil
		}

		if matcher.ShouldIgnoreFile(relSlash) {
			if stats != nil {
				stats.Skipped.Add(1)
			}
			return nil
		}

		fi, err := d.Info()
		if err != nil || fi.Size() == 0 || fi.Size() > maxFileSize {
			if stats != nil {
				stats.Skipped.Add(1)
			}
			return nil
		}

		isBin, err := IsBinaryFile(absPath)
		if err != nil || isBin {
			if stats != nil {
				stats.Skipped.Add(1)
			}
			return nil
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case out <- FileJob{
			AbsPath: absPath,
			RelPath: relSlash,
			Size:    fi.Size(),
		}:
			return nil
		}
	})
}

// IsBinaryFile sniffs the first 8KB of a file for NUL bytes.
func IsBinaryFile(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()

	buf := make([]byte, binarySniffBytes)
	n, err := f.Read(buf)
	if err != nil && err != io.EOF {
		return false, err
	}
	return bytes.IndexByte(buf[:n], 0) != -1, nil
}
