package config

import (
	"bufio"
	"os"
	"path"
	"path/filepath"
	"strings"
)

// DefaultIgnoredDirs are skipped automatically during recursive scans.
var DefaultIgnoredDirs = map[string]struct{}{
	".git":         {},
	".hg":          {},
	".svn":         {},
	"node_modules": {},
	"vendor":       {},
	"dist":         {},
	"build":        {},
	".next":        {},
	".nuxt":        {},
	"out":          {},
	"target":       {},
	"__pycache__":  {},
	".venv":        {},
	"venv":         {},
	".pytest_cache": {},
	".mypy_cache":  {},
	".idea":        {},
	".vscode":      {},
	"coverage":     {},
	"bin":          {},
}

// DefaultIgnoredFiles are noisy lockfiles or generated artifacts.
var DefaultIgnoredFiles = map[string]struct{}{
	"package-lock.json": {},
	"yarn.lock":         {},
	"pnpm-lock.yaml":    {},
	"go.sum":            {},
	"cargo.lock":        {},
	"composer.lock":     {},
	"poetry.lock":       {},
	"gemfile.lock":      {},
	"pipfile.lock":      {},
}

// DefaultIgnoredExtensions are known binary or minified asset extensions.
var DefaultIgnoredExtensions = map[string]struct{}{
	".png": {}, ".jpg": {}, ".jpeg": {}, ".gif": {}, ".bmp": {}, ".ico": {}, ".webp": {}, ".svg": {},
	".pdf": {}, ".zip": {}, ".tar": {}, ".gz": {}, ".tgz": {}, ".7z": {}, ".rar": {}, ".bz2": {},
	".exe": {}, ".dll": {}, ".so": {}, ".dylib": {}, ".bin": {}, ".o": {}, ".a": {}, ".class": {}, ".jar": {},
	".wasm": {}, ".pyc": {}, ".pyo": {},
	".woff": {}, ".woff2": {}, ".ttf": {}, ".eot": {}, ".otf": {},
	".mp3": {}, ".mp4": {}, ".wav": {}, ".avi": {}, ".mov": {}, ".mkv": {},
	".db": {}, ".sqlite": {}, ".sqlite3": {}, ".parquet": {},
	".map": {},
}

type ignoreRule struct {
	pattern  string
	negated  bool
	dirOnly  bool
	anchored bool
	hasSlash bool
}

// IgnoreMatcher evaluates default ignore lists plus .gitignore / .auditcodeignore / custom patterns.
type IgnoreMatcher struct {
	rules []ignoreRule
}

// NewIgnoreMatcher builds an IgnoreMatcher from a list of gitignore-style patterns.
func NewIgnoreMatcher(patterns []string) *IgnoreMatcher {
	m := &IgnoreMatcher{}
	for _, raw := range patterns {
		m.AddPattern(raw)
	}
	return m
}

// LoadIgnoreFiles loads .gitignore and .auditcodeignore from rootDir if present.
func LoadIgnoreFiles(rootDir string, extraPatterns []string) *IgnoreMatcher {
	m := NewIgnoreMatcher(nil)
	for _, filename := range []string{".gitignore", ".auditcodeignore"} {
		full := filepath.Join(rootDir, filename)
		f, err := os.Open(full)
		if err != nil {
			continue
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			m.AddPattern(sc.Text())
		}
		_ = f.Close()
	}
	for _, p := range extraPatterns {
		m.AddPattern(p)
	}
	return m
}

// AddPattern parses and appends a single gitignore-style rule.
func (m *IgnoreMatcher) AddPattern(raw string) {
	line := strings.TrimSpace(raw)
	if line == "" || strings.HasPrefix(line, "#") {
		return
	}
	r := ignoreRule{}
	if strings.HasPrefix(line, "!") {
		r.negated = true
		line = strings.TrimPrefix(line, "!")
	}
	line = filepath.ToSlash(line)
	if strings.HasSuffix(line, "/") {
		r.dirOnly = true
		line = strings.TrimSuffix(line, "/")
	}
	if strings.HasPrefix(line, "/") {
		r.anchored = true
		line = strings.TrimPrefix(line, "/")
	}
	if line == "" {
		return
	}
	r.hasSlash = strings.Contains(line, "/")
	r.pattern = line
	m.rules = append(m.rules, r)
}

// ShouldIgnoreDir checks whether a directory at relPath (slash-separated) should be skipped.
func (m *IgnoreMatcher) ShouldIgnoreDir(relPath string) bool {
	rel := normalizeRel(relPath)
	if rel == "" || rel == "." {
		return false
	}
	base := strings.ToLower(path.Base(rel))
	if _, ok := DefaultIgnoredDirs[base]; ok {
		return true
	}
	return m.matchCustom(rel, true)
}

// ShouldIgnoreFile checks whether a file at relPath (slash-separated) should be skipped.
func (m *IgnoreMatcher) ShouldIgnoreFile(relPath string) bool {
	rel := normalizeRel(relPath)
	if rel == "" {
		return true
	}
	baseLower := strings.ToLower(path.Base(rel))
	if _, ok := DefaultIgnoredFiles[baseLower]; ok {
		return true
	}
	if strings.HasSuffix(baseLower, ".min.js") || strings.HasSuffix(baseLower, ".min.css") {
		return true
	}
	ext := strings.ToLower(path.Ext(baseLower))
	if _, ok := DefaultIgnoredExtensions[ext]; ok {
		return true
	}
	return m.matchCustom(rel, false)
}

func (m *IgnoreMatcher) matchCustom(rel string, isDir bool) bool {
	if m == nil || len(m.rules) == 0 {
		return false
	}
	ignored := false
	for _, r := range m.rules {
		if r.dirOnly && !isDir {
			// A directory rule like "logs/" also ignores files inside "logs/".
			if matchesDirPrefix(rel, r.pattern, r.anchored) {
				ignored = !r.negated
			}
			continue
		}
		if ruleMatches(rel, r) {
			ignored = !r.negated
		}
	}
	return ignored
}

func matchesDirPrefix(rel, pattern string, anchored bool) bool {
	parts := strings.Split(rel, "/")
	if anchored {
		if len(parts) < 2 {
			return false
		}
		return globMatch(pattern, parts[0]) || globMatch(pattern+"/**", rel)
	}
	for i := 0; i < len(parts)-1; i++ {
		if globMatch(pattern, parts[i]) {
			return true
		}
	}
	return false
}

func ruleMatches(rel string, r ignoreRule) bool {
	if r.anchored || r.hasSlash {
		return globMatch(r.pattern, rel)
	}
	// Pattern without slash matches any path segment or basename.
	if globMatch(r.pattern, path.Base(rel)) {
		return true
	}
	for _, seg := range strings.Split(rel, "/") {
		if globMatch(r.pattern, seg) {
			return true
		}
	}
	return false
}

// globMatch matches slash-separated paths with support for '*', '?', and '**'.
func globMatch(pattern, target string) bool {
	if !strings.Contains(pattern, "**") {
		ok, err := path.Match(pattern, target)
		return err == nil && ok
	}
	pSegs := strings.Split(pattern, "/")
	tSegs := strings.Split(target, "/")
	return matchSegments(pSegs, tSegs)
}

func matchSegments(p, t []string) bool {
	for len(p) > 0 {
		if p[0] == "**" {
			// Skip consecutive **
			for len(p) > 1 && p[1] == "**" {
				p = p[1:]
			}
			if len(p) == 1 {
				return true
			}
			for i := 0; i <= len(t); i++ {
				if matchSegments(p[1:], t[i:]) {
					return true
				}
			}
			return false
		}
		if len(t) == 0 {
			return false
		}
		ok, err := path.Match(p[0], t[0])
		if err != nil || !ok {
			return false
		}
		p = p[1:]
		t = t[1:]
	}
	return len(t) == 0
}

func normalizeRel(p string) string {
	s := filepath.ToSlash(p)
	s = strings.TrimPrefix(s, "./")
	s = strings.TrimPrefix(s, "/")
	return s
}
