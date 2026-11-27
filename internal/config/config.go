package config

import (
	"encoding/json"
	"os"
	"path/filepath"

	"github.com/fafuehx/audit-code/internal/model"
)

// ProjectConfig represents an optional `.auditcode.json` file at a repository root.
type ProjectConfig struct {
	Sensitivity      string   `json:"sensitivity"`
	IncludeTests     *bool    `json:"include_tests"`
	MaxFileSizeBytes int64    `json:"max_file_size_bytes"`
	IgnorePatterns   []string `json:"ignore_patterns"`
}

// LoadProjectConfig merges `.auditcode.json` (if present in rootDir) into base.
func LoadProjectConfig(rootDir string, base model.ScanConfig) model.ScanConfig {
	cfgPath := filepath.Join(rootDir, ".auditcode.json")
	data, err := os.ReadFile(cfgPath)
	if err != nil {
		return base
	}
	var pc ProjectConfig
	if err := json.Unmarshal(data, &pc); err != nil {
		return base
	}
	merged := base
	if pc.Sensitivity != "" {
		merged.Sensitivity = model.ParseSensitivity(pc.Sensitivity)
	}
	if pc.IncludeTests != nil {
		merged.IncludeTests = *pc.IncludeTests
	}
	if pc.MaxFileSizeBytes > 0 {
		merged.MaxFileSizeBytes = pc.MaxFileSizeBytes
	}
	if len(pc.IgnorePatterns) > 0 {
		merged.IgnorePatterns = append(append([]string{}, merged.IgnorePatterns...), pc.IgnorePatterns...)
	}
	return merged
}
