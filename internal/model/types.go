package model

import "time"

// Severity represents the impact level of a detected secret.
type Severity string

const (
	SeverityCritical Severity = "CRITICAL"
	SeverityHigh     Severity = "HIGH"
	SeverityMedium   Severity = "MEDIUM"
	SeverityLow      Severity = "LOW"
)

// Rank returns a numeric weight for sorting severities (higher = more severe).
func (s Severity) Rank() int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// Category represents one of the four primary Audit Code detection domains.
type Category string

const (
	CategoryPassword   Category = "password"
	CategoryAPIKey     Category = "api_key"
	CategoryPrivateKey Category = "private_key"
	CategoryDatabase   Category = "database"
)

// Confidence indicates how likely a finding is a true positive.
type Confidence string

const (
	ConfidenceHigh   Confidence = "HIGH"
	ConfidenceMedium Confidence = "MEDIUM"
	ConfidenceLow    Confidence = "LOW"
)

// Sensitivity tunes length-adaptive entropy thresholds and filter strictness.
type Sensitivity string

const (
	SensitivityRelaxed  Sensitivity = "relaxed"
	SensitivityBalanced Sensitivity = "balanced"
	SensitivityStrict   Sensitivity = "strict"
)

// ParseSensitivity normalizes a sensitivity string, defaulting to balanced.
func ParseSensitivity(v string) Sensitivity {
	switch Sensitivity(v) {
	case SensitivityRelaxed:
		return SensitivityRelaxed
	case SensitivityStrict:
		return SensitivityStrict
	default:
		return SensitivityBalanced
	}
}

// RuleInfo is the public metadata view of a detection rule exposed via CLI and API.
type RuleInfo struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Category    Category `json:"category"`
	Severity    Severity `json:"severity"`
	Description string   `json:"description"`
	MatchMode   string   `json:"match_mode"`
	Keywords    []string `json:"keywords"`
	UseEntropy  bool     `json:"use_entropy"`
	Remediation string   `json:"remediation"`
}

// CodeLine represents one line in a redacted code context snippet.
type CodeLine struct {
	Number  int    `json:"number"`
	Text    string `json:"text"`
	IsMatch bool   `json:"is_match"`
}

// GitCommitInfo captures commit provenance for findings discovered in Git history.
type GitCommitInfo struct {
	Hash      string `json:"hash"`
	ShortHash string `json:"short_hash"`
	Author    string `json:"author"`
	Email     string `json:"email,omitempty"`
	Date      string `json:"date"`
	Message   string `json:"message"`
}

// Finding represents a single detected potential secret.
// Raw secrets are intentionally omitted; only redacted representations and
// keyed HMAC fingerprints are stored.
type Finding struct {
	ID               string         `json:"id"`
	Fingerprint      string         `json:"fingerprint"`
	RuleID           string         `json:"rule_id"`
	RuleName         string         `json:"rule_name"`
	Category         Category       `json:"category"`
	Severity         Severity       `json:"severity"`
	Confidence       Confidence     `json:"confidence"`
	ConfidenceScore  float64        `json:"confidence_score"`
	FilePath         string         `json:"file_path"`
	Line             int            `json:"line"`
	EndLine          int            `json:"end_line"`
	Column           int            `json:"column"`
	MaskedSecret     string         `json:"masked_secret"`
	Entropy          float64        `json:"entropy"`
	EntropyThreshold float64        `json:"entropy_threshold"`
	MatchType        string         `json:"match_type"`
	IsTestFile       bool           `json:"is_test_file"`
	Commit           *GitCommitInfo `json:"commit,omitempty"`
	Snippet          []CodeLine     `json:"snippet"`
	Remediation      string         `json:"remediation"`
}

// ScanConfig configures how a scan executes.
type ScanConfig struct {
	Target           string      `json:"target"`
	Sensitivity      Sensitivity `json:"sensitivity"`
	IncludeTests     bool        `json:"include_tests"`
	MaxFileSizeBytes int64       `json:"max_file_size_bytes"`
	IgnorePatterns   []string    `json:"ignore_patterns,omitempty"`
	Workers          int         `json:"workers"`
	GitHistory       bool        `json:"git_history,omitempty"`
	GitAllBranches   bool        `json:"git_all_branches,omitempty"`
	MaxCommits       int         `json:"max_commits,omitempty"`
}

// DefaultScanConfig returns sensible defaults for scanning.
func DefaultScanConfig() ScanConfig {
	return ScanConfig{
		Sensitivity:      SensitivityBalanced,
		IncludeTests:     true,
		MaxFileSizeBytes: 2 * 1024 * 1024, // 2 MB
		Workers:          0,               // 0 -> runtime.NumCPU()
		MaxCommits:       500,
	}
}

// ScanSummary aggregates scan telemetry and risk scoring.
type ScanSummary struct {
	TotalFindings  int                `json:"total_findings"`
	BySeverity     map[Severity]int   `json:"by_severity"`
	ByCategory     map[Category]int   `json:"by_category"`
	ByConfidence   map[Confidence]int `json:"by_confidence"`
	FilesScanned   int                `json:"files_scanned"`
	FilesSkipped   int                `json:"files_skipped"`
	CommitsScanned int                `json:"commits_scanned,omitempty"`
	BytesScanned   int64              `json:"bytes_scanned"`
	DurationMs     int64              `json:"duration_ms"`
	RiskScore      int                `json:"risk_score"`
	RiskGrade      string             `json:"risk_grade"`
}

// ScanStatus enumerates lifecycle states for a scan job.
type ScanStatus string

const (
	StatusQueued    ScanStatus = "queued"
	StatusRunning   ScanStatus = "running"
	StatusCompleted ScanStatus = "completed"
	StatusCancelled ScanStatus = "cancelled"
	StatusFailed    ScanStatus = "failed"
)

// ScanReport is the top-level report returned by CLI exporters and HTTP API.
type ScanReport struct {
	ID          string      `json:"id"`
	SourceType  string      `json:"source_type"`
	TargetName  string      `json:"target_name"`
	Status      ScanStatus  `json:"status"`
	Error       string      `json:"error,omitempty"`
	StartedAt   time.Time   `json:"started_at"`
	CompletedAt *time.Time  `json:"completed_at,omitempty"`
	Config      ScanConfig  `json:"config"`
	Summary     ScanSummary `json:"summary"`
	Findings    []Finding   `json:"findings"`
}

// ProgressEvent is streamed over SSE or Wails IPC to report real-time scan progress.
type ProgressEvent struct {
	ScanID         string     `json:"scan_id"`
	Status         ScanStatus `json:"status"`
	FilesScanned   int        `json:"files_scanned"`
	FilesSkipped   int        `json:"files_skipped"`
	CommitsScanned int        `json:"commits_scanned,omitempty"`
	FindingsCount  int        `json:"findings_count"`
	CurrentFile    string     `json:"current_file,omitempty"`
	CurrentCommit  string     `json:"current_commit,omitempty"`
	Error          string     `json:"error,omitempty"`
	Timestamp      time.Time  `json:"timestamp"`
}
