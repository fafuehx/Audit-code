export type Severity = 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
export type Category = 'api_key' | 'private_key' | 'database' | 'password';
export type Confidence = 'HIGH' | 'MEDIUM' | 'LOW';
export type Sensitivity = 'relaxed' | 'balanced' | 'strict';
export type ScanStatus = 'queued' | 'running' | 'completed' | 'cancelled' | 'failed';

export interface RuleInfo {
  id: string;
  name: string;
  category: Category;
  severity: Severity;
  description: string;
  match_mode: string;
  keywords: string[];
  use_entropy: boolean;
  remediation: string;
}

export interface CodeLine {
  number: number;
  text: string;
  is_match: boolean;
}

export interface GitCommitInfo {
  hash: string;
  short_hash: string;
  author: string;
  email?: string;
  date: string;
  message: string;
}

export interface Finding {
  id: string;
  fingerprint: string;
  rule_id: string;
  rule_name: string;
  category: Category;
  severity: Severity;
  confidence: Confidence;
  confidence_score: number;
  file_path: string;
  line: number;
  end_line: number;
  column: number;
  masked_secret: string;
  entropy: number;
  entropy_threshold: number;
  match_type: string;
  is_test_file: boolean;
  commit?: GitCommitInfo;
  snippet: CodeLine[];
  remediation: string;
}

export interface ScanConfig {
  target: string;
  sensitivity: Sensitivity;
  include_tests: boolean;
  max_file_size_bytes: number;
  ignore_patterns?: string[];
  workers: number;
  git_history?: boolean;
  git_all_branches?: boolean;
  max_commits?: number;
}

export interface ScanSummary {
  total_findings: number;
  by_severity: Record<Severity, number>;
  by_category: Record<Category, number>;
  by_confidence: Record<Confidence, number>;
  files_scanned: number;
  files_skipped: number;
  commits_scanned?: number;
  bytes_scanned: number;
  duration_ms: number;
  risk_score: number;
  risk_grade: string;
}

export interface ScanReport {
  id: string;
  source_type: 'local' | 'git_history' | 'upload' | 'snippet';
  target_name: string;
  status: ScanStatus;
  error?: string;
  started_at: string;
  completed_at?: string;
  config: ScanConfig;
  summary: ScanSummary;
  findings: Finding[];
}

export interface ProgressEvent {
  scan_id: string;
  status: ScanStatus;
  files_scanned: number;
  files_skipped: number;
  commits_scanned?: number;
  findings_count: number;
  current_file?: string;
  current_commit?: string;
  error?: string;
  timestamp: string;
}

export interface DemoSample {
  id: string;
  title: string;
  filename: string;
  description: string;
  content: string;
}

export interface HealthInfo {
  status: string;
  service: string;
  version: string;
  bind: string;
  mode?: 'desktop' | 'web';
}
