import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  Download,
  FileCode2,
  ShieldCheck,
} from 'lucide-react';
import type { Category, ScanReport, Severity } from '../types/scan';
import { CATEGORY_LABELS, StatusBadge } from './Badges';

interface SummaryDashboardProps {
  report: ScanReport;
  onExport: (format: 'json' | 'sarif' | 'csv') => Promise<void>;
}

const SEVERITIES: Severity[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
const CATEGORIES: Category[] = ['api_key', 'private_key', 'database', 'password'];

export function SummaryDashboard({ report, onExport }: SummaryDashboardProps) {
  const { summary } = report;
  const total = summary.total_findings;

  const gradeColors: Record<string, string> = {
    A: 'text-emerald-400 border-emerald-500/40 bg-emerald-500/10',
    B: 'text-sky-400 border-sky-500/40 bg-sky-500/10',
    C: 'text-amber-400 border-amber-500/40 bg-amber-500/10',
    D: 'text-orange-400 border-orange-500/40 bg-orange-500/10',
    F: 'text-rose-400 border-rose-500/40 bg-rose-500/10',
  };

  const sevBarColor: Record<Severity, string> = {
    CRITICAL: 'bg-rose-500',
    HIGH: 'bg-orange-500',
    MEDIUM: 'bg-amber-400',
    LOW: 'bg-sky-400',
  };

  const catBarColor: Record<Category, string> = {
    api_key: 'bg-violet-500',
    private_key: 'bg-pink-500',
    database: 'bg-cyan-400',
    password: 'bg-amber-400',
  };

  const criticalAndHigh =
    (summary.by_severity?.CRITICAL ?? 0) + (summary.by_severity?.HIGH ?? 0);

  return (
    <div className="space-y-4">
      {/* Header strip with target + Export actions */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-neutral-800/90 bg-[#0c0c10] px-4 py-3">
        <div className="flex flex-wrap items-center gap-3 min-w-0">
          <StatusBadge status={report.status} />
          <div className="min-w-0">
            <div className="text-sm font-semibold text-neutral-100 truncate max-w-xl font-mono">
              {report.target_name}
            </div>
            <div className="text-xs text-neutral-400">
              Scan ID <span className="font-mono text-neutral-300">{report.id}</span> · Mode:{' '}
              <span className="capitalize text-neutral-300">
                {report.source_type === 'git_history' ? 'Git History' : report.source_type}
              </span>{' '}
              · Sensitivity:{' '}
              <span className="capitalize text-neutral-300">{report.config.sensitivity}</span>
            </div>
          </div>
        </div>

        <div className="flex items-center gap-2">
          <span className="text-xs text-neutral-400 mr-1 hidden sm:inline">Export Report:</span>
          {(['json', 'sarif', 'csv'] as const).map((fmt) => (
            <button
              key={fmt}
              type="button"
              onClick={() => onExport(fmt)}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-neutral-900 hover:bg-neutral-800 text-neutral-200 border border-neutral-800 transition uppercase"
            >
              <Download className="w-3.5 h-3.5 text-emerald-400" />
              {fmt}
            </button>
          ))}
        </div>
      </div>

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
        {/* Risk Grade Card */}
        <div className="rounded-xl border border-neutral-800/90 bg-[#0c0c10] p-4 flex items-center justify-between">
          <div>
            <p className="text-xs font-medium text-neutral-400 uppercase tracking-wider">
              Risk Score
            </p>
            <p className="text-2xl font-bold text-neutral-100 mt-1">
              {summary.risk_score}
              <span className="text-sm font-normal text-neutral-500"> / 100</span>
            </p>
            <p className="text-xs text-neutral-500 mt-0.5">
              {total === 0 ? 'Clean — no secrets found' : 'Weighted by severity & confidence'}
            </p>
          </div>
          <div
            className={`w-12 h-12 rounded-xl border flex items-center justify-center text-2xl font-black ${
              gradeColors[summary.risk_grade] ?? gradeColors.A
            }`}
          >
            {summary.risk_grade || 'A'}
          </div>
        </div>

        {/* Total Findings */}
        <div className="rounded-xl border border-neutral-800/90 bg-[#0c0c10] p-4 flex items-center justify-between">
          <div>
            <p className="text-xs font-medium text-neutral-400 uppercase tracking-wider">
              Total Findings
            </p>
            <p className="text-2xl font-bold text-neutral-100 mt-1">{total}</p>
            <p className="text-xs mt-0.5">
              {criticalAndHigh > 0 ? (
                <span className="text-rose-400">{criticalAndHigh} Critical / High priority</span>
              ) : (
                <span className="text-emerald-400">0 Critical / High priority</span>
              )}
            </p>
          </div>
          <div className="w-10 h-10 rounded-lg bg-black border border-neutral-800 flex items-center justify-center">
            {total > 0 ? (
              <AlertTriangle className="w-5 h-5 text-rose-400" />
            ) : (
              <ShieldCheck className="w-5 h-5 text-emerald-400" />
            )}
          </div>
        </div>

        {/* Files / Commits Scanned */}
        <div className="rounded-xl border border-neutral-800/90 bg-[#0c0c10] p-4 flex items-center justify-between">
          <div>
            <p className="text-xs font-medium text-neutral-400 uppercase tracking-wider">
              {summary.commits_scanned ? 'Commits / Files Scanned' : 'Files Scanned'}
            </p>
            <p className="text-2xl font-bold text-neutral-100 mt-1">
              {summary.commits_scanned
                ? `${summary.commits_scanned.toLocaleString()} / ${summary.files_scanned.toLocaleString()}`
                : summary.files_scanned.toLocaleString()}
            </p>
            <p className="text-xs text-neutral-500 mt-0.5">
              {summary.files_skipped.toLocaleString()} skipped (binaries / ignored)
            </p>
          </div>
          <div className="w-10 h-10 rounded-lg bg-black border border-neutral-800 flex items-center justify-center">
            <FileCode2 className="w-5 h-5 text-cyan-400" />
          </div>
        </div>

        {/* Scan Duration */}
        <div className="rounded-xl border border-neutral-800/90 bg-[#0c0c10] p-4 flex items-center justify-between">
          <div>
            <p className="text-xs font-medium text-neutral-400 uppercase tracking-wider">
              Scan Duration
            </p>
            <p className="text-2xl font-bold text-neutral-100 mt-1">
              {summary.duration_ms < 1000
                ? `${summary.duration_ms} ms`
                : `${(summary.duration_ms / 1000).toFixed(2)} s`}
            </p>
            <p className="text-xs text-neutral-500 mt-0.5">
              {(summary.bytes_scanned / 1024).toFixed(1)} KB analyzed
            </p>
          </div>
          <div className="w-10 h-10 rounded-lg bg-black border border-neutral-800 flex items-center justify-center">
            {total === 0 ? (
              <CheckCircle2 className="w-5 h-5 text-emerald-400" />
            ) : (
              <Clock className="w-5 h-5 text-violet-400" />
            )}
          </div>
        </div>
      </div>

      {/* Distribution Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        {/* Severity Breakdown */}
        <div className="rounded-xl border border-neutral-800/90 bg-[#0c0c10] p-4 space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-neutral-400">
            Severity Distribution
          </h3>
          <div className="space-y-2.5">
            {SEVERITIES.map((sev) => {
              const count = summary.by_severity?.[sev] ?? 0;
              const pct = total > 0 ? Math.round((count / total) * 100) : 0;
              return (
                <div key={sev} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-medium text-neutral-300">{sev}</span>
                    <span className="font-mono text-neutral-400">
                      {count} <span className="text-neutral-600">({pct}%)</span>
                    </span>
                  </div>
                  <div className="h-2 rounded-full bg-neutral-900 overflow-hidden">
                    <div
                      className={`h-full rounded-full transition-all duration-300 ${sevBarColor[sev]}`}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Category Breakdown */}
        <div className="rounded-xl border border-neutral-800/90 bg-[#0c0c10] p-4 space-y-3">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-neutral-400">
            Findings by Secret Category
          </h3>
          <div className="space-y-2.5">
            {CATEGORIES.map((cat) => {
              const count = summary.by_category?.[cat] ?? 0;
              const pct = total > 0 ? Math.round((count / total) * 100) : 0;
              return (
                <div key={cat} className="space-y-1">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-medium text-neutral-300">{CATEGORY_LABELS[cat]}</span>
                    <span className="font-mono text-neutral-400">
                      {count} <span className="text-neutral-600">({pct}%)</span>
                    </span>
                  </div>
                  <div className="h-2 rounded-full bg-neutral-900 overflow-hidden">
                    <div
                      className={`h-full rounded-full transition-all duration-300 ${catBarColor[cat]}`}
                      style={{ width: `${pct}%` }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </div>
  );
}
