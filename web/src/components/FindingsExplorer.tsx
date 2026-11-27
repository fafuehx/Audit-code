import { useMemo, useState } from 'react';
import {
  CheckCircle2,
  Fingerprint,
  Gauge,
  GitCommitHorizontal,
  Info,
  Search,
  ShieldCheck,
  Wrench,
} from 'lucide-react';
import type { Category, Confidence, Finding, Severity } from '../types/scan';
import {
  CATEGORY_LABELS,
  CategoryBadge,
  ConfidenceBadge,
  SeverityBadge,
} from './Badges';

interface FindingsExplorerProps {
  findings: Finding[];
}

export function FindingsExplorer({ findings }: FindingsExplorerProps) {
  const [query, setQuery] = useState('');
  const [sevFilter, setSevFilter] = useState<Severity | 'ALL'>('ALL');
  const [catFilter, setCatFilter] = useState<Category | 'ALL'>('ALL');
  const [confFilter, setConfFilter] = useState<Confidence | 'ALL'>('ALL');
  const [selectedId, setSelectedId] = useState<string | null>(null);

  const filtered = useMemo(() => {
    const q = query.trim().toLowerCase();
    return findings.filter((f) => {
      if (sevFilter !== 'ALL' && f.severity !== sevFilter) return false;
      if (catFilter !== 'ALL' && f.category !== catFilter) return false;
      if (confFilter !== 'ALL' && f.confidence !== confFilter) return false;
      if (!q) return true;
      return (
        f.file_path.toLowerCase().includes(q) ||
        f.rule_name.toLowerCase().includes(q) ||
        f.rule_id.toLowerCase().includes(q) ||
        f.fingerprint.toLowerCase().includes(q) ||
        f.masked_secret.toLowerCase().includes(q) ||
        (f.commit?.short_hash.toLowerCase().includes(q) ?? false) ||
        (f.commit?.author.toLowerCase().includes(q) ?? false) ||
        (f.commit?.message.toLowerCase().includes(q) ?? false)
      );
    });
  }, [findings, query, sevFilter, catFilter, confFilter]);

  const activeFinding = useMemo(() => {
    if (filtered.length === 0) return null;
    return filtered.find((f) => f.id === selectedId) ?? filtered[0];
  }, [filtered, selectedId]);

  if (findings.length === 0) {
    return (
      <div className="rounded-xl border border-emerald-500/30 bg-emerald-500/5 p-8 text-center">
        <ShieldCheck className="w-10 h-10 text-emerald-400 mx-auto mb-2" />
        <h3 className="text-base font-semibold text-emerald-200">
          No Hardcoded Secrets Detected
        </h3>
        <p className="text-xs text-neutral-400 mt-1 max-w-md mx-auto">
          All scanned files passed Audit Code&apos;s hybrid RE2 pattern, length-adaptive Shannon
          entropy, and multi-line private key checks without triggering actionable alerts.
        </p>
      </div>
    );
  }

  return (
    <div className="rounded-xl border border-neutral-800/90 bg-[#0c0c10] overflow-hidden">
      {/* Filter Bar */}
      <div className="p-3.5 border-b border-neutral-800/80 flex flex-wrap items-center gap-2.5 bg-[#09090d]">
        <div className="relative flex-1 min-w-[220px]">
          <Search className="w-4 h-4 text-neutral-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter by file path, rule ID, commit hash, author, or fingerprint..."
            className="w-full rounded-lg bg-[#030304] border border-neutral-800 pl-9 pr-3 py-1.5 text-xs text-neutral-200 placeholder:text-neutral-500 focus:outline-none focus:border-emerald-500"
          />
        </div>

        <select
          value={sevFilter}
          onChange={(e) => setSevFilter(e.target.value as Severity | 'ALL')}
          className="rounded-lg bg-black border border-neutral-800 px-2.5 py-1.5 text-xs text-neutral-200 focus:outline-none focus:border-emerald-500"
        >
          <option value="ALL">All Severities</option>
          <option value="CRITICAL">Critical</option>
          <option value="HIGH">High</option>
          <option value="MEDIUM">Medium</option>
          <option value="LOW">Low</option>
        </select>

        <select
          value={catFilter}
          onChange={(e) => setCatFilter(e.target.value as Category | 'ALL')}
          className="rounded-lg bg-black border border-neutral-800 px-2.5 py-1.5 text-xs text-neutral-200 focus:outline-none focus:border-emerald-500"
        >
          <option value="ALL">All Categories</option>
          {(Object.keys(CATEGORY_LABELS) as Category[]).map((c) => (
            <option key={c} value={c}>
              {CATEGORY_LABELS[c]}
            </option>
          ))}
        </select>

        <select
          value={confFilter}
          onChange={(e) => setConfFilter(e.target.value as Confidence | 'ALL')}
          className="rounded-lg bg-black border border-neutral-800 px-2.5 py-1.5 text-xs text-neutral-200 focus:outline-none focus:border-emerald-500"
        >
          <option value="ALL">All Confidence</option>
          <option value="HIGH">High Confidence</option>
          <option value="MEDIUM">Medium Confidence</option>
          <option value="LOW">Low Confidence</option>
        </select>

        <span className="text-xs text-neutral-400 font-mono ml-auto">
          Showing {filtered.length} / {findings.length}
        </span>
      </div>

      {/* Split Master-Detail View */}
      <div className="grid grid-cols-1 lg:grid-cols-12 min-h-[420px]">
        {/* Left List */}
        <div className="lg:col-span-5 border-b lg:border-b-0 lg:border-r border-neutral-800/80 max-h-[580px] overflow-y-auto divide-y divide-neutral-800/70">
          {filtered.length === 0 ? (
            <div className="p-8 text-center text-xs text-neutral-500">
              No findings match the current filter criteria.
            </div>
          ) : (
            filtered.map((f) => {
              const isSelected = activeFinding?.id === f.id;
              return (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => setSelectedId(f.id)}
                  className={`w-full text-left p-3.5 transition ${
                    isSelected
                      ? 'bg-emerald-500/10 border-l-2 border-l-emerald-400'
                      : 'hover:bg-neutral-900/60 border-l-2 border-l-transparent'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <SeverityBadge severity={f.severity} />
                      <span className="text-xs font-semibold text-neutral-100 truncate">
                        {f.rule_name}
                      </span>
                    </div>
                    <span className="text-[11px] font-mono text-neutral-500 shrink-0">
                      {f.rule_id}
                    </span>
                  </div>

                  <div className="mt-1.5 text-xs font-mono text-cyan-300/90 truncate">
                    {f.file_path}:{f.line}
                    {f.end_line > f.line ? `-${f.end_line}` : ''}
                  </div>

                  <div className="mt-2 flex flex-wrap items-center gap-1.5">
                    <CategoryBadge category={f.category} />
                    <ConfidenceBadge confidence={f.confidence} />
                    {f.commit && (
                      <span className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[10px] font-mono bg-amber-500/10 text-amber-300 border border-amber-500/30">
                        <GitCommitHorizontal className="w-3 h-3" />
                        {f.commit.short_hash}
                      </span>
                    )}
                    {f.is_test_file && (
                      <span className="px-1.5 py-0.5 rounded text-[10px] font-medium bg-neutral-900 text-neutral-400 border border-neutral-800">
                        test/doc
                      </span>
                    )}
                  </div>
                </button>
              );
            })
          )}
        </div>

        {/* Right Code Inspector */}
        <div className="lg:col-span-7 p-4 space-y-4 bg-[#07070a]">
          {activeFinding ? (
            <>
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <div className="flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={activeFinding.severity} />
                    <h3 className="text-base font-bold text-neutral-100">
                      {activeFinding.rule_name}
                    </h3>
                    <span className="text-xs font-mono text-neutral-400">
                      ({activeFinding.rule_id})
                    </span>
                  </div>
                  <p className="text-xs font-mono text-cyan-300 mt-1">
                    {activeFinding.file_path} · Line {activeFinding.line}
                    {activeFinding.end_line > activeFinding.line
                      ? `–${activeFinding.end_line}`
                      : ''}{' '}
                    · Col {activeFinding.column}
                  </p>
                </div>

                <ConfidenceBadge
                  confidence={activeFinding.confidence}
                  score={activeFinding.confidence_score}
                />
              </div>

              {/* Metadata Grid */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs">
                <div className="rounded-lg bg-[#0c0c10] border border-neutral-800 p-3">
                  <div className="text-[11px] uppercase tracking-wider text-neutral-500">
                    Redacted Secret Value
                  </div>
                  <div className="font-mono text-rose-300 mt-1 break-all">
                    {activeFinding.masked_secret}
                  </div>
                </div>

                <div className="rounded-lg bg-[#0c0c10] border border-neutral-800 p-3">
                  <div className="text-[11px] uppercase tracking-wider text-neutral-500 flex items-center gap-1">
                    <Fingerprint className="w-3.5 h-3.5 text-emerald-400" />
                    Keyed HMAC Fingerprint
                  </div>
                  <div className="font-mono text-neutral-200 mt-1">
                    {activeFinding.fingerprint}
                  </div>
                  <div className="text-[11px] text-neutral-500 mt-0.5">
                    Mode: <code className="text-neutral-400">{activeFinding.match_type}</code>
                  </div>
                </div>
              </div>

              {/* Shannon Entropy Visualization */}
              <div className="rounded-lg bg-[#0c0c10] border border-neutral-800 p-3 space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="flex items-center gap-1.5 font-medium text-neutral-300">
                    <Gauge className="w-4 h-4 text-violet-400" />
                    Shannon Entropy Analysis
                  </span>
                  <span className="font-mono text-neutral-200">
                    {activeFinding.entropy.toFixed(2)} bits/char
                    {activeFinding.entropy_threshold > 0 && (
                      <span className="text-neutral-400">
                        {' '}
                        (adaptive threshold: {activeFinding.entropy_threshold.toFixed(2)})
                      </span>
                    )}
                  </span>
                </div>
                <div className="relative h-2.5 rounded-full bg-neutral-900 overflow-hidden">
                  <div
                    className="h-full rounded-full bg-gradient-to-r from-cyan-500 via-violet-500 to-rose-500"
                    style={{
                      width: `${Math.min(100, Math.round((activeFinding.entropy / 6) * 100))}%`,
                    }}
                  />
                  {activeFinding.entropy_threshold > 0 && (
                    <div
                      title={`Adaptive threshold: ${activeFinding.entropy_threshold.toFixed(2)}`}
                      className="absolute top-0 bottom-0 w-0.5 bg-emerald-300"
                      style={{
                        left: `${Math.min(
                          100,
                          Math.round((activeFinding.entropy_threshold / 6) * 100)
                        )}%`,
                      }}
                    />
                  )}
                </div>
              </div>

              {/* Git Commit Provenance (shown for Git History findings) */}
              {activeFinding.commit && (
                <div className="rounded-lg border border-amber-500/30 bg-amber-500/5 p-3 space-y-1 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="flex items-center gap-1.5 font-semibold text-amber-300">
                      <GitCommitHorizontal className="w-4 h-4" />
                      Git Commit Provenance
                    </span>
                    <span className="font-mono text-[11px] text-amber-200/90">
                      {activeFinding.commit.short_hash} · {activeFinding.commit.date}
                    </span>
                  </div>
                  <div className="text-neutral-200 font-medium">
                    {activeFinding.commit.message || '(no commit message)'}
                  </div>
                  <div className="text-[11px] text-neutral-400 font-mono truncate">
                    Author: {activeFinding.commit.author}
                    {activeFinding.commit.email ? ` <${activeFinding.commit.email}>` : ''} · SHA:{' '}
                    {activeFinding.commit.hash}
                  </div>
                </div>
              )}

              {/* Redacted Code Snippet */}
              <div className="rounded-lg border border-neutral-800 bg-[#030304] overflow-hidden">
                <div className="px-3 py-2 border-b border-neutral-800 bg-[#09090d] flex items-center justify-between text-xs">
                  <span className="font-mono text-neutral-300">{activeFinding.file_path}</span>
                  <span className="text-[11px] text-emerald-400 flex items-center gap-1">
                    <CheckCircle2 className="w-3.5 h-3.5" />
                    Secret Redacted
                  </span>
                </div>
                <div className="overflow-x-auto p-2 font-mono text-xs leading-relaxed">
                  {activeFinding.snippet.map((ln) => (
                    <div
                      key={ln.number}
                      className={`flex gap-3 px-2 py-0.5 rounded ${
                        ln.is_match
                          ? 'bg-rose-500/15 text-rose-100 border-l-2 border-l-rose-400'
                          : 'text-neutral-400 border-l-2 border-l-transparent'
                      }`}
                    >
                      <span className="select-none text-neutral-600 w-9 text-right shrink-0">
                        {ln.number}
                      </span>
                      <span className="whitespace-pre">{ln.text}</span>
                    </div>
                  ))}
                </div>
              </div>

              {/* Remediation Guidance */}
              <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/5 p-3.5 space-y-1">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-emerald-300">
                  <Wrench className="w-3.5 h-3.5" />
                  Recommended Remediation
                </div>
                <p className="text-xs text-neutral-300 leading-relaxed">
                  {activeFinding.remediation}
                </p>
                <p className="text-[11px] text-neutral-500 pt-1 flex items-center gap-1">
                  <Info className="w-3.5 h-3.5 shrink-0" />
                  To intentionally suppress a verified non-secret line, append{' '}
                  <code className="text-neutral-400">// auditcode:ignore</code> or{' '}
                  <code className="text-neutral-400"># auditcode:ignore</code>.
                </p>
              </div>
            </>
          ) : (
            <div className="h-full flex items-center justify-center text-xs text-neutral-500">
              Select a finding to inspect redacted code context and remediation steps.
            </div>
          )}
        </div>
      </div>
    </div>
  );
}
