import type { Category, Confidence, ScanStatus, Severity } from '../types/scan';

export const CATEGORY_LABELS: Record<Category, string> = {
  api_key: 'API Keys & Tokens',
  private_key: 'Private Keys',
  database: 'Database Strings',
  password: 'Hardcoded Passwords',
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  const styles: Record<Severity, string> = {
    CRITICAL: 'bg-rose-500/15 text-rose-300 border-rose-500/40',
    HIGH: 'bg-orange-500/15 text-orange-300 border-orange-500/40',
    MEDIUM: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
    LOW: 'bg-sky-500/15 text-sky-300 border-sky-500/40',
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold tracking-wide border ${styles[severity]}`}
    >
      {severity}
    </span>
  );
}

export function CategoryBadge({ category }: { category: Category }) {
  const styles: Record<Category, string> = {
    api_key: 'bg-violet-500/15 text-violet-300 border-violet-500/30',
    private_key: 'bg-pink-500/15 text-pink-300 border-pink-500/30',
    database: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30',
    password: 'bg-amber-500/15 text-amber-200 border-amber-500/30',
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-medium border ${styles[category]}`}
    >
      {CATEGORY_LABELS[category] ?? category}
    </span>
  );
}

export function ConfidenceBadge({
  confidence,
  score,
}: {
  confidence: Confidence;
  score?: number;
}) {
  const styles: Record<Confidence, string> = {
    HIGH: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    MEDIUM: 'bg-neutral-800/80 text-neutral-200 border-neutral-700',
    LOW: 'bg-neutral-900 text-neutral-400 border-neutral-800',
  };
  return (
    <span
      className={`inline-flex items-center gap-1 px-2 py-0.5 rounded text-[11px] font-medium border ${styles[confidence]}`}
    >
      <span>{confidence}</span>
      {score !== undefined && (
        <span className="opacity-75">({Math.round(score * 100)}%)</span>
      )}
    </span>
  );
}

export function StatusBadge({ status }: { status: ScanStatus }) {
  const styles: Record<ScanStatus, string> = {
    completed: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/30',
    running: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/30 animate-pulse',
    queued: 'bg-neutral-800 text-neutral-300 border-neutral-700',
    cancelled: 'bg-amber-500/15 text-amber-300 border-amber-500/30',
    failed: 'bg-rose-500/15 text-rose-300 border-rose-500/30',
  };
  return (
    <span
      className={`inline-flex items-center px-2 py-0.5 rounded text-[11px] font-semibold uppercase tracking-wider border ${styles[status]}`}
    >
      {status}
    </span>
  );
}
