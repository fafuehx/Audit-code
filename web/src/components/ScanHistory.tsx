import { History, Trash2, Eye, HardDrive } from 'lucide-react';
import type { ScanReport } from '../types/scan';
import { StatusBadge } from './Badges';

interface ScanHistoryProps {
  scans: ScanReport[];
  activeScanId: string | null;
  onSelect: (scanId: string) => Promise<void>;
  onDelete: (scanId: string) => Promise<void>;
  onClearAll: () => Promise<void>;
}

export function ScanHistory({
  scans,
  activeScanId,
  onSelect,
  onDelete,
  onClearAll,
}: ScanHistoryProps) {
  return (
    <div className="rounded-xl border border-neutral-800/90 bg-[#0c0c10] overflow-hidden">
      <div className="px-4 py-3.5 border-b border-neutral-800/80 flex flex-wrap items-center justify-between gap-3 bg-[#09090d]">
        <div className="flex items-center gap-3">
          <h2 className="text-sm font-bold text-neutral-100 flex items-center gap-2">
            <History className="w-4 h-4 text-emerald-400" />
            Saved Scan History ({scans.length})
          </h2>
          <span className="inline-flex items-center gap-1 text-[11px] text-neutral-400 bg-black/70 border border-neutral-800 px-2 py-0.5 rounded-full">
            <HardDrive className="w-3 h-3 text-emerald-400" />
            Persisted across restarts
          </span>
        </div>

        {scans.length > 0 && (
          <button
            type="button"
            onClick={() => void onClearAll()}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg text-xs text-neutral-400 hover:text-rose-300 bg-black border border-neutral-800 hover:border-rose-500/40 transition"
          >
            <Trash2 className="w-3.5 h-3.5" />
            Clear All History
          </button>
        )}
      </div>

      {scans.length === 0 ? (
        <div className="p-8 text-center text-xs text-neutral-500">
          No saved scans yet. Completed scans are automatically persisted locally so you can revisit them anytime after reopening Audit Code.
        </div>
      ) : (
        <div className="divide-y divide-neutral-800/80">
          {scans.map((scan) => (
            <div
              key={scan.id}
              className={`px-4 py-3 flex flex-wrap items-center justify-between gap-3 transition ${
                activeScanId === scan.id ? 'bg-emerald-500/10' : 'hover:bg-neutral-900/60'
              }`}
            >
              <div className="min-w-0 space-y-0.5">
                <div className="flex items-center gap-2">
                  <StatusBadge status={scan.status} />
                  <span className="text-xs font-mono text-neutral-200 truncate max-w-md">
                    {scan.target_name}
                  </span>
                </div>
                <div className="text-[11px] text-neutral-400 flex flex-wrap gap-3">
                  <span className="font-mono">{scan.id}</span>
                  <span className="capitalize">
                    {scan.source_type === 'git_history' ? 'Git History' : scan.source_type}
                  </span>
                  {scan.summary?.commits_scanned ? (
                    <span>Commits: {scan.summary.commits_scanned}</span>
                  ) : null}
                  <span>Files: {scan.summary?.files_scanned ?? 0}</span>
                  <span className="text-rose-300">
                    Findings: {scan.summary?.total_findings ?? 0}
                  </span>
                  <span>Grade: {scan.summary?.risk_grade || '—'}</span>
                  {scan.started_at && (
                    <span className="text-neutral-500">
                      {new Date(scan.started_at).toLocaleString()}
                    </span>
                  )}
                </div>
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => onSelect(scan.id)}
                  className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-xs font-medium bg-neutral-900 hover:bg-neutral-800 text-neutral-200 border border-neutral-800 transition"
                >
                  <Eye className="w-3.5 h-3.5 text-emerald-400" />
                  Inspect
                </button>
                <button
                  type="button"
                  onClick={() => onDelete(scan.id)}
                  className="inline-flex items-center gap-1 px-2 py-1.5 rounded-lg text-xs text-neutral-400 hover:text-rose-300 bg-black border border-neutral-800 hover:border-rose-500/30 transition"
                  title={scan.status === 'running' ? 'Cancel scan' : 'Delete from history'}
                >
                  <Trash2 className="w-3.5 h-3.5" />
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
