import { useCallback, useEffect, useRef, useState } from 'react';
import {
  AlertCircle,
  BookOpen,
  CheckCircle2,
  History,
  KeyRound,
  Lock,
  Monitor,
  ScanSearch,
} from 'lucide-react';
import {
  browseLocalDirectory,
  cancelOrDeleteScan,
  clearScanHistory,
  downloadScanExport,
  fetchHealth,
  fetchRules,
  fetchSamples,
  fetchScanReport,
  fetchScans,
  getSessionToken,
  isDesktopRuntime,
  runSnippetScan,
  setDevSessionToken,
  startGitHistoryScan,
  startLocalScan,
  startUploadScan,
  streamScanEvents,
} from './api/client';
import { FindingsExplorer } from './components/FindingsExplorer';
import { RulesCatalog } from './components/RulesCatalog';
import { ScanHistory } from './components/ScanHistory';
import { ScanLauncher } from './components/ScanLauncher';
import { SummaryDashboard } from './components/SummaryDashboard';
import type {
  DemoSample,
  HealthInfo,
  ProgressEvent,
  RuleInfo,
  ScanReport,
  Sensitivity,
} from './types/scan';

type Tab = 'dashboard' | 'rules' | 'history';

export default function App() {
  const desktopMode = isDesktopRuntime();
  const [tab, setTab] = useState<Tab>('dashboard');
  const [health, setHealth] = useState<HealthInfo | null>(null);
  const [rules, setRules] = useState<RuleInfo[]>([]);
  const [samples, setSamples] = useState<DemoSample[]>([]);
  const [history, setHistory] = useState<ScanReport[]>([]);
  const [activeReport, setActiveReport] = useState<ScanReport | null>(null);
  const [progress, setProgress] = useState<ProgressEvent | null>(null);
  const [isRunning, setIsRunning] = useState(false);
  const [activeScanId, setActiveScanId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [needsDevToken, setNeedsDevToken] = useState(false);
  const [devTokenInput, setDevTokenInput] = useState('');

  const stopStreamRef = useRef<(() => void) | null>(null);

  const loadBootstrap = useCallback(async () => {
    setError(null);
    try {
      const [h, r, s, scans] = await Promise.all([
        fetchHealth(),
        fetchRules(),
        fetchSamples(),
        fetchScans(),
      ]);
      setHealth(h);
      setRules(r);
      setSamples(s);
      setHistory(scans);
      setNeedsDevToken(false);
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (!isDesktopRuntime() && (msg.toLowerCase().includes('unauthorized') || !getSessionToken())) {
        setNeedsDevToken(true);
      }
      setError(msg);
    }
  }, []);

  useEffect(() => {
    void loadBootstrap();
    return () => {
      stopStreamRef.current?.();
    };
  }, [loadBootstrap]);

  const refreshHistory = useCallback(async () => {
    try {
      const scans = await fetchScans();
      setHistory(scans);
    } catch {
      // ignore secondary refresh errors
    }
  }, []);

  const attachProgress = useCallback(
    (scanId: string) => {
      stopStreamRef.current?.();
      setIsRunning(true);
      setActiveScanId(scanId);

      stopStreamRef.current = streamScanEvents(
        scanId,
        (ev) => {
          setProgress(ev);
          if (
            ev.status === 'completed' ||
            ev.status === 'cancelled' ||
            ev.status === 'failed'
          ) {
            setIsRunning(false);
            if (ev.status === 'failed' && ev.error) {
              setError(ev.error);
            }
            void (async () => {
              try {
                const full = await fetchScanReport(scanId);
                setActiveReport(full);
                if (full.status === 'failed' && full.error) {
                  setError(full.error);
                }
                await refreshHistory();
              } catch (e) {
                setError(e instanceof Error ? e.message : String(e));
              }
            })();
          }
        },
        () => {
          setIsRunning(false);
          void (async () => {
            try {
              const full = await fetchScanReport(scanId);
              setActiveReport(full);
              if (full.status === 'failed' && full.error) {
                setError(full.error);
              }
              await refreshHistory();
            } catch {
              // handled above
            }
          })();
        },
        (err) => {
          setIsRunning(false);
          setError(err.message);
        }
      );
    },
    [refreshHistory]
  );

  const handleScanSnippet = async (params: {
    filename: string;
    content: string;
    sensitivity: Sensitivity;
    includeTests: boolean;
  }) => {
    setError(null);
    setNotice(null);
    setIsRunning(true);
    try {
      const report = await runSnippetScan(params);
      setActiveReport(report);
      setActiveScanId(report.id);
      setProgress(null);
      await refreshHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setIsRunning(false);
    }
  };

  const handleScanLocal = async (params: {
    path: string;
    sensitivity: Sensitivity;
    includeTests: boolean;
    ignorePatterns: string[];
  }) => {
    setError(null);
    setNotice(null);
    setProgress(null);
    try {
      const initial = await startLocalScan(params);
      setActiveReport(initial);
      attachProgress(initial.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleScanGitHistory = async (params: {
    path: string;
    sensitivity: Sensitivity;
    includeTests: boolean;
    allBranches: boolean;
    maxCommits: number;
    ignorePatterns: string[];
  }) => {
    setError(null);
    setNotice(null);
    setProgress(null);
    try {
      const initial = await startGitHistoryScan(params);
      setActiveReport(initial);
      attachProgress(initial.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleScanUpload = async (params: {
    files: File[];
    sensitivity: Sensitivity;
    includeTests: boolean;
    ignorePatterns: string[];
  }) => {
    setError(null);
    setNotice(null);
    setProgress(null);
    try {
      const initial = await startUploadScan(params);
      setActiveReport(initial);
      attachProgress(initial.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleCancelActive = async () => {
    if (!activeScanId) return;
    try {
      await cancelOrDeleteScan(activeScanId);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleSelectHistory = async (scanId: string) => {
    setError(null);
    setNotice(null);
    try {
      const report = await fetchScanReport(scanId);
      setActiveReport(report);
      setActiveScanId(scanId);
      setTab('dashboard');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleDeleteHistory = async (scanId: string) => {
    try {
      await cancelOrDeleteScan(scanId);
      if (activeReport?.id === scanId) {
        setActiveReport(null);
        setActiveScanId(null);
      }
      await refreshHistory();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleClearHistory = async () => {
    try {
      await clearScanHistory();
      if (!isRunning) {
        setActiveReport(null);
        setActiveScanId(null);
      }
      await refreshHistory();
      setNotice('Saved scan history cleared.');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleExport = async (format: 'json' | 'sarif' | 'csv') => {
    if (!activeReport) return;
    setError(null);
    setNotice(null);
    try {
      const dest = await downloadScanExport(activeReport.id, format);
      if (dest) {
        setNotice(`Report exported successfully to ${dest}`);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    }
  };

  const handleSaveDevToken = async (e: React.FormEvent) => {
    e.preventDefault();
    setDevSessionToken(devTokenInput);
    await loadBootstrap();
  };

  return (
    <div className="min-h-screen bg-[#050507] text-neutral-100 flex flex-col">
      {/* Top Navbar */}
      <header className="sticky top-0 z-20 border-b border-neutral-800/80 bg-[#050507]/95 backdrop-blur-md">
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-14 flex items-center justify-between gap-4">
          <div className="flex items-center gap-3">
            <img
              src="/icon.png"
              alt="Audit Code"
              className="w-8 h-8 rounded-lg shadow-md shadow-emerald-500/15"
            />
            <div>
              <div className="flex items-center gap-2">
                <span className="text-sm font-bold tracking-tight text-neutral-100">
                  Audit Code
                </span>
                {health && (
                  <span className="text-[10px] font-mono px-1.5 py-0.5 rounded bg-neutral-900 border border-neutral-800 text-neutral-400">
                    v{health.version}
                  </span>
                )}
              </div>
              <p className="text-[11px] text-neutral-500 hidden sm:block">
                Hybrid Go RE2 + Adaptive Entropy &amp; Git History Scanner
              </p>
            </div>
          </div>

          {/* Navigation */}
          <nav className="flex items-center gap-1">
            <button
              type="button"
              onClick={() => setTab('dashboard')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition ${
                tab === 'dashboard'
                  ? 'bg-neutral-900 text-emerald-300 border border-neutral-800'
                  : 'text-neutral-400 hover:text-neutral-200 border border-transparent'
              }`}
            >
              <ScanSearch className="w-3.5 h-3.5" />
              Scanner
            </button>
            <button
              type="button"
              onClick={() => setTab('rules')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition ${
                tab === 'rules'
                  ? 'bg-neutral-900 text-emerald-300 border border-neutral-800'
                  : 'text-neutral-400 hover:text-neutral-200 border border-transparent'
              }`}
            >
              <BookOpen className="w-3.5 h-3.5" />
              Rules ({rules.length})
            </button>
            <button
              type="button"
              onClick={() => setTab('history')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-medium transition ${
                tab === 'history'
                  ? 'bg-neutral-900 text-emerald-300 border border-neutral-800'
                  : 'text-neutral-400 hover:text-neutral-200 border border-transparent'
              }`}
            >
              <History className="w-3.5 h-3.5" />
              History ({history.length})
            </button>
          </nav>

          {/* Runtime Security Pill */}
          <div className="hidden md:flex items-center gap-1.5 px-2.5 py-1 rounded-full text-[11px] font-mono bg-emerald-500/10 border border-emerald-500/25 text-emerald-300">
            {desktopMode ? <Monitor className="w-3 h-3" /> : <Lock className="w-3 h-3" />}
            <span>{health ? health.bind : desktopMode ? 'Desktop App' : '127.0.0.1'}</span>
          </div>
        </div>
      </header>

      {/* Main Content */}
      <main className="flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-6 space-y-6">
        {/* Dev Token Banner (only shown if opened via standalone Vite dev server) */}
        {needsDevToken && !desktopMode && (
          <form
            onSubmit={handleSaveDevToken}
            className="rounded-xl border border-amber-500/40 bg-amber-500/10 p-4 flex flex-wrap items-center justify-between gap-3"
          >
            <div className="flex items-center gap-2 text-xs text-amber-200">
              <KeyRound className="w-4 h-4 shrink-0" />
              <span>
                Session token required (development mode). Paste the{' '}
                <code>X-AuditCode-Token</code> printed by{' '}
                <code>auditcode serve --print-token</code>:
              </span>
            </div>
            <div className="flex items-center gap-2">
              <input
                type="password"
                value={devTokenInput}
                onChange={(e) => setDevTokenInput(e.target.value)}
                placeholder="64-char hex token"
                className="rounded-md bg-black border border-neutral-800 px-2.5 py-1 text-xs font-mono text-neutral-200 w-64"
              />
              <button
                type="submit"
                className="px-3 py-1 rounded-md text-xs font-semibold bg-amber-400 text-black hover:bg-amber-300"
              >
                Connect
              </button>
            </div>
          </form>
        )}

        {/* Export / Success Notice */}
        {notice && (
          <div className="rounded-xl border border-emerald-500/40 bg-emerald-500/10 px-4 py-3 flex items-center justify-between gap-3 text-xs text-emerald-200">
            <div className="flex items-center gap-2">
              <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
              <span className="font-mono break-all">{notice}</span>
            </div>
            <button
              type="button"
              onClick={() => setNotice(null)}
              className="text-emerald-300 hover:text-white shrink-0"
            >
              Dismiss
            </button>
          </div>
        )}

        {/* Error Alert */}
        {error && !needsDevToken && (
          <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 flex items-center justify-between gap-3 text-xs text-rose-200">
            <div className="flex items-center gap-2">
              <AlertCircle className="w-4 h-4 shrink-0 text-rose-400" />
              <span>{error}</span>
            </div>
            <button
              type="button"
              onClick={() => setError(null)}
              className="text-rose-300 hover:text-white shrink-0"
            >
              Dismiss
            </button>
          </div>
        )}

        {tab === 'dashboard' && (
          <>
            <ScanLauncher
              samples={samples}
              isDesktop={desktopMode}
              isRunning={isRunning}
              progress={progress}
              onBrowseDirectory={browseLocalDirectory}
              onScanSnippet={handleScanSnippet}
              onScanLocal={handleScanLocal}
              onScanGitHistory={handleScanGitHistory}
              onScanUpload={handleScanUpload}
              onCancelActive={handleCancelActive}
            />

            {activeReport && activeReport.status !== 'running' && (
              <>
                <SummaryDashboard report={activeReport} onExport={handleExport} />
                <FindingsExplorer findings={activeReport.findings ?? []} />
              </>
            )}
          </>
        )}

        {tab === 'rules' && <RulesCatalog rules={rules} />}

        {tab === 'history' && (
          <ScanHistory
            scans={history}
            activeScanId={activeScanId}
            onSelect={handleSelectHistory}
            onDelete={handleDeleteHistory}
            onClearAll={handleClearHistory}
          />
        )}
      </main>

      <footer className="border-t border-neutral-900 py-4 text-center text-[11px] text-neutral-500">
        {desktopMode
          ? 'Audit Code Desktop · Local-First Secret & Git History Scanner · Native IPC · Persistent Local History'
          : 'Audit Code · Local-First Secret & Git History Scanner · Bound exclusively to 127.0.0.1 with Host, Origin & Session Token protection'}
      </footer>
    </div>
  );
}
