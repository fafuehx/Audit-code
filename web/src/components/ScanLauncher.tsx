import { useRef, useState } from 'react';
import {
  Code2,
  FolderOpen,
  FolderSearch,
  GitBranch,
  Upload,
  Play,
  SlidersHorizontal,
  ShieldAlert,
  Sparkles,
  XCircle,
  Loader2,
  FileArchive,
} from 'lucide-react';
import type { DemoSample, ProgressEvent, Sensitivity } from '../types/scan';

type ScanMode = 'snippet' | 'local' | 'git_history' | 'upload';

interface ScanLauncherProps {
  samples: DemoSample[];
  isDesktop: boolean;
  isRunning: boolean;
  progress: ProgressEvent | null;
  onBrowseDirectory: (title: string) => Promise<string>;
  onScanSnippet: (params: {
    filename: string;
    content: string;
    sensitivity: Sensitivity;
    includeTests: boolean;
  }) => Promise<void>;
  onScanLocal: (params: {
    path: string;
    sensitivity: Sensitivity;
    includeTests: boolean;
    ignorePatterns: string[];
  }) => Promise<void>;
  onScanGitHistory: (params: {
    path: string;
    sensitivity: Sensitivity;
    includeTests: boolean;
    allBranches: boolean;
    maxCommits: number;
    ignorePatterns: string[];
  }) => Promise<void>;
  onScanUpload: (params: {
    files: File[];
    sensitivity: Sensitivity;
    includeTests: boolean;
    ignorePatterns: string[];
  }) => Promise<void>;
  onCancelActive: () => Promise<void>;
}

export function ScanLauncher({
  samples,
  isDesktop,
  isRunning,
  progress,
  onBrowseDirectory,
  onScanSnippet,
  onScanLocal,
  onScanGitHistory,
  onScanUpload,
  onCancelActive,
}: ScanLauncherProps) {
  const [mode, setMode] = useState<ScanMode>('snippet');
  const [sensitivity, setSensitivity] = useState<Sensitivity>('balanced');
  const [includeTests, setIncludeTests] = useState(true);
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [ignoreText, setIgnoreText] = useState('');

  // Snippet mode state
  const [filename, setFilename] = useState('config/production.ts');
  const [snippet, setSnippet] = useState('');

  // Local mode state
  const [localPath, setLocalPath] = useState('./testdata');

  // Git History mode state
  const [gitRepoPath, setGitRepoPath] = useState('');
  const [gitAllBranches, setGitAllBranches] = useState(false);
  const [gitMaxCommits, setGitMaxCommits] = useState(500);

  // Upload mode state
  const [selectedFiles, setSelectedFiles] = useState<File[]>([]);
  const [isDragging, setIsDragging] = useState(false);
  const fileInputRef = useRef<HTMLInputElement>(null);

  const parseIgnorePatterns = (): string[] =>
    ignoreText
      .split(/[\n,]/)
      .map((s) => s.trim())
      .filter(Boolean);

  const handleLoadSample = (sampleId: string) => {
    const sample = samples.find((s) => s.id === sampleId);
    if (!sample) return;
    setFilename(sample.filename);
    setSnippet(sample.content);
  };

  const handleBrowse = async (target: 'local' | 'git_history') => {
    const chosen = await onBrowseDirectory(
      target === 'git_history' ? 'Select Git Repository Folder' : 'Select Project Directory to Scan'
    );
    if (!chosen) return;
    if (target === 'git_history') {
      setGitRepoPath(chosen);
    } else {
      setLocalPath(chosen);
    }
  };

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (isRunning) return;

    if (mode === 'snippet') {
      if (!snippet.trim()) return;
      await onScanSnippet({
        filename: filename.trim() || 'snippet.txt',
        content: snippet,
        sensitivity,
        includeTests,
      });
    } else if (mode === 'local') {
      if (!localPath.trim()) return;
      await onScanLocal({
        path: localPath.trim(),
        sensitivity,
        includeTests,
        ignorePatterns: parseIgnorePatterns(),
      });
    } else if (mode === 'git_history') {
      if (!gitRepoPath.trim()) return;
      await onScanGitHistory({
        path: gitRepoPath.trim(),
        sensitivity,
        includeTests,
        allBranches: gitAllBranches,
        maxCommits: gitMaxCommits,
        ignorePatterns: parseIgnorePatterns(),
      });
    } else if (mode === 'upload') {
      if (selectedFiles.length === 0) return;
      await onScanUpload({
        files: selectedFiles,
        sensitivity,
        includeTests,
        ignorePatterns: parseIgnorePatterns(),
      });
    }
  };

  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    setIsDragging(false);
    const dropped = Array.from(e.dataTransfer.files);
    if (dropped.length > 0) {
      setSelectedFiles(dropped);
    }
  };

  return (
    <div className="rounded-xl border border-neutral-800/90 bg-[#0c0c10] overflow-hidden">
      {/* Mode Switcher Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 border-b border-neutral-800/80 bg-[#09090d]">
        <div className="inline-flex flex-wrap rounded-lg bg-black p-1 border border-neutral-800/90">
          <button
            type="button"
            onClick={() => setMode('snippet')}
            className={`flex items-center gap-2 px-3 py-1.5 rounded-md text-xs font-medium transition ${
              mode === 'snippet'
                ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/35'
                : 'text-neutral-400 hover:text-neutral-200 border border-transparent'
            }`}
          >
            <Code2 className="w-3.5 h-3.5" />
            Paste Snippet
          </button>
          <button
            type="button"
            onClick={() => setMode('local')}
            className={`flex items-center gap-2 px-3 py-1.5 rounded-md text-xs font-medium transition ${
              mode === 'local'
                ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/35'
                : 'text-neutral-400 hover:text-neutral-200 border border-transparent'
            }`}
          >
            <FolderOpen className="w-3.5 h-3.5" />
            Local Directory
          </button>
          <button
            type="button"
            onClick={() => setMode('git_history')}
            className={`flex items-center gap-2 px-3 py-1.5 rounded-md text-xs font-medium transition ${
              mode === 'git_history'
                ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/35'
                : 'text-neutral-400 hover:text-neutral-200 border border-transparent'
            }`}
          >
            <GitBranch className="w-3.5 h-3.5" />
            Git History
          </button>
          <button
            type="button"
            onClick={() => setMode('upload')}
            className={`flex items-center gap-2 px-3 py-1.5 rounded-md text-xs font-medium transition ${
              mode === 'upload'
                ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/35'
                : 'text-neutral-400 hover:text-neutral-200 border border-transparent'
            }`}
          >
            <Upload className="w-3.5 h-3.5" />
            Upload Files / ZIP
          </button>
        </div>

        {/* Inline Engine Controls */}
        <div className="flex flex-wrap items-center gap-3 text-xs">
          <label className="flex items-center gap-2 text-neutral-400">
            <span>Sensitivity:</span>
            <select
              value={sensitivity}
              onChange={(e) => setSensitivity(e.target.value as Sensitivity)}
              className="rounded-md bg-black border border-neutral-800 px-2 py-1 text-neutral-200 focus:outline-none focus:border-emerald-500"
            >
              <option value="relaxed">Relaxed (Low Noise)</option>
              <option value="balanced">Balanced (Default)</option>
              <option value="strict">Strict (High Recall)</option>
            </select>
          </label>

          <label className="flex items-center gap-1.5 text-neutral-300 cursor-pointer select-none">
            <input
              type="checkbox"
              checked={includeTests}
              onChange={(e) => setIncludeTests(e.target.checked)}
              className="rounded border-neutral-700 bg-black text-emerald-500 focus:ring-emerald-500/40"
            />
            <span>Include tests &amp; docs</span>
          </label>

          {mode !== 'snippet' && (
            <button
              type="button"
              onClick={() => setShowAdvanced((v) => !v)}
              className={`flex items-center gap-1.5 px-2.5 py-1 rounded-md border transition ${
                showAdvanced
                  ? 'border-emerald-500/40 bg-emerald-500/10 text-emerald-300'
                  : 'border-neutral-800 bg-black text-neutral-400 hover:text-neutral-200'
              }`}
            >
              <SlidersHorizontal className="w-3.5 h-3.5" />
              Ignore Rules
            </button>
          )}
        </div>
      </div>

      {/* Form Body */}
      <form onSubmit={handleSubmit} className="p-4 space-y-4">
        {mode === 'snippet' && (
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 flex-1 min-w-[220px]">
                <span className="text-xs text-neutral-400 whitespace-nowrap">Virtual Filename:</span>
                <input
                  type="text"
                  value={filename}
                  onChange={(e) => setFilename(e.target.value)}
                  placeholder="e.g., .env or src/config.ts"
                  className="flex-1 max-w-xs rounded-md bg-[#030304] border border-neutral-800 px-2.5 py-1 text-xs font-mono text-neutral-200 focus:outline-none focus:border-emerald-500"
                />
              </div>

              {samples.length > 0 && (
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="text-xs text-neutral-400 flex items-center gap-1">
                    <Sparkles className="w-3.5 h-3.5 text-emerald-400" />
                    Demo Samples:
                  </span>
                  {samples.map((s) => (
                    <button
                      key={s.id}
                      type="button"
                      onClick={() => handleLoadSample(s.id)}
                      title={s.description}
                      className="px-2.5 py-1 rounded-md text-xs bg-neutral-900 hover:bg-neutral-800 text-neutral-200 border border-neutral-800 transition"
                    >
                      {s.id === 'mixed-fullstack'
                        ? 'All 4 Categories'
                        : s.id === 'dotenv-leaks'
                        ? 'Leaked .env'
                        : 'Clean Code (0 FP)'}
                    </button>
                  ))}
                </div>
              )}
            </div>

            <textarea
              value={snippet}
              onChange={(e) => setSnippet(e.target.value)}
              rows={9}
              spellCheck={false}
              placeholder="Paste source code, .env content, YAML/JSON config, or click a Demo Sample above..."
              className="w-full rounded-lg bg-[#030304] border border-neutral-800 p-3 font-mono text-xs text-neutral-200 placeholder:text-neutral-600 focus:outline-none focus:border-emerald-500 leading-relaxed"
            />
          </div>
        )}

        {mode === 'local' && (
          <div className="space-y-2">
            <label className="block text-xs font-medium text-neutral-300">
              Local Project Directory or File Path
            </label>
            <div className="flex gap-2">
              <input
                type="text"
                value={localPath}
                onChange={(e) => setLocalPath(e.target.value)}
                placeholder="e.g., C:\Projects\my-service or ./testdata"
                className="flex-1 rounded-lg bg-[#030304] border border-neutral-800 px-3 py-2 text-sm font-mono text-neutral-100 placeholder:text-neutral-600 focus:outline-none focus:border-emerald-500"
              />
              {isDesktop && (
                <button
                  type="button"
                  onClick={() => void handleBrowse('local')}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium bg-neutral-900 hover:bg-neutral-800 text-neutral-200 border border-neutral-800 transition shrink-0"
                >
                  <FolderSearch className="w-4 h-4 text-emerald-400" />
                  Browse...
                </button>
              )}
            </div>
            <p className="text-xs text-neutral-500">
              Scanned locally by the Go worker pool. Automatically respects{' '}
              <code className="text-neutral-400">.gitignore</code>,{' '}
              <code className="text-neutral-400">.auditcodeignore</code>, and skips binaries,{' '}
              <code className="text-neutral-400">.git</code>, and{' '}
              <code className="text-neutral-400">node_modules</code>.
            </p>
          </div>
        )}

        {mode === 'git_history' && (
          <div className="space-y-3">
            <div className="space-y-2">
              <label className="block text-xs font-medium text-neutral-300">
                Local Git Repository Path (scans past commits &amp; deleted secrets)
              </label>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={gitRepoPath}
                  onChange={(e) => setGitRepoPath(e.target.value)}
                  placeholder="e.g., C:\Projects\my-git-repo"
                  className="flex-1 rounded-lg bg-[#030304] border border-neutral-800 px-3 py-2 text-sm font-mono text-neutral-100 placeholder:text-neutral-600 focus:outline-none focus:border-emerald-500"
                />
                {isDesktop && (
                  <button
                    type="button"
                    onClick={() => void handleBrowse('git_history')}
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg text-xs font-medium bg-neutral-900 hover:bg-neutral-800 text-neutral-200 border border-neutral-800 transition shrink-0"
                  >
                    <FolderSearch className="w-4 h-4 text-emerald-400" />
                    Browse Repo...
                  </button>
                )}
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-4 text-xs">
              <label className="flex items-center gap-2 text-neutral-400">
                <span>Commit Depth:</span>
                <select
                  value={gitMaxCommits}
                  onChange={(e) => setGitMaxCommits(Number(e.target.value))}
                  className="rounded-md bg-black border border-neutral-800 px-2.5 py-1 text-neutral-200 focus:outline-none focus:border-emerald-500"
                >
                  <option value={100}>Last 100 commits</option>
                  <option value={500}>Last 500 commits</option>
                  <option value={1000}>Last 1,000 commits</option>
                  <option value={0}>Full repository history (All)</option>
                </select>
              </label>

              <label className="flex items-center gap-1.5 text-neutral-300 cursor-pointer select-none">
                <input
                  type="checkbox"
                  checked={gitAllBranches}
                  onChange={(e) => setGitAllBranches(e.target.checked)}
                  className="rounded border-neutral-700 bg-black text-emerald-500 focus:ring-emerald-500/40"
                />
                <span>Scan all branches (not only current HEAD)</span>
              </label>
            </div>

            <p className="text-xs text-neutral-500">
              Pure-Go commit walker (<code className="text-neutral-400">go-git</code>) — works even
              without <code className="text-neutral-400">git.exe</code> installed. Inspects commit
              diffs to uncover secrets that were later removed from HEAD but remain exposed in Git
              history.
            </p>
          </div>
        )}

        {mode === 'upload' && (
          <div className="space-y-3">
            <div
              onDragOver={(e) => {
                e.preventDefault();
                setIsDragging(true);
              }}
              onDragLeave={() => setIsDragging(false)}
              onDrop={handleDrop}
              onClick={() => fileInputRef.current?.click()}
              className={`cursor-pointer rounded-xl border-2 border-dashed p-6 text-center transition ${
                isDragging
                  ? 'border-emerald-400 bg-emerald-500/10'
                  : 'border-neutral-800 bg-[#030304] hover:border-neutral-700'
              }`}
            >
              <input
                ref={fileInputRef}
                type="file"
                multiple
                className="hidden"
                onChange={(e) => {
                  const files = Array.from(e.target.files ?? []);
                  if (files.length > 0) setSelectedFiles(files);
                }}
              />
              <FileArchive className="w-8 h-8 mx-auto text-emerald-400 mb-2" />
              <p className="text-sm font-medium text-neutral-200">
                Drop source files or a <code className="text-emerald-300">.zip</code> archive here, or click to browse
              </p>
              <p className="text-xs text-neutral-500 mt-1">
                Hardened upload: Zip Slip traversal guard, 50 MB upload / 100 MB decompressed Zip Bomb caps, symlink rejection &amp; instant temp cleanup.
              </p>
            </div>

            {selectedFiles.length > 0 && (
              <div className="flex items-center justify-between rounded-lg bg-[#030304] border border-neutral-800 px-3 py-2 text-xs">
                <span className="text-neutral-300 font-mono truncate">
                  {selectedFiles.length === 1
                    ? `${selectedFiles[0].name} (${(selectedFiles[0].size / 1024).toFixed(1)} KB)`
                    : `${selectedFiles.length} files selected`}
                </span>
                <button
                  type="button"
                  onClick={() => setSelectedFiles([])}
                  className="text-neutral-400 hover:text-rose-400 ml-2"
                >
                  Clear
                </button>
              </div>
            )}
          </div>
        )}

        {showAdvanced && mode !== 'snippet' && (
          <div className="space-y-1.5 pt-1">
            <label className="block text-xs font-medium text-neutral-300">
              Additional Ignore Patterns (gitignore syntax, one per line or comma-separated)
            </label>
            <textarea
              value={ignoreText}
              onChange={(e) => setIgnoreText(e.target.value)}
              rows={2}
              placeholder="e.g., generated/**, *.snap, legacy/"
              className="w-full rounded-lg bg-[#030304] border border-neutral-800 p-2.5 font-mono text-xs text-neutral-200 placeholder:text-neutral-600 focus:outline-none focus:border-emerald-500"
            />
          </div>
        )}

        {/* Action Bar + Live Progress */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
          <div className="flex items-center gap-2 text-xs text-neutral-400">
            <ShieldAlert className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>
              All secrets are automatically redacted in memory; fingerprints use keyed HMAC-SHA256.
            </span>
          </div>

          <div className="flex items-center gap-2">
            {isRunning && (
              <button
                type="button"
                onClick={onCancelActive}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg text-xs font-medium bg-rose-500/15 text-rose-300 border border-rose-500/30 hover:bg-rose-500/25 transition"
              >
                <XCircle className="w-4 h-4" />
                Cancel Scan
              </button>
            )}

            <button
              type="submit"
              disabled={
                isRunning ||
                (mode === 'snippet' && !snippet.trim()) ||
                (mode === 'local' && !localPath.trim()) ||
                (mode === 'git_history' && !gitRepoPath.trim()) ||
                (mode === 'upload' && selectedFiles.length === 0)
              }
              className="inline-flex items-center gap-2 px-4 py-2 rounded-lg text-xs font-semibold bg-emerald-500 hover:bg-emerald-400 disabled:opacity-40 disabled:cursor-not-allowed text-black transition shadow-lg shadow-emerald-500/15"
            >
              {isRunning ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  Scanning...
                </>
              ) : (
                <>
                  <Play className="w-4 h-4 fill-current" />
                  {mode === 'git_history' ? 'Scan Git History' : 'Run Audit Code Scan'}
                </>
              )}
            </button>
          </div>
        </div>

        {/* Live Progress Telemetry */}
        {isRunning && progress && (
          <div className="rounded-lg bg-black border border-cyan-500/30 px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="flex items-center gap-2 text-cyan-300 min-w-0">
              <Loader2 className="w-4 h-4 animate-spin shrink-0" />
              <span className="font-medium shrink-0">
                {progress.commits_scanned ? 'Walking Git history' : 'Scanning in progress'}
              </span>
              {(progress.current_commit || progress.current_file) && (
                <span className="font-mono text-neutral-400 truncate max-w-md">
                  — {progress.current_commit || progress.current_file}
                </span>
              )}
            </div>
            <div className="flex items-center gap-4 font-mono text-neutral-300">
              {progress.commits_scanned ? (
                <span>Commits: {progress.commits_scanned}</span>
              ) : null}
              <span>Files: {progress.files_scanned}</span>
              <span>Skipped: {progress.files_skipped}</span>
              <span className="text-rose-300">Findings: {progress.findings_count}</span>
            </div>
          </div>
        )}
      </form>
    </div>
  );
}
