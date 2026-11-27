import type {
  DemoSample,
  HealthInfo,
  ProgressEvent,
  RuleInfo,
  ScanReport,
  Sensitivity,
} from '../types/scan';

interface WailsDesktopBinding {
  Health(): Promise<HealthInfo>;
  Rules(): Promise<RuleInfo[]>;
  Samples(): Promise<DemoSample[]>;
  ListScans(): Promise<ScanReport[]>;
  GetScan(scanId: string): Promise<ScanReport>;
  ScanSnippet(req: {
    filename: string;
    content: string;
    sensitivity: string;
    include_tests: boolean;
  }): Promise<ScanReport>;
  StartLocalScan(req: {
    path: string;
    sensitivity: string;
    include_tests: boolean;
    ignore_patterns: string[];
  }): Promise<ScanReport>;
  StartGitHistoryScan(req: {
    path: string;
    sensitivity: string;
    include_tests: boolean;
    all_branches: boolean;
    max_commits: number;
    ignore_patterns: string[];
  }): Promise<ScanReport>;
  StartUploadScan(req: {
    files: { name: string; content_base64: string }[];
    sensitivity: string;
    include_tests: boolean;
    ignore_patterns: string[];
  }): Promise<ScanReport>;
  CancelOrDeleteScan(scanId: string): Promise<{ id: string; action: string }>;
  ClearHistory(): Promise<{ removed: number }>;
  BrowseDirectory(title: string): Promise<string>;
  ExportScanNative(scanId: string, format: string): Promise<string>;
}

interface WailsRuntime {
  EventsOn(eventName: string, callback: (...data: unknown[]) => void): () => void;
}

declare global {
  interface Window {
    go?: {
      desktop?: {
        App?: WailsDesktopBinding;
      };
    };
    runtime?: WailsRuntime;
  }
}

const TOKEN_HEADER = 'X-AuditCode-Token';

export function isDesktopRuntime(): boolean {
  return typeof window !== 'undefined' && Boolean(window.go?.desktop?.App);
}

function desktopApp(): WailsDesktopBinding {
  const app = window.go?.desktop?.App;
  if (!app) {
    throw new Error('Desktop IPC runtime is not available');
  }
  return app;
}

function readMetaToken(): string {
  const meta = document.querySelector('meta[name="auditcode-token"]');
  const metaVal = meta?.getAttribute('content')?.trim();
  if (metaVal) return metaVal;

  const envVal = (import.meta.env.VITE_AC_TOKEN as string | undefined)?.trim();
  if (envVal) return envVal;

  return sessionStorage.getItem('ac_dev_token') ?? '';
}

let activeToken = readMetaToken();

export function getSessionToken(): string {
  if (!activeToken) {
    activeToken = readMetaToken();
  }
  return activeToken;
}

export function setDevSessionToken(token: string): void {
  activeToken = token.trim();
  sessionStorage.setItem('ac_dev_token', activeToken);
}

async function apiFetch<T>(url: string, init: RequestInit = {}): Promise<T> {
  const headers = new Headers(init.headers);
  headers.set(TOKEN_HEADER, getSessionToken());

  const res = await fetch(url, {
    ...init,
    headers,
    credentials: 'same-origin',
  });

  if (!res.ok) {
    let msg = `Request failed (${res.status})`;
    try {
      const body = (await res.json()) as { error?: string };
      if (body.error) msg = body.error;
    } catch {
      // keep status message
    }
    throw new Error(msg);
  }

  return (await res.json()) as T;
}

async function fileToBase64(file: File): Promise<string> {
  const buffer = await file.arrayBuffer();
  const bytes = new Uint8Array(buffer);
  let binary = '';
  const chunkSize = 0x8000;
  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
  }
  return btoa(binary);
}

export async function fetchHealth(): Promise<HealthInfo> {
  if (isDesktopRuntime()) {
    return desktopApp().Health();
  }
  return apiFetch<HealthInfo>('/api/health');
}

export async function fetchRules(): Promise<RuleInfo[]> {
  if (isDesktopRuntime()) {
    return (await desktopApp().Rules()) ?? [];
  }
  const data = await apiFetch<{ rules: RuleInfo[] }>('/api/rules');
  return data.rules ?? [];
}

export async function fetchSamples(): Promise<DemoSample[]> {
  if (isDesktopRuntime()) {
    return (await desktopApp().Samples()) ?? [];
  }
  const data = await apiFetch<{ samples: DemoSample[] }>('/api/samples');
  return data.samples ?? [];
}

export async function fetchScans(): Promise<ScanReport[]> {
  if (isDesktopRuntime()) {
    return (await desktopApp().ListScans()) ?? [];
  }
  const data = await apiFetch<{ scans: ScanReport[] }>('/api/scans');
  return data.scans ?? [];
}

export async function fetchScanReport(scanId: string): Promise<ScanReport> {
  if (isDesktopRuntime()) {
    return desktopApp().GetScan(scanId);
  }
  return apiFetch<ScanReport>(`/api/scans/${encodeURIComponent(scanId)}`);
}

export async function browseLocalDirectory(title: string): Promise<string> {
  if (!isDesktopRuntime()) return '';
  return desktopApp().BrowseDirectory(title);
}

export async function startLocalScan(params: {
  path: string;
  sensitivity: Sensitivity;
  includeTests: boolean;
  ignorePatterns: string[];
}): Promise<ScanReport> {
  if (isDesktopRuntime()) {
    return desktopApp().StartLocalScan({
      path: params.path,
      sensitivity: params.sensitivity,
      include_tests: params.includeTests,
      ignore_patterns: params.ignorePatterns,
    });
  }
  return apiFetch<ScanReport>('/api/scans/local', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      path: params.path,
      sensitivity: params.sensitivity,
      include_tests: params.includeTests,
      ignore_patterns: params.ignorePatterns,
    }),
  });
}

export async function startGitHistoryScan(params: {
  path: string;
  sensitivity: Sensitivity;
  includeTests: boolean;
  allBranches: boolean;
  maxCommits: number;
  ignorePatterns: string[];
}): Promise<ScanReport> {
  if (isDesktopRuntime()) {
    return desktopApp().StartGitHistoryScan({
      path: params.path,
      sensitivity: params.sensitivity,
      include_tests: params.includeTests,
      all_branches: params.allBranches,
      max_commits: params.maxCommits,
      ignore_patterns: params.ignorePatterns,
    });
  }
  return apiFetch<ScanReport>('/api/scans/git-history', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      path: params.path,
      sensitivity: params.sensitivity,
      include_tests: params.includeTests,
      all_branches: params.allBranches,
      max_commits: params.maxCommits,
      ignore_patterns: params.ignorePatterns,
    }),
  });
}

export async function startUploadScan(params: {
  files: File[];
  sensitivity: Sensitivity;
  includeTests: boolean;
  ignorePatterns: string[];
}): Promise<ScanReport> {
  if (isDesktopRuntime()) {
    const encoded = await Promise.all(
      params.files.map(async (file) => ({
        name: (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name,
        content_base64: await fileToBase64(file),
      }))
    );
    return desktopApp().StartUploadScan({
      files: encoded,
      sensitivity: params.sensitivity,
      include_tests: params.includeTests,
      ignore_patterns: params.ignorePatterns,
    });
  }

  const form = new FormData();
  for (const file of params.files) {
    const uploadName =
      (file as File & { webkitRelativePath?: string }).webkitRelativePath || file.name;
    form.append('files', file, uploadName);
  }
  form.append('sensitivity', params.sensitivity);
  form.append('include_tests', String(params.includeTests));
  if (params.ignorePatterns.length > 0) {
    form.append('ignore_patterns', params.ignorePatterns.join('\n'));
  }

  return apiFetch<ScanReport>('/api/scans/upload', {
    method: 'POST',
    body: form,
  });
}

export async function runSnippetScan(params: {
  filename: string;
  content: string;
  sensitivity: Sensitivity;
  includeTests: boolean;
}): Promise<ScanReport> {
  if (isDesktopRuntime()) {
    return desktopApp().ScanSnippet({
      filename: params.filename,
      content: params.content,
      sensitivity: params.sensitivity,
      include_tests: params.includeTests,
    });
  }
  return apiFetch<ScanReport>('/api/scans/snippet', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      filename: params.filename,
      content: params.content,
      sensitivity: params.sensitivity,
      include_tests: params.includeTests,
    }),
  });
}

export async function cancelOrDeleteScan(scanId: string): Promise<{ id: string; action: string }> {
  if (isDesktopRuntime()) {
    return desktopApp().CancelOrDeleteScan(scanId);
  }
  return apiFetch<{ id: string; action: string }>(`/api/scans/${encodeURIComponent(scanId)}`, {
    method: 'DELETE',
  });
}

export async function clearScanHistory(): Promise<{ removed: number }> {
  if (isDesktopRuntime()) {
    return desktopApp().ClearHistory();
  }
  return apiFetch<{ removed: number }>('/api/scans', {
    method: 'DELETE',
  });
}

export async function downloadScanExport(
  scanId: string,
  format: 'json' | 'sarif' | 'csv'
): Promise<string | null> {
  if (isDesktopRuntime()) {
    const savedPath = await desktopApp().ExportScanNative(scanId, format);
    return savedPath || null;
  }

  const headers = new Headers();
  headers.set(TOKEN_HEADER, getSessionToken());

  const res = await fetch(
    `/api/scans/${encodeURIComponent(scanId)}/export?format=${format}`,
    { headers, credentials: 'same-origin' }
  );
  if (!res.ok) {
    throw new Error(`Export failed (${res.status})`);
  }
  const blob = await res.blob();
  const blobUrl = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = blobUrl;
  a.download = `auditcode-${scanId}.${format}`;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(blobUrl);
  return `auditcode-${scanId}.${format}`;
}

/**
 * Streams real-time scan progress:
 * - In Desktop mode (Wails v2): subscribes to native IPC events (`scan:progress`) + immediate completion check.
 * - In Browser mode: streams SSE via fetch() + ReadableStream with X-AuditCode-Token header.
 */
export function streamScanEvents(
  scanId: string,
  onEvent: (ev: ProgressEvent) => void,
  onDone: () => void,
  onError: (err: Error) => void
): () => void {
  if (isDesktopRuntime() && window.runtime?.EventsOn) {
    let finished = false;
    const stop = window.runtime.EventsOn('scan:progress', (raw: unknown) => {
      const ev = raw as ProgressEvent;
      if (!ev || ev.scan_id !== scanId) return;
      onEvent(ev);
      if (
        ev.status === 'completed' ||
        ev.status === 'cancelled' ||
        ev.status === 'failed'
      ) {
        if (!finished) {
          finished = true;
          stop();
          onDone();
        }
      }
    });

    // Guard against ultra-fast scans completing before listener registration.
    void fetchScanReport(scanId)
      .then((rep) => {
        if (
          !finished &&
          rep &&
          rep.status !== 'running' &&
          rep.status !== 'queued'
        ) {
          finished = true;
          stop();
          onEvent({
            scan_id: rep.id,
            status: rep.status,
            files_scanned: rep.summary?.files_scanned ?? 0,
            files_skipped: rep.summary?.files_skipped ?? 0,
            commits_scanned: rep.summary?.commits_scanned ?? 0,
            findings_count: rep.summary?.total_findings ?? 0,
            error: rep.error,
            timestamp: new Date().toISOString(),
          });
          onDone();
        }
      })
      .catch(() => {
        // handled by event listener
      });

    return () => {
      finished = true;
      stop();
    };
  }

  const controller = new AbortController();

  (async () => {
    try {
      const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}/events`, {
        method: 'GET',
        headers: {
          [TOKEN_HEADER]: getSessionToken(),
          Accept: 'text/event-stream',
        },
        signal: controller.signal,
        credentials: 'same-origin',
      });

      if (!res.ok || !res.body) {
        throw new Error(`SSE stream failed (${res.status})`);
      }

      const reader = res.body.getReader();
      const decoder = new TextDecoder();
      let buffer = '';

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });

        const chunks = buffer.split('\n\n');
        buffer = chunks.pop() ?? '';

        for (const chunk of chunks) {
          const lines = chunk.split('\n');
          for (const line of lines) {
            if (line.startsWith('data:')) {
              const raw = line.slice(5).trim();
              if (!raw) continue;
              try {
                const ev = JSON.parse(raw) as ProgressEvent;
                onEvent(ev);
              } catch {
                // ignore malformed tick
              }
            }
          }
        }
      }

      onDone();
    } catch (err) {
      if (controller.signal.aborted) return;
      onError(err instanceof Error ? err : new Error(String(err)));
    }
  })();

  return () => controller.abort();
}
