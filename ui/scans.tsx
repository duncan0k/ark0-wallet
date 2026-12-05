import { useEffect, useRef, useState } from 'preact/hooks';
import { codeOf, core, type Overview, type V2View } from './api';
import { Button, Notice, Spinner, useToast } from './components';
import { group } from './format';
import { errorText, fill, locale, m } from './i18n';

export type ScanKind = 'v2' | 'pq2';

interface ScanJob {
  wider: boolean;
  failures: number;
  retryAt: number;
  error: string | null;
}

interface ActiveScan { kind: ScanKind; started: number }

export interface ScanQueue {
  active: ActiveScan | null;
  jobs: Partial<Record<ScanKind, ScanJob>>;
  enqueue: (kind: ScanKind, wider: boolean) => void;
}

const SCANS: ScanKind[] = ['v2', 'pq2'];
const RETRY_MS = 30_000;
const MAX_RETRY_MS = 600_000;
// A command from the previous unlocked screen can still be returning after a lock.
let inFlight: Promise<unknown> | null = null;

function needsScan(data: Overview | null, kind: ScanKind): boolean {
  return !data?.problem && data?.[kind]?.blocked === 'scan_needed';
}

export function useAddressScans(data: Overview | null, refresh: () => Promise<Overview | null>): ScanQueue {
  const [active, setActive] = useState<ActiveScan | null>(null);
  const [jobs, setJobs] = useState<ScanQueue['jobs']>({});
  const [tick, wake] = useState(0);
  const running = useRef(false);
  const mounted = useRef(true);
  const toast = useToast();
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);

  const enqueue = (kind: ScanKind, wider: boolean) => {
    setJobs((previous) => ({
      ...previous,
      [kind]: { wider: wider || !!previous[kind]?.wider, failures: previous[kind]?.failures ?? 0, retryAt: 0, error: null },
    }));
  };

  useEffect(() => {
    if (!data || data.problem || running.current) return;
    if (inFlight) {
      let waiting = true;
      void inFlight.then(() => {
        if (waiting) wake((n) => n + 1);
      });
      return () => { waiting = false; };
    }
    const now = Date.now();
    const ready = (kind: ScanKind) => {
      const job = jobs[kind];
      return job?.retryAt === 0 || needsScan(data, kind);
    };
    const kind = SCANS.find((candidate) => ready(candidate) && (jobs[candidate]?.retryAt ?? 0) <= now);
    if (!kind) {
      const next = Math.min(...SCANS.filter(ready).map((candidate) => jobs[candidate]?.retryAt ?? Infinity));
      if (next === Infinity) return;
      const timer = window.setTimeout(() => wake((n) => n + 1), next - now);
      return () => window.clearTimeout(timer);
    }

    const job = jobs[kind];
    const wider = job?.wider ?? false;
    running.current = true;
    setActive({ kind, started: now });
    void (async () => {
      let error: string | null = null;
      const command = kind === 'v2' ? core.v2Scan(wider) : core.pq2Scan(wider);
      inFlight = command.then(() => undefined, () => undefined);
      try {
        const result = await command;
        if (mounted.current) toast(fill(m().scan.found, { n: result.found }), 'good');
      } catch (err) {
        error = codeOf(err);
      } finally {
        inFlight = null;
      }
      if (!mounted.current) return;
      const finished = Date.now();
      const latest = await refresh();
      if (!mounted.current) return;
      const needsRetry = needsScan(latest ?? data, kind);
      const failures = (job?.failures ?? 0) + 1;
      const retryAt = finished + Math.min(MAX_RETRY_MS, RETRY_MS * 2 ** (failures - 1));
      setJobs((previous) => {
        if (previous[kind] !== job && previous[kind]?.retryAt === 0) return previous;
        return {
          ...previous,
          [kind]: error || needsRetry ? { wider: error ? wider : false, error, failures, retryAt } : undefined,
        };
      });
      running.current = false;
      setActive(null);
    })();
  }, [data, active, jobs, refresh, tick]);

  return { active, jobs, enqueue };
}

export function ScanStatus({ queue, kind, needed, v2 }: { queue: ScanQueue; kind: ScanKind; needed: boolean; v2?: V2View }) {
  const [now, setNow] = useState(Date.now);
  const active = queue.active?.kind === kind ? queue.active : null;
  const job = queue.jobs[kind];
  const s = m().scan;
  useEffect(() => {
    if (!active) return;
    setNow(Date.now());
    const timer = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(timer);
  }, [active]);
  const seconds = active ? Math.max(0, Math.floor((now - active.started) / 1000)) : 0;
  const elapsed = `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}`;
  const waiting = !active && (job?.retryAt === 0 || (!!queue.active && needed && (!job || job.retryAt <= Date.now())));
  if (!active && !waiting && !needed && !job?.error) return null;

  return (
    <div data-scan={kind} class="stack">
      <h4>{s.title}</h4>
      {active && <>
        <p role="status" data-scan-state="running" class="inline-icon"><Spinner />{fill(kind === 'v2' ? s.running : s.runningPq2, { elapsed })}</p>
        {v2 && Object.entries(v2.templates).filter(([name]) => name !== 'e2-pq2' || v2.e2pq2).map(([template, progress]) => {
          if (!progress) return null;
          const [r, c] = progress.scanned.map((end) => end > 0 ? group(end - 1) : '-');
          const height = Math.min(...progress.scanned_height);
          return <p key={template} data-scan-template={template}>{fill(s.progress, { template, r, c, h: height === 0 ? '-' : group(height) })}</p>;
        })}
        <p class="muted small">{s.slow}</p>
      </>}
      {waiting && <p role="status" data-scan-state="queued">{s.queued}</p>}
      {!active && !!job?.retryAt && (job.error || needed) ? (
        <div data-scan-retry={job.retryAt}>
          <Notice tone="warn">{needed ? fill(s.failed, {
            reason: errorText(job.error ?? (kind === 'v2' ? 'v2_scan_needed' : 'pq2_scan_needed')),
            time: new Date(job.retryAt).toLocaleTimeString(locale(), { hour: 'numeric', minute: '2-digit' }),
          }) : errorText(job.error ?? 'internal')}</Notice>
          <Button id={`retry-scan-${kind}`} size="sm" onClick={() => queue.enqueue(kind, job.wider)}>{s.retryNow}</Button>
        </div>
      ) : null}
    </div>
  );
}

