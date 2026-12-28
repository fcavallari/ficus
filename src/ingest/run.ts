import LoadWorker from './worker?worker&inline';
import type { CaptureBaseline, LoadedCapture, ProgressFn, WorkerIn, WorkerOut } from './load';

// Kept apart from load.ts: the worker imports load.ts, so load.ts must not import the worker.
/**
 * Load a dropped file in a Web Worker (inline blob worker, so it also works from file://). Aborting `signal` stops the
 * worker where it is and rejects with an AbortError, so a load nobody waits for any more does not run to the end.
 */
export function runLoad(file: File, onProgress: ProgressFn, signal?: AbortSignal, previous?: CaptureBaseline): Promise<LoadedCapture> {
  return new Promise((resolve, reject) => {
    const cancelled = () => new DOMException(`Loading ${file.name} was cancelled`, 'AbortError');
    if (signal?.aborted) { reject(cancelled()); return; }
    const w = new LoadWorker();
    const onAbort = () => { w.terminate(); reject(cancelled()); };
    signal?.addEventListener('abort', onAbort, { once: true });
    const finish = () => { signal?.removeEventListener('abort', onAbort); w.terminate(); };
    w.onmessage = (e: MessageEvent<WorkerOut>) => {
      const m = e.data;
      if (m.type === 'progress') onProgress(m.bytes, m.total);
      else if (m.type === 'done') { finish(); resolve(m.capture); }
      else { finish(); reject(new Error(m.message)); }
    };
    w.onerror = (e) => { finish(); reject(new Error(e.message || 'Worker failed')); };
    w.onmessageerror = () => { finish(); reject(new Error('Worker reply could not be read')); };
    w.postMessage({ file, previous } satisfies WorkerIn);
  });
}
