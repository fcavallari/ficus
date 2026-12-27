import { loadCapture, type WorkerIn, type WorkerOut } from './load';

const post = (m: WorkerOut) => self.postMessage(m);

self.onmessage = async (e: MessageEvent<WorkerIn>) => {
  try {
    const { file, previous } = e.data;
    const capture = await loadCapture(file, (bytes, total) => post({ type: 'progress', bytes, total }), previous);
    post({ type: 'done', capture });
  } catch (err) {
    post({ type: 'error', message: err instanceof Error ? err.message : String(err) });
  }
};
