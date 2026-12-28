import { ModelBuilder } from '../model/builder';
import type { CaptureModel } from '../model/types';
import { analyze, type Analysis } from '../rules/engine';
import { fingerprint, Fnv64 } from './fingerprint';
import { streamLines } from './lines';
import { detectLayout, streamObjects } from './records';

export interface LoadedCapture {
  fingerprint: string;
  fileName: string;
  size: number;
  /** Hash of the raw file bytes, including an unfinished last record, for verifying a later reload. */
  contentHash?: string;
  model: CaptureModel;
  analysis: Analysis;
  /** Old launch-item keys on a verified reload. A missing record maps to null. */
  reload?: { launchItemKeys: Map<string, string | null> };
}

export type ProgressFn = (bytes: number, total: number) => void;
export type ReloadIdentity = Pick<LoadedCapture, 'fingerprint' | 'size' | 'contentHash'>;

export async function loadCapture(blob: Blob, onProgress?: ProgressFn, previous?: ReloadIdentity): Promise<LoadedCapture> {
  const layout = await detectLayout(blob);
  const builder = new ModelBuilder();
  const hash = new Fnv64();
  const previousHash = typeof previous?.contentHash === 'string' && /^[0-9a-f]{16}$/.test(previous.contentHash)
    ? previous.contentHash : undefined;
  let bytesRead = 0;
  let matchesPrevious = false;
  const onBytes = (bytes: Uint8Array) => {
    const prefixEnd = previous ? previous.size - bytesRead : 0;
    if (previousHash && prefixEnd > 0 && prefixEnd <= bytes.length) {
      hash.add(bytes.subarray(0, prefixEnd));
      matchesPrevious = hash.hex() === previousHash;
      hash.add(bytes.subarray(prefixEnd));
    } else {
      hash.add(bytes);
    }
    bytesRead += bytes.length;
  };
  const stream = layout === 'objects' ? streamObjects : streamLines;
  await stream(blob, line => builder.addLine(line), onProgress, undefined, onBytes);
  const model = builder.finish();
  if (layout === 'objects') model.stats.layout = 'objects';
  if (model.stats.events === 0) throw new Error('No eslogger or Mac Monitor events found in this file');
  const identity = matchesPrevious && previous
    ? previous.fingerprint
    : await fingerprint(blob, model.stats.firstSeq, model.stats.firstTime, layout);
  if (previousHash && previous && !matchesPrevious && identity === previous.fingerprint) {
    throw new Error('Reload could not verify this capture. The file was shortened or its earlier contents changed.');
  }
  let reload: LoadedCapture['reload'];
  if (matchesPrevious && previous) {
    const launchItemKeys = new Map<string, string | null>();
    // Mac Monitor's launch-item IDs use sorted event positions, which can shift when an earlier event arrives late.
    if (previous.size < blob.size && model.stats.seqGaps === undefined && builder.persistenceRecordIds.size > 0) {
      const prefix = blob.slice(0, previous.size);
      const prefixStream = await detectLayout(prefix) === 'objects' ? streamObjects : streamLines;
      const prefixBuilder = new ModelBuilder();
      await prefixStream(prefix, record => prefixBuilder.addLine(record));
      prefixBuilder.finish();
      for (const [recordIndex, oldId] of prefixBuilder.persistenceRecordIds) {
        const newId = builder.persistenceRecordIds.get(recordIndex);
        if (oldId !== newId) launchItemKeys.set(`i:${oldId}`, newId === undefined ? null : `i:${newId}`);
      }
    }
    reload = { launchItemKeys };
  }
  return {
    fingerprint: identity,
    fileName: (blob as File).name ?? '',
    size: blob.size,
    contentHash: hash.hex(),
    model,
    analysis: analyze(model),
    ...(reload ? { reload } : {}),
  };
}

export interface WorkerIn { file: File; previous?: ReloadIdentity }

export type WorkerOut =
  | { type: 'progress'; bytes: number; total: number }
  | { type: 'done'; capture: LoadedCapture }
  | { type: 'error'; message: string };
