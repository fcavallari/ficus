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
/** An explicit Reload target, or the saved captures a manually added file may match. */
export type CaptureBaseline = ReloadIdentity | { candidates: readonly ReloadIdentity[] };

const hasContentHash = (capture: ReloadIdentity): boolean =>
  typeof capture.contentHash === 'string' && /^[0-9a-f]{16}$/.test(capture.contentHash);

export async function loadCapture(blob: Blob, onProgress?: ProgressFn, baseline?: CaptureBaseline): Promise<LoadedCapture> {
  const layout = await detectLayout(blob);
  const builder = new ModelBuilder();
  const hash = new Fnv64();
  const requested = baseline && !('candidates' in baseline) ? baseline : undefined;
  const candidates = baseline && 'candidates' in baseline ? baseline.candidates : [];
  // Record the candidate prefix hashes in the same pass that reads the events.
  const prefixSizes = [...new Set((requested ? [requested] : candidates)
    .filter(c => hasContentHash(c) && Number.isSafeInteger(c.size) && c.size > 0 && c.size <= blob.size)
    .map(c => c.size))].sort((a, b) => a - b);
  const prefixHashes = new Map<number, string>();
  let nextPrefix = 0;
  let bytesRead = 0;
  const onBytes = (bytes: Uint8Array) => {
    const end = bytesRead + bytes.length;
    let start = 0;
    while (nextPrefix < prefixSizes.length && prefixSizes[nextPrefix]! <= end) {
      const size = prefixSizes[nextPrefix++]!;
      const offset = size - bytesRead;
      hash.add(bytes.subarray(start, offset));
      prefixHashes.set(size, hash.hex());
      start = offset;
    }
    hash.add(bytes.subarray(start));
    bytesRead = end;
  };
  const stream = layout === 'objects' ? streamObjects : streamLines;
  await stream(blob, line => builder.addLine(line), onProgress, undefined, onBytes);
  const model = builder.finish();
  if (layout === 'objects') model.stats.layout = 'objects';
  if (model.stats.events === 0) throw new Error('No eslogger or Mac Monitor events found in this file');
  const matchesPrefix = (capture: ReloadIdentity) => hasContentHash(capture) && prefixHashes.get(capture.size) === capture.contentHash;
  const ordinary = requested && matchesPrefix(requested)
    ? requested.fingerprint
    : await fingerprint(blob, model.stats.firstSeq, model.stats.firstTime, layout);
  // An exact copy can use a key retained by an earlier Reload even when its ordinary fingerprint has changed.
  const exact = candidates.filter(c => c.size === blob.size && matchesPrefix(c));
  let previous = requested ?? (exact.length === 1 ? exact[0] : candidates.find(c => c.fingerprint === ordinary));
  if (!previous && exact.length === 0) {
    // Short captures and reordered Mac Monitor events can change the ordinary fingerprint after growth.
    const prefixes = candidates.filter(matchesPrefix);
    if (prefixes.length === 1) previous = prefixes[0];
  }
  const verified = previous && matchesPrefix(previous) ? previous : undefined;
  if (previous && hasContentHash(previous) && !verified && ordinary === previous.fingerprint) {
    throw new Error('Could not verify this capture. The file was shortened or its earlier contents changed.');
  }
  let reload: LoadedCapture['reload'];
  if (verified) {
    const launchItemKeys = new Map<string, string | null>();
    // Late Mac Monitor events can shift sorted positions. A repeated sequence can also move the old key to a new record.
    const keysCanShift = model.stats.seqGaps === undefined || model.persistence.some(item => item.id !== `btm:${item.seq}`);
    if (verified.size < blob.size && keysCanShift && builder.persistenceRecordIds.size > 0) {
      const prefix = blob.slice(0, verified.size);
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
    fingerprint: verified?.fingerprint ?? ordinary,
    fileName: (blob as File).name ?? '',
    size: blob.size,
    contentHash: hash.hex(),
    model,
    analysis: analyze(model),
    ...(reload ? { reload } : {}),
  };
}

export interface WorkerIn { file: File; previous?: CaptureBaseline }

export type WorkerOut =
  | { type: 'progress'; bytes: number; total: number }
  | { type: 'done'; capture: LoadedCapture }
  | { type: 'error'; message: string };
