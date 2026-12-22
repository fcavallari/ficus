import { parseLine } from '../src/model/parse';
import type { NormEvent, TokenKey } from '../src/model/types';

export const READY_PROGRAM = '/usr/bin/true';
export const READY_ARGUMENT = 'FICUS_READY';

interface ObservationOptions {
  rootPath: string;
  rootArgs: string[];
  uid: number;
  markerPath: string;
}

export type ObservationEvent =
  | { kind: 'ready'; seq: number }
  | { kind: 'root'; seq: number; token: TokenKey }
  | { kind: 'unattributed'; seq: number }
  | { kind: 'alert'; rule: 'observed-marker-create'; seq: number; time: string; token: TokenKey;
      program: string | null; path: string };

function execMatches(event: NormEvent, path: string, args: string[]): boolean {
  return event.kind === 'exec' && event.target?.path === path
    && event.args?.length === args.length && args.every((arg, index) => event.args?.[index] === arg);
}

/** Only observed fork/exec edges establish membership. A PID, PPID, or responsible process alone does not. */
export class LiveObservation {
  readonly coverage = { badLines: 0, missingSequence: 0, sequenceGaps: 0, outOfOrder: 0 };
  private active = new Set<TokenKey>();
  private lastSeq: number | undefined;
  private challenge: string | undefined;
  private readySeq: number | undefined;
  private authorized = false;
  root: TokenKey | undefined;
  unattributed = 0;
  alerts = 0;

  constructor(private readonly options: ObservationOptions) {}

  expectReadiness(challenge: string): void {
    this.challenge = challenge;
    this.readySeq = undefined;
  }

  get ready(): boolean { return this.readySeq !== undefined; }

  authorize(): void {
    if (!this.ready || this.authorized) throw new Error('Observation has no current readiness proof or was already authorized');
    this.authorized = true;
  }

  addLine(line: string): ObservationEvent | undefined {
    const event = parseLine(line);
    if (event === null) return;
    if (event === 'bad') {
      this.coverage.badLines++;
      return;
    }
    if (event.seqMissing || !Number.isSafeInteger(event.seq) || event.seq < 0) {
      this.coverage.missingSequence++;
      return;
    }
    if (this.lastSeq !== undefined) {
      if (event.seq === this.lastSeq) return;
      if (event.seq < this.lastSeq) {
        this.coverage.outOfOrder++;
        return;
      }
      this.coverage.sequenceGaps += event.seq - this.lastSeq - 1;
    }
    this.lastSeq = event.seq;

    if (this.challenge !== undefined && execMatches(event, READY_PROGRAM, [READY_PROGRAM, READY_ARGUMENT, this.challenge])) {
      this.readySeq = event.seq;
      this.challenge = undefined;
      return { kind: 'ready', seq: event.seq };
    }

    const { rootPath, rootArgs, uid, markerPath } = this.options;
    if (this.authorized && this.root === undefined && execMatches(event, rootPath, rootArgs)
      && event.target?.pid === event.proc.pid && event.target.ids?.ruid === uid && event.target.ids.euid === uid) {
      this.root = event.target.token;
      this.active.add(this.root);
      return { kind: 'root', seq: event.seq, token: this.root };
    }

    const inTree = this.active.has(event.proc.token);
    if (inTree && event.kind === 'fork' && event.child) this.active.add(event.child.token);
    if (inTree && event.kind === 'exec' && event.target?.pid === event.proc.pid) {
      this.active.delete(event.proc.token);
      this.active.add(event.target.token);
    }
    if (event.kind === 'exit') this.active.delete(event.proc.token);
    if (this.root === undefined || event.kind !== 'create' || event.path !== markerPath) return;
    if (!inTree) {
      this.unattributed++;
      return { kind: 'unattributed', seq: event.seq };
    }
    this.alerts++;
    return {
      kind: 'alert', rule: 'observed-marker-create', seq: event.seq, time: event.time, token: event.proc.token,
      program: event.proc.path, path: markerPath,
    };
  }
}
