import { describe, expect, test } from 'vitest';
import { LiveObservation, READY_ARGUMENT, READY_PROGRAM } from '../lab/live-observation';

const UID = 4294967294;
const ROOT = '/bin/sh';
const ROOT_ARGS = [ROOT, '-c', 'fixed fixture', 'root-nonce'];
const PATH = '/private/tmp/fixture-marker';
const proc = (pid: number, pidversion: number, path = ROOT, uid = UID) => ({
  audit_token: { pid, pidversion, ruid: uid, euid: uid, rgid: uid, egid: uid },
  executable: { path },
});
const event = (seq: number | undefined, sender: ReturnType<typeof proc>, body: object) => JSON.stringify({
  global_seq_num: seq, time: '2026-12-21T12:00:00Z', process: sender, event: body,
});
const exec = (seq: number, from: ReturnType<typeof proc>, to: ReturnType<typeof proc>, args: string[]) =>
  event(seq, from, { exec: { target: to, args } });
const ready = (seq: number, nonce: string) =>
  exec(seq, proc(2, 1), proc(2, seq + 1, READY_PROGRAM), [READY_PROGRAM, READY_ARGUMENT, nonce]);
const create = (seq: number, sender: ReturnType<typeof proc>) =>
  event(seq, sender, { create: { destination: { existing_file: { path: PATH } } } });

const newObservation = () => new LiveObservation({ rootPath: ROOT, rootArgs: ROOT_ARGS, uid: UID, markerPath: PATH });

function start() {
  const observation = newObservation();
  observation.expectReadiness('fresh');
  observation.addLine(ready(1, 'fresh'));
  observation.authorize();
  observation.addLine(exec(2, proc(10, 1), proc(10, 2), ROOT_ARGS));
  return observation;
}

describe('live observation ancestry', () => {
  test('readiness requires the exact fresh executable and argument vector before root may be armed', () => {
    const observation = newObservation();
    observation.expectReadiness('old');
    expect(observation.addLine(ready(1, 'old'))?.kind).toBe('ready');
    observation.expectReadiness('fresh');
    expect(observation.addLine(ready(2, 'old'))).toBeUndefined();
    expect(observation.addLine(exec(3, proc(23, 1), proc(23, 2), [READY_PROGRAM, READY_ARGUMENT, 'fresh']))).toBeUndefined();
    expect(observation.addLine(exec(4, proc(23, 1), proc(23, 2, READY_PROGRAM),
      [READY_PROGRAM, READY_ARGUMENT, 'fresh', 'extra']))).toBeUndefined();
    expect(() => observation.authorize()).toThrow(/readiness/);
    expect(observation.addLine(exec(5, proc(10, 1), proc(10, 2), ROOT_ARGS))).toBeUndefined();
    expect(observation.addLine(ready(6, 'fresh'))?.kind).toBe('ready');
    observation.authorize();
    expect(observation.addLine(exec(7, proc(10, 1), proc(10, 2, ROOT, 0), ROOT_ARGS))).toBeUndefined();
    expect(observation.addLine(exec(8, proc(10, 1), proc(11, 2), ROOT_ARGS))).toBeUndefined();
    expect(observation.addLine(exec(9, proc(10, 1), proc(10, 2), ROOT_ARGS))?.kind).toBe('root');
  });

  test('identical creation outside the observed tree produces only unattributed evidence', () => {
    const observation = start();
    const child = proc(11, 1);
    const image = proc(11, 2, '/usr/bin/touch');
    const unrelated = { ...proc(22, 1), ppid: 10, responsible_audit_token: proc(10, 2).audit_token };
    expect(observation.addLine(create(3, unrelated))?.kind).toBe('unattributed');
    observation.addLine(event(4, proc(10, 2), { fork: { child } }));
    observation.addLine(exec(5, child, image, ['/usr/bin/touch', PATH]));
    expect(observation.addLine(create(6, image))).toMatchObject({ kind: 'alert', seq: 6, token: '11:2', path: PATH });
    expect(observation.addLine(create(6, image))).toBeUndefined();
    expect(observation.alerts).toBe(1);
  });

  test('keeps an observed descendant after parent exit and refuses reused or retired tokens', () => {
    const observation = start();
    observation.addLine(event(3, proc(10, 2), { fork: { child: proc(11, 1) } }));
    observation.addLine(event(4, proc(10, 2), { exit: {} }));
    expect(observation.addLine(create(5, proc(10, 3)))?.kind).toBe('unattributed');
    observation.addLine(exec(6, proc(11, 1), proc(11, 2), ['/bin/sh']));
    expect(observation.addLine(create(7, proc(11, 1)))?.kind).toBe('unattributed');
    expect(observation.addLine(create(8, proc(11, 2)))?.kind).toBe('alert');
    observation.addLine(event(9, proc(11, 2), { exit: {} }));
    expect(observation.addLine(create(10, proc(11, 3)))?.kind).toBe('unattributed');
  });

  test('records malformed JSON, sequence gaps and out-of-order events, including ignored close records', () => {
    const observation = start();
    observation.addLine(event(3, proc(10, 2), { close: { modified: false } }));
    observation.addLine(create(4, proc(10, 2)));
    expect(observation.coverage.sequenceGaps).toBe(0);
    expect(observation.addLine('{"process":')).toBeUndefined();
    expect(observation.addLine(event(undefined, proc(10, 2), { create: {} }))).toBeUndefined();
    observation.addLine(event(6, proc(10, 2), { close: { modified: false } }));
    expect(observation.addLine(create(5, proc(10, 2)))).toBeUndefined();
    expect(observation.coverage).toEqual({ badLines: 1, missingSequence: 1, sequenceGaps: 1, outOfOrder: 1 });
  });
});
