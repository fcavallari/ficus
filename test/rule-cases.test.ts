import { describe, expect, test } from 'vitest';
import { analyze, type Finding } from '../src/rules/engine';
import { MITRE_NAMES } from '../src/rules/mitre';
import { RULES } from '../src/rules/rules';
import { hasRealCaptures, REAL_FIXTURES, type FixtureName } from './fixtures';
import { queued } from './helpers';
import { realTest } from './real';
import { apple, capture, img, op, persistenceItem, proc } from './synth';

const FIXTURES: FixtureName[] = ['synthetic-lab.jsonl', ...(hasRealCaptures ? REAL_FIXTURES : [])];

/** Every finding of an analysis: queued and context-only. */
function allFindings(a: ReturnType<typeof analyze>): Finding[] {
  return [...a.queue.flatMap(q => q.findings), ...[...a.contextOnly.values()].flat()];
}

describe('MITRE names', () => {
  test('every MITRE ID a rule can cite has a name; only trait rules cite none', () => {
    for (const r of RULES) {
      if (r.trait) expect(r.mitre, r.id).toEqual([]);
      else expect(r.mitre.length, r.id).toBeGreaterThan(0);
      for (const id of r.mitre) expect(MITRE_NAMES[id], `${r.id} ${id}`).toBeTruthy();
    }
  });
  test('findings on the fixtures cite only IDs their rule declares', () => {
    for (const f of FIXTURES) {
      for (const fd of allFindings(queued(f).a)) {
        const rule = RULES.find(r => r.id === fd.ruleId)!;
        for (const id of fd.mitre) expect(rule.mitre, `${f} ${fd.ruleId}`).toContain(id);
      }
    }
  });
});

describe('MITRE fit', () => {
  const mitreOf = (id: string) => RULES.find(r => r.id === id)!.mitre;
  test('orphaned is Break Process Trees', () => expect(mitreOf('orphaned')).toEqual(['T1036.009']));
  test('unsigned and adhoc are traits with no technique, and say so', () => {
    for (const id of ['unsigned', 'adhoc']) {
      const r = RULES.find(x => x.id === id)!;
      expect(r.trait).toBe(true);
      expect(r.mitre).toEqual([]);
      expect(r.explanation).toMatch(/not a technique by itself/);
    }
    const f = analyze(capture([proc('100:1', [img({ path: '/opt/x/tool', signingId: null })])])).queue[0]!.findings.find(x => x.ruleId === 'unsigned')!;
    expect(f.trait).toBe(true);
    expect(f.mitre).toEqual([]);
  });
  test('dscl -authonly is GUI Input Capture only', () => {
    const r = RULES.find(x => x.id === 'dscl-authonly')!;
    expect(r.mitre).toEqual(['T1056.002']);
    expect(r.explanation).toMatch(/verif\w+ a password the attacker just phished/);
  });
});

describe('persistence chip and title follow the item type', () => {
  const finding = (o: Parameters<typeof persistenceItem>[0]) =>
    analyze(capture([], [persistenceItem({ executablePath: '/Applications/X.app/Contents/MacOS/X', ...o })])).queue[0]!.findings[0]!;
  test('agent', () => {
    const f = finding({ itemType: 3, plistPath: '/Library/LaunchAgents/x.plist' });
    expect(f.mitre).toEqual(['T1543.001']);
    expect(f.title).toBe('Launch agent registered');
  });
  test('daemon', () => {
    const f = finding({ itemType: 4, plistPath: '/Library/LaunchDaemons/x.plist' });
    expect(f.mitre).toEqual(['T1543.004']);
    expect(f.title).toBe('Launch daemon registered');
  });
  test('login item and app are Login Items', () => {
    for (const t of [0, 1, 2]) expect(finding({ itemType: t, appPath: '/Applications/X.app/' }).mitre).toEqual(['T1547.015']);
    expect(finding({ itemType: 2 }).title).toBe('Login item registered');
  });
  test('unknown type falls back to the plist directory', () => {
    expect(finding({ plistPath: '/Users/u/Library/LaunchAgents/x.plist' }).mitre).toEqual(['T1543.001']);
    expect(finding({ plistPath: '/Library/LaunchDaemons/x.plist' }).mitre).toEqual(['T1543.004']);
  });
  realTest('es-lab studyguide is a launch agent', () => {
    const f = queued('es-lab.jsonl').items.find(x => x.p?.pid === 41865)!.item.findings.find(x => x.ruleId === 'persistence-item')!;
    expect(f.mitre).toEqual(['T1543.001']);
    expect(f.title).toBe('Launch agent registered');
  });
  test('a plist written into LaunchDaemons cites the daemon technique only', () => {
    const p = proc('100:1', [apple('/bin/cp', ['cp', 'a', '/Library/LaunchDaemons/x.plist'])]);
    p.fileOps.push({ kind: 'create', path: '/Library/LaunchDaemons/x.plist', time: 't', seq: 2 });
    const f = analyze(capture([p])).queue[0]!.findings.find(x => x.ruleId === 'persistence-plist')!;
    expect(f.mitre).toEqual(['T1543.004']);
    expect(f.title).toBe('Launch daemon plist written');
  });
});

describe('persistence findings attach to app, then instigator, then plist creator', () => {
  const smd = proc('558:1', [apple('/usr/libexec/smd', [])]);
  const btmd = proc('750:1', [apple('/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/backgroundtaskmanagementd', [])]);
  const evil = proc('900:1', [img({ path: '/Applications/Evil.app/Contents/MacOS/Evil', signingId: 'evil', teamId: 'ABCDE12345' })]);
  const helper = proc('901:1', [img({ path: '/Applications/Evil.app/Contents/MacOS/Helper', signingId: 'helper', teamId: 'ABCDE12345' })]);
  const cat = proc('902:1', [apple('/bin/cat', ['cat'])]);
  const ghost = proc('903:1', [], { ghost: true });
  const where = (o: Parameters<typeof persistenceItem>[0]) => {
    const a = analyze(capture([smd, btmd, evil, helper, cat, ghost], [persistenceItem({ itemType: 2, appPath: '/Applications/Evil.app/', ...o })]));
    const q = a.queue.find(x => x.findings.some(f => f.ruleId === 'persistence-item'))!;
    return q.procId ?? q.key;
  };
  test('the registering app', () => expect(where({ app: '900:1', instigator: '901:1', creator: '902:1' })).toBe('900:1'));
  test('the instigator when there is no app', () => expect(where({ instigator: '901:1', creator: '902:1' })).toBe('901:1'));
  test('never the system smd or backgroundtaskmanagementd: the plist creator instead', () => {
    expect(where({ instigator: '558:1', creator: '902:1' })).toBe('902:1');
    expect(where({ app: '750:1', instigator: '558:1', creator: '902:1' })).toBe('902:1');
  });
  test('a ghost or pathless app or instigator is skipped', () => expect(where({ app: '903:1', instigator: '903:1', creator: '902:1' })).toBe('902:1'));
  test('standalone when nothing usable is captured', () => expect(where({ instigator: '558:1' })).toBe('i:btm:9'));
  realTest('es-lab: studyguide stays on cat, GoogleUpdater stays standalone (both instigated by smd)', () => {
    const q = queued('es-lab.jsonl');
    expect(q.items.find(x => x.p?.pid === 41865)!.item.findings.map(f => f.ruleId)).toContain('persistence-item');
    expect(q.items.some(x => x.item.key === 'i:btm:7710')).toBe(true);
  });
});

describe('odd-location-exec: build folders, nesting, and explanations from the trigger', () => {
  const adhoc = (path: string) => analyze(capture([proc('100:1', [img({ path, signingId: 'x', csFlags: 0x2 })])]));
  const oddFinding = (a: ReturnType<typeof analyze>) =>
    allFindings(a).find(f => f.ruleId === 'odd-location-exec');
  test('ad-hoc tools in build folders are context-only', () => {
    for (const p of ['/Users/u/proj/.build/debug/tool', '/Users/u/infra/.terraform/providers/x/tf-provider',
      '/Users/u/web/.next/cache/x', '/Users/u/proj/target/.fingerprint/x', '/Users/u/proj/.gradle/x/y']) {
      const a = adhoc(p);
      expect(a.queue, p).toHaveLength(0);
      expect(oddFinding(a)?.severity, p).toBe('low');
    }
  });
  test('a tooling folder under a buried hidden folder stays strong', () =>
    expect(adhoc('/Users/u/Desktop/.hidden/node_modules/x').queue[0]?.severity).toBe('high'));
  test('a tooling folder with no hidden folder is not an odd location', () =>
    expect(oddFinding(adhoc('/Users/u/proj/node_modules/esbuild/bin/esbuild'))).toBeUndefined());
  test('locations compare case-insensitively', () =>
    expect(adhoc('/Users/shared/agent').queue[0]?.severity).toBe('high'));
  test('the explanation names the location', () => {
    const cases: [string, RegExp][] = [
      ['/private/tmp/x', /temporary folder/], ['/var/tmp/x', /temporary folder/],
      ['/Users/u/Downloads/x', /Downloads folder/], ['/Users/Shared/x', /shared folder/],
      ['/Volumes/Installer/x', /disk image or external volume/],
      ['/private/var/folders/ab/T/AppTranslocation/1/d/X.app/Contents/MacOS/X', /translocated/],
      ['/Users/u/Desktop/.hidden/x', /hidden folder/],
    ];
    for (const [p, re] of cases) {
      const f = oddFinding(adhoc(p))!;
      expect(f.explanation, p).toMatch(re);
      expect(f.explanation, p).toMatch(/^Ran a program from/);
    }
    expect(oddFinding(adhoc('/Users/u/.cargo/bin/x'))!.explanation).toMatch(/developer tools/);
  });
  test('a script hit says it was a script', () => {
    const bash = apple('/bin/bash', ['/bin/bash', '/Users/u/Desktop/.hidden/run.command'], { script: '/Users/u/Desktop/.hidden/run.command' });
    const f = oddFinding(analyze(capture([proc('100:1', [bash])])))!;
    expect(f.explanation).toMatch(/^Ran a script from a hidden folder/);
    expect(f.evidence).toMatch(/hidden folder/);
  });
});

describe('persistence-item severity says why', () => {
  const sevOf = (exe: string, images: ReturnType<typeof img>[] = []) => {
    const procs = images.map((i, n) => proc(`${500 + n}:1`, [i]));
    const f = analyze(capture(procs, [persistenceItem({ itemType: 3, plistPath: '/Users/u/Library/LaunchAgents/x.plist', executablePath: exe })]))
      .queue.flatMap(q => q.findings).find(x => x.ruleId === 'persistence-item')!;
    return { severity: f.severity, evidence: f.evidence };
  };
  test('a loose program in the home folder is high, even unseen', () => {
    const r = sevOf('/Users/u/Library/Application Support/com.apple.updates/agent');
    expect(r.severity).toBe('high');
    expect(r.evidence).toMatch(/high: .*home folder/);
  });
  test('ad-hoc counts as unsigned', () => {
    const exe = '/Users/u/Applications/Tool.app/Contents/MacOS/Tool';
    const r = sevOf(exe, [img({ path: exe, signingId: 'tool', csFlags: 0x2 })]);
    expect(r.severity).toBe('high');
    expect(r.evidence).toMatch(/high: the program ran ad-hoc signed in this capture/);
  });
  test('temp, shared, caches and interpreter paths are high, case-insensitively', () => {
    for (const exe of ['/users/shared/agent', '/Users/Shared/agent', '/var/tmp/agent', '/private/var/tmp/agent',
      '/Users/u/Library/Caches/x/agent', '/usr/bin/python', '/usr/bin/python3', '/usr/bin/perl5.30', '/bin/zsh'])
      expect(sevOf(exe).severity, exe).toBe('high');
  });
  test('an app bundle in the home folder whose signature was not seen stays med, and says so', () => {
    const r = sevOf('/Users/u/Library/Application Support/Google/GoogleUpdater/Current/GoogleUpdater.app/Contents/MacOS/GoogleUpdater');
    expect(r.severity).toBe('med');
    expect(r.evidence).toMatch(/med: .*signature was not seen in this capture/);
  });
  test('a team-signed app outside user-writable folders is med', () => {
    const exe = '/Applications/X.app/Contents/MacOS/X';
    const r = sevOf(exe, [img({ path: exe, signingId: 'x', teamId: 'ABCDE12345' })]);
    expect(r.severity).toBe('med');
    expect(r.evidence).toMatch(/med: /);
  });
  realTest('es-lab: studyguide high for its shell, GoogleUpdater med', () => {
    const q = queued('es-lab.jsonl');
    expect(q.items.find(x => x.p?.pid === 41865)!.item.findings.find(f => f.ruleId === 'persistence-item')!.evidence).toMatch(/high: it runs a shell \(sh\)/);
    expect(q.items.find(x => x.item.key === 'i:btm:7710')!.item.severity).toBe('med');
  });
});

describe('process-scoped rules see processes that fork and never exec', () => {
  const zsh = proc('500:1', [apple('/bin/zsh', ['zsh'])], { exitTime: '2026-11-12T00:00:01.000Z' });
  const forkOnly = (o: Parameters<typeof proc>[2] = {}) =>
    proc('501:1', [apple('/bin/zsh', ['zsh'], { token: '501:1', inherited: true, seq: 3 })],
      { forkParent: '500:1', originalParent: '500:1', originalPpid: 500, ppid: 1, ...o });
  test('a fork-only child reparented to launchd is orphaned', () => {
    const q = analyze(capture([zsh, forkOnly()])).queue.find(x => x.procId === '501:1');
    expect(q?.findings.map(f => f.ruleId)).toContain('orphaned');
  });
  test('a fork-only child writing a launch agent plist is high', () => {
    const p = forkOnly({ ppid: 500 });
    p.fileOps.push({ kind: 'create', path: '/Users/u/Library/LaunchAgents/evil.plist', time: 't', seq: 4 });
    const q = analyze(capture([zsh, p])).queue.find(x => x.procId === '501:1');
    expect(q?.severity).toBe('high');
    expect(q?.findings.map(f => f.ruleId)).toEqual(['persistence-plist']);
  });
  test('a renamed-into-place plist counts too', () => {
    const p = forkOnly({ ppid: 500 });
    p.fileOps.push({ kind: 'rename', path: '/tmp/x', toPath: '/Library/LaunchDaemons/evil.plist', time: 't', seq: 4 });
    expect(analyze(capture([zsh, p])).queue.find(x => x.procId === '501:1')?.findings.map(f => f.ruleId)).toEqual(['persistence-plist']);
  });
  test('ghosts are skipped', () => {
    const g = proc('502:1', [], { ghost: true, ppid: 1, originalPpid: 500 });
    expect(analyze(capture([zsh, g])).queue.some(x => x.procId === '502:1')).toBe(false);
  });
  test('fire once per process, even with several exec images', () => {
    const p = proc('503:1', [apple('/bin/sh', ['sh'], { seq: 1 }), apple('/bin/bash', ['sh'], { seq: 2 })], { originalPpid: 500, originalParent: '500:1', ppid: 1 });
    const fs = analyze(capture([zsh, p])).queue.find(x => x.procId === '503:1')!.findings.filter(f => f.ruleId === 'orphaned');
    expect(fs).toHaveLength(1);
  });
});

describe('keychain access and recon by technique', () => {
  const run = (path: string, args: string[]) => analyze(capture([proc('100:1', [apple(path, args)])]));
  const kc = (args: string[]) => allFindings(run('/usr/bin/security', ['security', ...args])).find(x => x.ruleId === 'keychain-access');
  test('high: printing a browser Safe Storage key or a wallet entry, or dump-keychain -d', () => {
    for (const args of [['find-generic-password', '-ga', 'Chrome'], ['find-generic-password', '-w', '-s', 'Chrome Safe Storage'],
      ['find-generic-password', '-wa', 'Microsoft Edge'], ['find-generic-password', '-g', '-s', 'Brave Safe Storage'],
      ['find-internet-password', '-w', '-s', 'exodus.com'], ['find-generic-password', '-w', '-l', 'MetaMask vault'],
      ['dump-keychain', '-d']]) {
      const f = kc(args);
      expect(f?.severity, args.join(' ')).toBe('high');
      expect(f?.mitre).toEqual(['T1555.001']);
    }
    expect(kc(['find-generic-password', '-ga', 'Chrome'])!.explanation).toMatch(/Safe Storage/);
    expect(kc(['find-generic-password', '-wa', 'Exodus'])!.explanation).toMatch(/wallet/);
    expect(kc(['dump-keychain', '-d'])!.explanation).toMatch(/every item/);
  });
  test('med: printing any other saved password', () => {
    const f = kc(['find-internet-password', '-s', 'github.com', '-w'])!;
    expect(f.severity).toBe('med');
    expect(f.explanation).toMatch(/prints a saved password/);
  });
  test('low and context-only: attribute lookups, unlock, export, dump without -d', () => {
    for (const args of [['find-generic-password', '-s', 'Chrome Safe Storage'], ['unlock-keychain', '-p', 'pw'],
      ['export', '-k', 'login.keychain'], ['dump-keychain'], ['-q', 'unlock-keychain']]) {
      const a = run('/usr/bin/security', ['security', ...args]);
      expect(a.queue, args.join(' ')).toHaveLength(0);
      expect(a.contextOnly.get('100:1')?.find(x => x.ruleId === 'keychain-access')?.severity, args.join(' ')).toBe('low');
    }
    expect(kc(['find-generic-password', '-s', 'x'])!.explanation).toMatch(/not its secret/);
  });
  test('other security subcommands are not keychain access, and security is no longer recon', () => {
    const a = run('/usr/bin/security', ['security', 'find-certificate', '-c', 'export']);
    expect(allFindings(a).map(f => f.ruleId)).toEqual([]);
  });
  test('recon cites the technique of the tool that ran', () => {
    const cases: [string, string][] = [['ps', 'T1057'], ['networksetup', 'T1016'], ['scutil', 'T1016'], ['airport', 'T1016.002'],
      ['csrutil', 'T1518.001'], ['spctl', 'T1518.001'], ['whoami', 'T1033'], ['id', 'T1033'], ['system_profiler', 'T1082'],
      ['sw_vers', 'T1082'], ['sysctl', 'T1082'], ['ioreg', 'T1082'], ['uname', 'T1082'], ['hostname', 'T1082']];
    for (const [tool, id] of cases) {
      const f = allFindings(run(`/usr/bin/${tool}`, [tool])).find(x => x.ruleId === 'recon')!;
      expect(f.mitre, tool).toEqual([id]);
    }
  });
});

describe('osascript: dialogs and script sources', () => {
  const osa = (args: string[], o: Parameters<typeof apple>[2] = {}) =>
    allFindings(analyze(capture([proc('100:1', [apple('/usr/bin/osascript', ['osascript', ...args], o)])])));
  const ids = (fs: Finding[]) => fs.map(f => f.ruleId);
  test('mentioning "password" is not a fake prompt', () =>
    expect(ids(osa(['-e', 'set f to (path to desktop as text) & "passwords.txt"']))).toEqual([]));
  test('display dialog is, and hidden answer is explained as a password-style prompt', () => {
    expect(ids(osa(['-e', 'display dialog "Error" buttons {"OK"}']))).toEqual(['fake-prompt']);
    expect(osa(['-e', 'display dialog "pw" default answer "" with hidden answer'])[0]!.explanation).toMatch(/hides it as dots/);
    expect(ids(osa(['-l', 'JavaScript', '-e', 'app.displayDialog("x", {defaultAnswer: "", hiddenAnswer: true})']))).toEqual(['fake-prompt']);
  });
  test('a script file in an odd location is osascript-script, med, T1059.002 (T1059.007 for JavaScript)', () => {
    for (const args of [['/tmp/x.scpt'], ['-l', 'JavaScript', '/private/tmp/x.js'], ['-s', 'o', '/Users/u/Downloads/a.scpt', 'arg']]) {
      const f = osa(args).find(x => x.ruleId === 'osascript-script');
      expect(f?.severity, args.join(' ')).toBe('med');
      expect(f?.mitre).toEqual(args.includes('JavaScript') ? ['T1059.007'] : ['T1059.002']);
    }
    expect(osa(['x.scpt'], { cwd: '/tmp/work' }).find(x => x.ruleId === 'osascript-script')?.evidence).toContain('/tmp/work/x.scpt');
  });
  test('a script file in a normal place is not flagged', () =>
    expect(ids(osa(['/Users/u/Library/Scripts/ok.scpt']))).toEqual([]));
  test('AppleScript piped into osascript is osascript-script', () => {
    expect(ids(osa([], { stdinIsPipe: true }))).toEqual(['osascript-script']);
    expect(ids(osa(['-'], { stdinIsPipe: true }))).toEqual(['osascript-script']);
    expect(osa([], { stdinIsPipe: true })[0]!.explanation).toMatch(/piped/);
  });
  test('no pipe, or an inline -e script, is not', () => {
    expect(ids(osa([], { stdinIsPipe: false }))).toEqual([]);
    expect(ids(osa(['-e', 'beep'], { stdinIsPipe: true }))).toEqual([]);
  });
});

describe('recon bursts: a sliding 60 s window under one parent', () => {
  const at = (s: number) => new Date(Date.UTC(2026, 10, 12, 0, 0, s)).toISOString();
  const parent = proc('1:1', [apple('/bin/zsh', ['zsh'])]);
  const tool = (n: number, name: string, s: number) =>
    proc(`${200 + n}:1`, [apple(`/usr/bin/${name}`, [name], { time: at(s), seq: 10 + n })], { originalParent: '1:1', originalPpid: 1 });
  const run = (...ts: [string, number][]) => analyze(capture([parent, ...ts.map(([name, s], n) => tool(n, name, s))]));
  test('three tools spread over 110 s are not a burst (no 60 s window holds three)', () =>
    expect(run(['whoami', 0], ['sw_vers', 55], ['hostname', 110]).queue).toHaveLength(0));
  test('three tools within 60 s queue every member, marked as a burst', () => {
    const a = run(['whoami', 0], ['sw_vers', 30], ['hostname', 59], ['uname', 200]);
    expect(a.queue.map(q => q.procId).sort()).toEqual(['200:1', '201:1', '202:1']);
    expect(a.queue.every(q => q.reconBurst && !q.inFlaggedChain)).toBe(true);
  });
  test('a window that later gains a third tool takes in its earlier members', () => {
    const a = run(['ps', 0], ['ps', 20], ['whoami', 40], ['sw_vers', 70]);
    expect(a.queue.map(q => q.procId).sort()).toEqual(['201:1', '202:1', '203:1']);
  });
  realTest('rows queued for another reason are not bursts', () => {
    const q = queued('es-lab.jsonl').items;
    expect(q.every(x => !x.item.reconBurst)).toBe(true);
    expect(queued('atomic_stealer.json').items.filter(x => x.item.reconBurst).length).toBeGreaterThanOrEqual(3);
  });
});

describe('smaller rule gaps', () => {
  const findings = (path: string, args: string[], o: Parameters<typeof apple>[2] = {}) =>
    allFindings(analyze(capture([proc('100:1', [apple(path, args, o)])])));
  const has = (id: string, path: string, args: string[], o: Parameters<typeof apple>[2] = {}) =>
    findings(path, args, o).some(f => f.ruleId === id);

  describe('download', () => {
    const wget = (...a: string[]) => has('download', '/usr/local/bin/wget', ['wget', ...a, 'https://example.com/x']);
    const curl = (...a: string[]) => has('download', '/usr/bin/curl', ['curl', ...a, 'https://example.com/x']);
    test('wget saves to a file by default; -o is only its log', () => {
      expect(wget()).toBe(true);
      expect(wget('-o', '/dev/null')).toBe(true);
      expect(wget('-q', '-o', 'log.txt')).toBe(true);
    });
    test('wget writing to stdout or /dev/null, or only checking (--spider), does not fire', () => {
      expect(wget('-O', '-')).toBe(false);
      expect(wget('-qO-')).toBe(false);
      expect(wget('--output-document=/dev/null')).toBe(false);
      expect(wget('--output-document', '-')).toBe(false);
      expect(wget('--spider')).toBe(false);
    });
    test('curl --remote-name and --remote-name-all fire', () => {
      expect(curl('--remote-name')).toBe(true);
      expect(curl('--remote-name-all')).toBe(true);
      expect(curl('-o/tmp/x')).toBe(true);
      expect(curl('-o/dev/null')).toBe(false);
    });
  });

  describe('shell-from-pipe covers -s and interpreters', () => {
    const piped = { stdinIsPipe: true };
    const pipe = (path: string, args: string[]) => findings(path, args, piped).find(f => f.ruleId === 'shell-from-pipe');
    test('bash -s and sh -s read their commands from stdin', () => {
      expect(pipe('/bin/bash', ['bash', '-s'])?.mitre).toEqual(['T1059.004']);
      expect(pipe('/bin/sh', ['sh', '-s', 'arg1', 'arg2'])).toBeDefined();
      expect(pipe('/bin/bash', ['bash', '-x'])).toBeDefined();
    });
    test('python, perl and ruby reading a piped script', () => {
      expect(pipe('/usr/bin/python3', ['python3'])?.mitre).toEqual(['T1059.006']);
      expect(pipe('/usr/bin/python3', ['python3', '-'])?.mitre).toEqual(['T1059.006']);
      expect(pipe('/usr/bin/perl', ['perl'])?.mitre).toEqual(['T1059']);
      expect(pipe('/usr/bin/ruby', ['ruby', '-'])?.mitre).toEqual(['T1059']);
      expect(pipe('/usr/bin/python3', ['python3'])?.explanation).toMatch(/python3 ran a script piped into it/);
    });
    test('inline code, a script file or -c is not reading from the pipe', () => {
      expect(pipe('/bin/sh', ['sh', '-c', 'grep "Model Name"'])).toBeUndefined();
      expect(pipe('/bin/bash', ['bash', '/tmp/x.sh'])).toBeUndefined();
      expect(pipe('/usr/bin/perl', ['perl', '-0777pe', 's|a|b|gs'])).toBeUndefined();
      expect(pipe('/usr/bin/perl', ['perl', '-MData::Dumper', '-ne', 'print'])).toBeUndefined();
      expect(pipe('/usr/bin/python3', ['python3', '-c', 'print(1)'])).toBeUndefined();
      expect(pipe('/usr/bin/python3', ['python3', '-m', 'json.tool'])).toBeUndefined();
      expect(pipe('/usr/bin/python3', ['python3', 'x.py'])).toBeUndefined();
      expect(findings('/usr/bin/python3', ['python3'], { stdinIsPipe: false }).some(f => f.ruleId === 'shell-from-pipe')).toBe(false);
    });
    test('perl re-exec into perl5.30 fires once', () => {
      const p = proc('100:1', [apple('/usr/bin/perl', ['perl'], { ...piped, seq: 1 }), apple('/usr/bin/perl5.30', ['perl'], { ...piped, seq: 2 })]);
      expect(analyze(capture([p])).queue[0]!.findings.filter(f => f.ruleId === 'shell-from-pipe')).toHaveLength(1);
    });
  });

  test('dscl . authonly (no dash) is a password check', () =>
    expect(has('dscl-authonly', '/usr/bin/dscl', ['dscl', '.', 'authonly', 'labuser', 'pw'])).toBe(true));

  describe('archive-staging', () => {
    const arch = (args: string[], o: Parameters<typeof apple>[2] = {}) =>
      findings(`/usr/bin/${args[0]}`, args, o).find(f => f.ruleId === 'archive-staging');
    test('tar create mode anywhere in the args', () => {
      expect(arch(['tar', '-C', '/tmp', '-czf', 'out.tgz', 'stage'])?.severity).toBe('high');
      expect(arch(['tar', '--exclude', '*.log', '--create', '-f', 'x.tar', 'dir'])?.severity).toBe('med');
      expect(arch(['tar', '-xzf', 'x.tgz'])).toBeUndefined();
    });
    test('the staging path from any arg: attached, --opt=value, or relative to a temp working dir', () => {
      expect(arch(['tar', '-czf', 'out.tgz', '-C/tmp/stage', '.'])?.severity).toBe('high');
      expect(arch(['tar', '--directory=/private/tmp/s', '-czf', 'o.tgz', '.'])?.severity).toBe('high');
      expect(arch(['zip', '-r', 'out.zip', 'loot'], { cwd: '/private/tmp/w' })?.severity).toBe('high');
      expect(arch(['zip', '-r', 'out.zip', 'docs'], { cwd: '/Users/u/Documents' })?.severity).toBe('med');
    });
  });

  test('payload-decode: openssl base64 -d and openssl <cipher> -d; -md is not -d', () => {
    expect(has('payload-decode', '/usr/bin/openssl', ['openssl', 'base64', '-d', '-in', 'x'])).toBe(true);
    expect(has('payload-decode', '/usr/bin/openssl', ['openssl', 'aes-256-cbc', '-d', '-in', 'x'])).toBe(true);
    expect(has('payload-decode', '/usr/bin/openssl', ['openssl', 'enc', '-md', 'md5', '-aes-256-cbc', '-in', 'x'])).toBe(false);
    expect(has('payload-decode', '/usr/bin/openssl', ['openssl', 'req', '-days', '3', '-nodes'])).toBe(false);
  });

  test('an empty signing ID is unsigned', () => {
    const fs = allFindings(analyze(capture([proc('100:1', [img({ path: '/opt/x/tool', signingId: '' })])])));
    expect(fs.map(f => f.ruleId)).toContain('unsigned');
  });

  describe('shell-under-app uses the parent image at the time of the fork', () => {
    const app = img({ path: '/Applications/Evil.app/Contents/MacOS/Evil', signingId: 'evil', teamId: 'T', seq: 1 });
    const later = apple('/usr/bin/true', ['true'], { seq: 10 });
    const child = (parentImages: ReturnType<typeof img>[]) => {
      const parent = proc('50:1', parentImages);
      const sh = proc('51:1', [apple('/bin/sh', ['sh', '-c', 'id'], { seq: 5 })], { originalParent: '50:1', firstSeq: 5 });
      return allFindings(analyze(capture([parent, sh]))).some(f => f.ruleId === 'shell-under-app');
    };
    test('an app that later exec\'d something else still launched the shell', () => expect(child([app, later])).toBe(true));
    test('a process that became an app only after the fork did not', () =>
      expect(child([apple('/bin/zsh', ['zsh'], { seq: 1 }), { ...app, seq: 10 }])).toBe(false));
  });
});

describe('follow-up cases: archive staging, recon, attachment', () => {
  const itemFinding = (o: Parameters<typeof persistenceItem>[0], procs: ReturnType<typeof proc>[] = []) =>
    analyze(capture(procs, [persistenceItem(o)])).queue.flatMap(q => q.findings).find(f => f.ruleId === 'persistence-item')!;
  test('a login item whose URL is the app is not called a plist, and is judged by the app\'s location', () => {
    const f = itemFinding({ itemType: 2, plistPath: '/Users/Shared/Evil.app/', appPath: '/Users/Shared/Evil.app/', executablePath: null });
    expect(f.evidence).not.toMatch(/plist/);
    expect(f.evidence).toMatch(/^item \/Users\/Shared\/Evil\.app/);
    expect(f.severity).toBe('high');
    expect(f.evidence).toMatch(/high: the app is in \/Users\/Shared, which every user can write to/);
  });
  test('a relative executable path is resolved against the app', () => {
    const f = itemFinding({ itemType: 2, appPath: '/private/tmp/X.app/', executablePath: 'Contents/MacOS/X' });
    expect(f.severity).toBe('high');
    expect(f.evidence).toMatch(/runs \/private\/tmp\/X\.app\/Contents\/MacOS\/X/);
  });
  test('a relative executable with no app is not placed anywhere', () => {
    const f = itemFinding({ itemType: 3, executablePath: 'bin/agent' });
    expect(f.severity).toBe('med');
    expect(f.evidence).toMatch(/med: the event names no program it can place/);
  });
  test('an app in /Applications that ran ad-hoc signed is high', () => {
    const exe = '/Applications/X.app/Contents/MacOS/X';
    const f = itemFinding({ itemType: 1, appPath: '/Applications/X.app/' }, [proc('5:1', [img({ path: exe, signingId: 'x', csFlags: 0x2 })])]);
    expect(f.severity).toBe('high');
  });

  describe('archive-staging is not high for ordinary project folders', () => {
    const arch = (args: string[], cwd: string) =>
      allFindings(analyze(capture([proc('100:1', [apple(`/usr/bin/${args[0]}`, args, { cwd })])]))).find(f => f.ruleId === 'archive-staging')!;
    test('exclude patterns and hidden project folders', () => {
      expect(arch(['zip', '-r', 'site.zip', '.', '-x', '.git/*', '*.log'], '/Users/u/proj').severity).toBe('med');
      expect(arch(['zip', '-r', 'x.zip', '.github'], '/Users/u/proj').severity).toBe('med');
      expect(arch(['tar', '-czf', 'o.tgz', '--exclude=.venv/lib', 'src'], '/Users/u/proj').severity).toBe('med');
      expect(arch(['tar', '-czf', 'o.tgz', '--exclude', '/tmp/x', 'src'], '/Users/u/proj').severity).toBe('med');
    });
    test('a developer tooling folder given as an absolute path is not staging', () =>
      expect(arch(['zip', '-r', '/Users/u/proj/.git/x.zip', 'a'], '/Users/u').severity).toBe('med'));
    test('a buried hidden folder still is', () =>
      expect(arch(['zip', '-r', '/Users/u/Desktop/.loot/x.zip', 'a'], '/Users/u').severity).toBe('high'));
  });

  test('persistence-plist says it saw a plist written, not a registration', () => {
    const p = proc('100:1', [apple('/bin/cp', ['cp', 'a', '/Users/u/Library/LaunchAgents/x.plist'])]);
    p.fileOps.push({ kind: 'create', path: '/Users/u/Library/LaunchAgents/x.plist', time: 't', seq: 2 });
    const f = analyze(capture([p])).queue[0]!.findings.find(x => x.ruleId === 'persistence-plist')!;
    expect(f.explanation).toMatch(/^Wrote a launch agent plist/);
    expect(f.explanation).toMatch(/No registration event/);
  });

  test('osascript -l JavaScript is JavaScript for Automation, T1059.007', () => {
    const f = allFindings(analyze(capture([proc('100:1', [apple('/usr/bin/osascript', ['osascript', '-l', 'JavaScript', '/tmp/x.js'])])])))
      .find(x => x.ruleId === 'osascript-script')!;
    expect(f.mitre).toEqual(['T1059.007']);
    expect(f.explanation).toMatch(/JavaScript/);
    expect(f.explanation).not.toMatch(/AppleScript/);
  });
});

describe('security settings, download flags, launch dirs, persistence wording, recon window', () => {
  const findingsOf = (path: string, args: string[], o: Parameters<typeof apple>[2] = {}) =>
    allFindings(analyze(capture([proc('100:1', [apple(path, args, o)])])));
  const ruleIds = (path: string, args: string[], o: Parameters<typeof apple>[2] = {}) => findingsOf(path, args, o).map(f => f.ruleId);

  describe('shell-from-pipe ignores version and help probes', () => {
    const piped = { stdinIsPipe: true };
    const fires = (path: string, args: string[]) => ruleIds(path, args, piped).includes('shell-from-pipe');
    test('probes', () => {
      for (const [path, args] of [['/usr/bin/python3', ['python3', '--version']], ['/usr/bin/python3', ['python3', '-V']],
        ['/bin/bash', ['bash', '--version']], ['/bin/bash', ['bash', '--help']], ['/bin/zsh', ['zsh', '--version']],
        ['/usr/bin/perl', ['perl', '-v']], ['/usr/bin/ruby', ['ruby', '-v']], ['/usr/bin/ruby', ['ruby', '--version']],
        ['/usr/bin/python3', ['python3', '-h']]] as [string, string[]][])
        expect(fires(path, args), args.join(' ')).toBe(false);
    });
    test('an option inside a cluster takes the next argument as its value, not as a script', () => {
      for (const args of [['bash', '-euo', 'pipefail'], ['bash', '-eo', 'pipefail', '-s'], ['bash', '-eo', 'pipefail', '-'],
        ['bash', '-eO', 'extglob'], ['bash', '-oeo', 'pipefail', 'errexit'], ['bash', '+eo', 'posix']])
        expect(fires('/bin/bash', args), args.join(' ')).toBe(true);
      expect(fires('/bin/zsh', ['zsh', '-euo', 'pipefail'])).toBe(true);
      expect(fires('/usr/bin/python3', ['python3', '-uX', 'dev'])).toBe(true);
      // A script after the value is still a script.
      expect(fires('/bin/bash', ['bash', '-euo', 'pipefail', 'x.sh'])).toBe(false);
      expect(fires('/bin/bash', ['bash', '-eu', 'x.sh'])).toBe(false);
      expect(fires('/bin/bash', ['bash', '-euo', 'pipefail', '-c', 'ls'])).toBe(false);
      expect(fires('/usr/bin/python3', ['python3', '-uX', 'dev', 'x.py'])).toBe(false);
    });
    test('unknown long options do not make it fire', () => {
      expect(fires('/usr/bin/python3', ['python3', '--something'])).toBe(false);
      expect(fires('/usr/bin/ruby', ['ruby', '--yjit'])).toBe(false);
    });
    test('bash --rcfile f reads no script from f; known long options still allow a pipe', () => {
      expect(fires('/bin/bash', ['bash', '--rcfile', 'f'])).toBe(true);
      expect(fires('/bin/bash', ['bash', '--norc', '--noprofile'])).toBe(true);
      expect(fires('/bin/bash', ['bash', '--rcfile', 'f', 'script.sh'])).toBe(false);
    });
  });

  describe('download parses short-flag clusters', () => {
    const curl = (...a: string[]) => ruleIds('/usr/bin/curl', ['curl', ...a]).includes('download');
    const wget = (...a: string[]) => ruleIds('/usr/local/bin/wget', ['wget', ...a]).includes('download');
    test('curl -XPOST and -XOPTIONS are a method, not -O', () => {
      expect(curl('-XPOST', 'https://example.com/api')).toBe(false);
      expect(curl('-XOPTIONS', 'https://example.com/')).toBe(false);
      expect(curl('-H', 'X-Opt: O', 'https://example.com/')).toBe(false);
    });
    test('curl -sLo f and -LO write files', () => {
      expect(curl('-sLo', 'f', 'https://example.com/x')).toBe(true);
      expect(curl('-LO', 'https://example.com/x')).toBe(true);
      expect(curl('-f0L', '-o', '/tmp/x', 'http://example.com/x')).toBe(true);
    });
    test('wget needs a URL; --version and --help are not downloads', () => {
      expect(wget('--version')).toBe(false);
      expect(wget('--help')).toBe(false);
      expect(wget('-V')).toBe(false);
      expect(wget('example.com/file.zip')).toBe(true);
      expect(wget('-q', 'https://example.com/x')).toBe(true);
      expect(wget('-i', 'urls.txt')).toBe(true);
      expect(wget('-U', 'Mozilla/5.0', '-qO-', 'https://example.com/x')).toBe(false);
    });
  });

  describe('security setting changes', () => {
    const f = (path: string, args: string[]) => findingsOf(path, args);
    test('spctl turning Gatekeeper off is high T1562.001', () => {
      for (const flag of ['--master-disable', '--global-disable', '--disable']) {
        const x = f('/usr/sbin/spctl', ['spctl', flag]).find(y => y.ruleId === 'security-setting-change')!;
        expect(x.severity, flag).toBe('high');
        expect(x.mitre).toEqual(['T1562.001']);
        expect(x.explanation).toMatch(/Gatekeeper/);
        expect(f('/usr/sbin/spctl', ['spctl', flag]).some(y => y.ruleId === 'recon'), flag).toBe(false);
      }
    });
    test('spctl --add is a Gatekeeper exception, high T1553.001', () => {
      const x = f('/usr/sbin/spctl', ['spctl', '--add', '/Applications/X.app']).find(y => y.ruleId === 'security-setting-change')!;
      expect(x.severity).toBe('high');
      expect(x.mitre).toEqual(['T1553.001']);
    });
    test('networksetup changing the proxy or DNS is med T1557', () => {
      for (const flag of ['-setwebproxy', '-setsecurewebproxy', '-setautoproxyurl', '-setsocksfirewallproxy', '-setdnsservers']) {
        const fs = f('/usr/sbin/networksetup', ['networksetup', flag, 'Wi-Fi', '127.0.0.1', '8080']);
        const x = fs.find(y => y.ruleId === 'security-setting-change')!;
        expect(x.severity, flag).toBe('med');
        expect(x.mitre).toEqual(['T1557']);
        expect(x.explanation).toMatch(/adware/);
        expect(fs.some(y => y.ruleId === 'recon'), flag).toBe(false);
      }
    });
    test('reading settings is still recon', () => {
      expect(f('/usr/sbin/spctl', ['spctl', '--status']).map(y => y.ruleId)).toEqual(['recon']);
      expect(f('/usr/sbin/networksetup', ['networksetup', '-getwebproxy', 'Wi-Fi']).map(y => y.ruleId)).toEqual(['recon']);
    });
    test('scutil --get is system information; sysctl -w is not recon', () => {
      expect(f('/usr/sbin/scutil', ['scutil', '--get', 'ComputerName']).find(y => y.ruleId === 'recon')!.mitre).toEqual(['T1082']);
      expect(f('/usr/sbin/scutil', ['scutil', '--dns']).find(y => y.ruleId === 'recon')!.mitre).toEqual(['T1016']);
      expect(f('/usr/sbin/sysctl', ['sysctl', '-w', 'kern.x=1'])).toEqual([]);
      expect(f('/usr/sbin/sysctl', ['sysctl', '-n', 'hw.model']).map(y => y.ruleId)).toEqual(['recon']);
    });
  });

  test('persistence reasons are worded for persistence, not for developer tools', () => {
    const r = analyze(capture([], [persistenceItem({ itemType: 3, plistPath: '/Users/u/Library/LaunchAgents/x.plist', executablePath: '/Users/u/.local/bin/agent' })]))
      .queue[0]!.findings[0]!;
    expect(r.severity).toBe('high');
    expect(r.evidence).toMatch(/high: the program is in a dot-folder in the home folder, which the user can write to/);
    expect(r.evidence).not.toMatch(/developer tools/);
  });

  describe('a registration attributed to the app', () => {
    const evil = proc('900:1', [img({ path: '/Applications/Evil.app/Contents/MacOS/Evil', signingId: 'evil', teamId: 'T', seq: 1 })]);
    // whoami has only a gated recon finding, so it is queued only as part of a flagged chain.
    const child = proc('901:1', [apple('/usr/bin/whoami', ['whoami'], { seq: 5 })], { originalParent: '900:1', firstSeq: 5 });
    const cp = proc('902:1', [apple('/bin/cp', ['cp', 'a', 'b'], { seq: 3 })]);
    cp.fileOps.push({ kind: 'create', path: '/Library/LaunchAgents/com.evil.plist', time: 't', seq: 4 });
    const run = (exe: string) => analyze(capture([evil, child, cp], [persistenceItem({
      itemType: 3, plistPath: '/Library/LaunchAgents/com.evil.plist', executablePath: exe, app: '900:1', creator: '902:1',
    })]));
    test('a med finding on the app does not make its children a chain', () => {
      const a = run('/Applications/Evil.app/Contents/MacOS/Evil');
      expect(a.queue.find(q => q.procId === '900:1')!.severity).toBe('med');
      expect(a.queue.some(q => q.procId === '901:1')).toBe(false);
    });
    test('a high one does', () => {
      const a = run('/Users/Shared/evil');
      expect(a.queue.find(q => q.procId === '900:1')!.severity).toBe('high');
      expect(a.queue.find(q => q.procId === '901:1')?.inFlaggedChain).toBe(true);
    });
    test('the plist writer still gets persistence-plist, saying where the registration went', () => {
      const f = run('/Applications/Evil.app/Contents/MacOS/Evil').queue.find(q => q.procId === '902:1')!.findings.find(x => x.ruleId === 'persistence-plist')!;
      expect(f.explanation).toMatch(/attributed to Evil/);
      expect(f.explanation).not.toMatch(/No registration event/);
    });
  });

  describe('launch dirs and plists', () => {
    const writer = (...ops: ReturnType<typeof op>[]) => {
      const p = proc('100:1', [apple('/bin/cp', ['cp'])]);
      p.fileOps.push(...ops);
      return allFindings(analyze(capture([p]))).find(f => f.ruleId === 'persistence-plist');
    };
    test('only .plist files count; a temp file renamed over a plist counts through the rename', () => {
      expect(writer(op('create', '/Users/u/Library/LaunchAgents/.DS_Store'))).toBeUndefined();
      expect(writer(op('create', '/Users/u/Library/LaunchAgents/x.plist.tmp'))).toBeUndefined();
      expect(writer(op('create', '/Users/u/Library/LaunchAgents/x.plist.tmp'), op('rename', '/Users/u/Library/LaunchAgents/x.plist.tmp', 3, '/Users/u/Library/LaunchAgents/x.plist'))?.evidence)
        .toMatch(/x\.plist$/);
    });
    test('explanations name the launchd triggers, and /Library/LaunchAgents is every user', () => {
      const f = analyze(capture([], [persistenceItem({ itemType: 3, plistPath: '/Library/LaunchAgents/x.plist', executablePath: '/Applications/X.app/Contents/MacOS/X' })])).queue[0]!.findings[0]!;
      expect(f.explanation).toMatch(/every user/);
      expect(f.explanation).toMatch(/RunAtLoad/);
      expect(f.explanation).toMatch(/StartCalendarInterval/);
      expect(f.explanation).toMatch(/WatchPaths/);
    });
  });

  describe('persistence wording', () => {
    const ev = (exe: string, images: ReturnType<typeof img>[] = []) =>
      analyze(capture(images.map((i, n) => proc(`${600 + n}:1`, [i])), [persistenceItem({ itemType: 3, executablePath: exe })])).queue
        .flatMap(q => q.findings).find(f => f.ruleId === 'persistence-item')!.evidence;
    test('fallthrough names a system or package-manager location', () =>
      expect(ev('/opt/homebrew/bin/thing')).toMatch(/med: the program is in a system, \/Applications or package-manager location/));
    test('an app bundle in home seen signed without a team says so', () => {
      const exe = '/Users/u/Applications/T.app/Contents/MacOS/T';
      expect(ev(exe, [img({ path: exe, signingId: 'com.x.t', teamId: null })])).toMatch(/med: an app bundle in a home folder; it ran signed without a team ID/);
      expect(ev(exe)).toMatch(/signature was not seen in this capture/);
    });
  });

  test('payload-decode ignores openssl digest commands, where -d is debug', () => {
    for (const sub of ['dgst', 'sha1', 'sha256', 'sha512', 'md5'])
      expect(ruleIds('/usr/bin/openssl', ['openssl', sub, '-d', 'f']), sub).not.toContain('payload-decode');
  });

  test('osascript -l is read from osascript\'s own options only', () => {
    const f = findingsOf('/usr/bin/osascript', ['osascript', '/tmp/x.scpt', '-l', 'JavaScript']).find(x => x.ruleId === 'osascript-script')!;
    expect(f.mitre).toEqual(['T1059.002']);
  });

  test('fake-prompt and osascript-script wording', () => {
    const fp = RULES.find(r => r.id === 'fake-prompt')!;
    expect(fp.explanation).toMatch(/AppleScript/);
    expect(fp.explanation).toMatch(/JavaScript/);
    const os = RULES.find(r => r.id === 'osascript-script')!;
    expect(os.explanation).toMatch(/volume/);
    expect(os.explanation).toMatch(/translocated/);
  });

  describe('archive-staging', () => {
    const sev = (args: string[], cwd: string) =>
      findingsOf(`/usr/bin/${args[0]}`, args, { cwd }).find(f => f.ruleId === 'archive-staging')!.severity;
    test('zip -X takes no value', () => expect(sev(['zip', '-X', '/tmp/out.zip', 'a'], '/Users/u')).toBe('high'));
    test('a build dir under /var/folders/…/T does not make relative args high', () =>
      expect(sev(['zip', '-r', 'out.zip', 'pkg'], '/private/var/folders/ab/cd/T/go-build123/b001')).toBe('med'));
    test('an ordinary /tmp working dir still does', () => expect(sev(['zip', '-r', 'out.zip', 'loot'], '/tmp/w')).toBe('high'));
  });

  test('go test binaries in /var/folders/…/T/go-build are not high', () => {
    const a = analyze(capture([proc('100:1', [img({ path: '/private/var/folders/ab/cd/T/go-build123/b001/pkg.test', signingId: 'pkg.test', csFlags: 0x2 })])]));
    expect(a.queue).toHaveLength(0);
    expect(a.contextOnly.get('100:1')?.find(f => f.ruleId === 'odd-location-exec')?.severity).toBe('low');
  });

  describe('recon window and burst flag', () => {
    const at = (ms: number) => new Date(Date.UTC(2026, 10, 12) + ms).toISOString();
    const parent = proc('1:1', [apple('/bin/zsh', ['zsh'])]);
    const tool = (n: number, name: string, ms: number) =>
      proc(`${300 + n}:1`, [apple(`/usr/bin/${name}`, [name], { time: at(ms), seq: 10 + n })], { originalParent: '1:1', originalPpid: 1 });
    test('the 60 s window is inclusive', () => {
      expect(analyze(capture([parent, tool(0, 'whoami', 0), tool(1, 'sw_vers', 30_000), tool(2, 'hostname', 60_000)])).queue).toHaveLength(3);
      expect(analyze(capture([parent, tool(0, 'whoami', 0), tool(1, 'sw_vers', 30_000), tool(2, 'hostname', 60_001)])).queue).toHaveLength(0);
    });
    test('a row queued for its own finding, or for a chain, is not a burst', () => {
      const curl = proc('400:1', [apple('/usr/bin/curl', ['curl', '-o', '/tmp/x', 'https://e.com/x'], { seq: 2 })], { originalParent: '1:1' });
      const who = proc('401:1', [apple('/usr/bin/whoami', ['whoami'], { seq: 3 })], { originalParent: '400:1' });
      const a = analyze(capture([parent, curl, who]));
      expect(a.queue.map(q => [q.procId, q.reconBurst])).toEqual(expect.arrayContaining([['400:1', false], ['401:1', false]]));
      expect(a.queue.find(q => q.procId === '401:1')!.inFlaggedChain).toBe(true);
    });
  });

  describe('attachment edge cases', () => {
    const cat = proc('902:1', [apple('/bin/cat', ['cat'])]);
    const owner = (inst: ReturnType<typeof proc>) => {
      const a = analyze(capture([inst, cat], [persistenceItem({ itemType: 3, instigator: inst.id, creator: '902:1', executablePath: '/Applications/X.app/Contents/MacOS/X' })]));
      return a.queue.find(q => q.findings.some(f => f.ruleId === 'persistence-item'))!.procId;
    };
    test('an Apple platform binary outside /System, /usr/libexec, /usr/sbin is attached to', () =>
      expect(owner(proc('903:1', [apple('/bin/launchctl', ['launchctl', 'load', 'x'])]))).toBe('903:1'));
    test('a non-platform binary under /Library is attached to', () =>
      expect(owner(proc('904:1', [img({ path: '/Library/Application Support/X/helper', signingId: 'x', teamId: 'T' })]))).toBe('904:1'));
  });
});

describe('shell-from-pipe probes, spctl wording, keychain tiers, download edge cases', () => {
  const findingsOf = (path: string, args: string[], o: Parameters<typeof apple>[2] = {}) =>
    allFindings(analyze(capture([proc('100:1', [apple(path, args, o)])])));
  const ruleIds = (path: string, args: string[], o: Parameters<typeof apple>[2] = {}) => findingsOf(path, args, o).map(f => f.ruleId);
  const find = (id: string, path: string, args: string[]) => findingsOf(path, args).find(f => f.ruleId === id);

  describe('shell-from-pipe: probes only for what they are, and only before the script starts', () => {
    const fires = (path: string, args: string[]) => ruleIds(path, args, { stdinIsPipe: true }).includes('shell-from-pipe');
    test('shell flags that look like probes still run piped commands', () => {
      expect(fires('/bin/bash', ['bash', '-h'])).toBe(true);
      expect(fires('/bin/zsh', ['zsh', '-V'])).toBe(true);
      expect(fires('/bin/bash', ['bash', '-O', 'extglob'])).toBe(true);
      expect(fires('/bin/bash', ['bash', '+O', 'extglob'])).toBe(true);
    });
    test('arguments for the piped script are not probes', () => {
      expect(fires('/bin/sh', ['sh', '-s', '--', '--version', '1.2.3'])).toBe(true);
      expect(fires('/bin/bash', ['bash', '-s', '--', '-h'])).toBe(true);
      expect(fires('/usr/bin/python3', ['python3', '-', '-h'])).toBe(true);
    });
    test('real probes', () => {
      expect(fires('/usr/bin/python3', ['python3', '-VV'])).toBe(false);
      expect(fires('/bin/bash', ['bash', '--version'])).toBe(false);
      expect(fires('/usr/bin/perl', ['perl', '-v'])).toBe(false);
    });
    test('the explanation does not call -h or -V a shell probe', () => {
      const r = RULES.find(x => x.id === 'shell-from-pipe')!;
      expect(r.explanation).toMatch(/--version/);
      expect(r.explanation).toMatch(/for python also -V, -VV, -h/);
      expect(r.explanation).toMatch(/-V, which ruby rejects as invalid and exits/);
      expect(r.explanation).toMatch(/ruby -v probe, alone or in a cluster, followed by - still reads the piped script/);
      expect(r.explanation).not.toMatch(/bare -v/);
    });
  });

  describe('spctl wording describes the attempt', () => {
    test('--global-disable and --master-disable', () => {
      for (const flag of ['--global-disable', '--master-disable']) {
        const f = find('security-setting-change', '/usr/sbin/spctl', ['spctl', flag])!;
        expect(f.title).toBe('Tried to turn Gatekeeper off');
        expect(f.explanation).toMatch(/macOS 15/);
        expect(f.explanation).toMatch(/Anywhere/);
        expect(f.severity).toBe('high');
      }
    });
    test('--disable and --add', () => {
      expect(find('security-setting-change', '/usr/sbin/spctl', ['spctl', '--disable'])!.explanation).toMatch(/macOS 15/);
      const add = find('security-setting-change', '/usr/sbin/spctl', ['spctl', '--add', '/Applications/X.app'])!;
      expect(add.title).toBe('Tried to add a Gatekeeper exception');
      expect(add.explanation).toMatch(/macOS 15/);
    });
  });

  describe('more setting changes', () => {
    test('csrutil disable is high T1562.001, hedged, and not recon', () => {
      for (const args of [['csrutil', 'disable'], ['csrutil', 'authenticated-root', 'disable']]) {
        const fs = findingsOf('/usr/bin/csrutil', args);
        const f = fs.find(x => x.ruleId === 'security-setting-change')!;
        expect(f.severity, args.join(' ')).toBe('high');
        expect(f.mitre).toEqual(['T1562.001']);
        expect(f.explanation).toMatch(/Recovery/);
        expect(fs.some(x => x.ruleId === 'recon')).toBe(false);
      }
      expect(ruleIds('/usr/bin/csrutil', ['csrutil', 'status'])).toEqual(['recon']);
    });
    test('security add-trusted-cert is high T1553.004; authorizationdb write is med T1548', () => {
      const cert = find('security-setting-change', '/usr/bin/security', ['security', 'add-trusted-cert', '-d', '-r', 'trustRoot', '-k', '/Library/Keychains/System.keychain', 'ca.pem'])!;
      expect(cert.severity).toBe('high');
      expect(cert.mitre).toEqual(['T1553.004']);
      expect(cert.explanation).toMatch(/trusted root/);
      const auth = find('security-setting-change', '/usr/bin/security', ['security', 'authorizationdb', 'write', 'system.preferences', 'allow'])!;
      expect(auth.severity).toBe('med');
      expect(auth.mitre).toEqual(['T1548']);
      expect(find('security-setting-change', '/usr/bin/security', ['security', 'authorizationdb', 'read', 'system.preferences'])).toBeUndefined();
    });
    test('clearing DNS servers is not a redirect', () => {
      expect(find('security-setting-change', '/usr/sbin/networksetup', ['networksetup', '-setdnsservers', 'Wi-Fi', 'Empty'])).toBeUndefined();
    });
    test('turning a proxy on is med; off is nothing', () => {
      for (const flag of ['-setwebproxystate', '-setsecurewebproxystate', '-setautoproxystate', '-setproxyautodiscovery']) {
        const on = find('security-setting-change', '/usr/sbin/networksetup', ['networksetup', flag, 'Wi-Fi', 'on'])!;
        expect(on.severity, flag).toBe('med');
        expect(on.mitre).toEqual(['T1557']);
        expect(on.explanation).toMatch(/turned a proxy setting on/i);
        expect(findingsOf('/usr/sbin/networksetup', ['networksetup', flag, 'Wi-Fi', 'off']), flag).toEqual([]);
      }
    });
  });

  describe('keychain tiers without false matches', () => {
    const kc = (args: string[]) => find('keychain-access', '/usr/bin/security', ['security', ...args]);
    test('browser account names count only without a service, or with a Safe Storage service', () => {
      expect(kc(['find-generic-password', '-w', '-s', 'mysvc', '-a', 'Edge'])!.severity).toBe('med');
      expect(kc(['find-generic-password', '-w', '-a', 'Edge'])!.severity).toBe('high');
      expect(kc(['find-generic-password', '-w', '-s', 'Microsoft Edge Safe Storage', '-a', 'Microsoft Edge'])!.severity).toBe('high');
    });
    test('wallets by whole known names, not substrings', () => {
      expect(kc(['find-generic-password', '-w', '-s', 'General Ledger Sync'])!.severity).toBe('med');
      expect(kc(['find-generic-password', '-w', '-s', 'Atomic Mail'])!.severity).toBe('med');
      for (const name of ['Exodus', 'Electrum', 'MetaMask', 'Ledger Live', 'Atomic Wallet', 'Coinomi'])
        expect(kc(['find-generic-password', '-w', '-s', name])!.severity, name).toBe('high');
    });
  });

  test('persistence temp wording: /tmp is everyone, /var/folders is the user', () => {
    const ev = (exe: string) => analyze(capture([], [persistenceItem({ itemType: 3, executablePath: exe })])).queue[0]!.findings[0]!.evidence;
    expect(ev('/tmp/agent')).toMatch(/every user and process can write to/);
    expect(ev('/var/tmp/agent')).toMatch(/every user and process can write to/);
    expect(ev('/private/var/folders/ab/cd/T/agent')).toMatch(/per-user temporary folder.*the user \(or anything running as them\)/);
    expect(ev('/private/var/folders/ab/cd/T/go-build1/b001/x.test')).toMatch(/Go build folder.*the user \(or anything running as them\)/);
  });

  describe('download edge cases', () => {
    const curl = (...a: string[]) => ruleIds('/usr/bin/curl', ['curl', ...a]).includes('download');
    const wget = (...a: string[]) => ruleIds('/usr/local/bin/wget', ['wget', ...a]).includes('download');
    test('single-label hosts with a port or path are URLs', () => {
      expect(wget('localhost:8080/x')).toBe(true);
      expect(wget('localhost/x')).toBe(true);
      expect(wget('intranet/x')).toBe(true);
    });
    test('curl to stdout or stderr devices is not a download', () => {
      for (const t of ['/dev/stdout', '/dev/stderr', '/dev/fd/1']) expect(curl('-o', t, 'https://e.com/x'), t).toBe(false);
      expect(wget('-O', '/dev/stdout', 'https://e.com/x')).toBe(false);
    });
    test('wget value options do not leave their value as a URL', () => {
      expect(wget('--ca-certificate', 'ca.pem', '--version')).toBe(false);
      expect(wget('--private-key', 'k.pem', '--certificate', 'c.pem', '-O', '-', 'https://e.com/x')).toBe(false);
    });
  });

  test('a registration\'s plist path matches the written plist case-insensitively', () => {
    const cat = proc('902:1', [apple('/bin/cat', ['cat'])]);
    cat.fileOps.push({ kind: 'create', path: '/Users/u/Library/LaunchAgents/Com.Evil.plist', time: 't', seq: 4 });
    const a = analyze(capture([cat], [persistenceItem({ itemType: 3, plistPath: '/users/u/library/launchagents/com.evil.plist', executablePath: '/bin/sh', creator: '902:1' })]));
    expect(a.queue[0]!.findings.map(f => f.ruleId)).toEqual(['persistence-item']);
  });
});

describe('add-trusted-cert, -O/+O, spctl --disable, proxy switches, probe edge cases', () => {
  const findingsOf = (path: string, args: string[], o: Parameters<typeof apple>[2] = {}) =>
    allFindings(analyze(capture([proc('100:1', [apple(path, args, o)])])));
  const find = (id: string, path: string, args: string[]) => findingsOf(path, args).find(f => f.ruleId === id);
  const setting = (path: string, args: string[]) => find('security-setting-change', path, args);

  describe('add-trusted-cert and authorizationdb are worded as attempts', () => {
    const cert = (...a: string[]) => setting('/usr/bin/security', ['security', 'add-trusted-cert', ...a, 'ca.pem']);
    test('no -r defaults to trustRoot: high, trusted-root clause', () => {
      const f = cert()!;
      expect(f.severity).toBe('high');
      expect(f.title).toBe('Tried to trust a certificate');
      expect(f.explanation).toMatch(/trusted root/);
      expect(f.explanation).toMatch(/administrator/);
    });
    test('-r trustRoot and trustAsRoot are high', () => {
      expect(cert('-r', 'trustRoot')!.severity).toBe('high');
      expect(cert('-r', 'trustAsRoot')!.severity).toBe('high');
    });
    test('-r deny and -r unspecified are a med trust-settings change, not trust', () => {
      for (const r of ['deny', 'unspecified']) {
        const f = cert('-r', r)!;
        expect(f.severity, r).toBe('med');
        expect(f.title).toBe("Tried to change a certificate's trust settings");
        expect(f.explanation).not.toMatch(/marks a certificate as trusted/);
        expect(f.mitre).toEqual(['T1553']);
      }
    });
    test('authorizationdb write title', () =>
      expect(setting('/usr/bin/security', ['security', 'authorizationdb', 'write', 'x', 'allow'])!.title).toBe('Tried to change an authorization rule'));
  });

  describe('-O/+O take a value only for bash and sh', () => {
    const fires = (path: string, args: string[]) => findingsOf(path, args, { stdinIsPipe: true }).some(f => f.ruleId === 'shell-from-pipe');
    test('zsh -O s.sh runs a file; zsh -O -s reads stdin', () => {
      expect(fires('/bin/zsh', ['zsh', '-O', 's.sh'])).toBe(false);
      expect(fires('/bin/zsh', ['zsh', '-O', '-s', '--', 'x'])).toBe(true);
    });
    test('bash -O extglob still reads stdin', () => expect(fires('/bin/bash', ['bash', '-O', 'extglob'])).toBe(true));
  });

  describe('spctl --disable', () => {
    test('a named rule is a rule change, both directions explained', () => {
      for (const args of [['spctl', '--disable', '--label', 'Developer ID'], ['spctl', '--disable', '--rule', '42'], ['spctl', '--disable', '/Applications/X.app']]) {
        const f = setting('/usr/sbin/spctl', args)!;
        expect(f.title, args.join(' ')).toBe('Tried to change a Gatekeeper rule');
        expect(f.explanation).toMatch(/stricter/);
        expect(f.explanation).not.toMatch(/turn Gatekeeper off/);
      }
    });
    test('only --master-disable and --global-disable say turn Gatekeeper off', () => {
      expect(setting('/usr/sbin/spctl', ['spctl', '--disable'])!.title).not.toMatch(/turn Gatekeeper off/);
      expect(setting('/usr/sbin/spctl', ['spctl', '--master-disable'])!.title).toBe('Tried to turn Gatekeeper off');
    });
  });

  describe('proxy switches read the value after the service', () => {
    test('a service named On does not fire', () =>
      expect(setting('/usr/sbin/networksetup', ['networksetup', '-setwebproxystate', 'On', 'off'])).toBeUndefined());
    test('WPAD wording', () =>
      expect(setting('/usr/sbin/networksetup', ['networksetup', '-setproxyautodiscovery', 'Wi-Fi', 'on'])!.explanation).toMatch(/WPAD/));
  });

  test('any Safe Storage key is described as an app\'s encryption key', () => {
    const f = find('keychain-access', '/usr/bin/security', ['security', 'find-generic-password', '-w', '-s', 'Slack Safe Storage'])!;
    expect(f.severity).toBe('high');
    expect(f.explanation).toMatch(/an app's Safe Storage encryption key/);
    expect(f.explanation).toMatch(/Electron/);
  });

  describe('probe edge cases', () => {
    const fires = (path: string, args: string[]) => findingsOf(path, args, { stdinIsPipe: true }).some(f => f.ruleId === 'shell-from-pipe');
    test('ruby rejects -V and -VV as invalid options and exits, so they do not fire', () => {
      expect(fires('/usr/bin/ruby', ['ruby', '-V'])).toBe(false);
      expect(fires('/usr/bin/ruby', ['ruby', '-VV'])).toBe(false);
    });
    test('probe letters inside python and perl clusters', () => {
      expect(fires('/usr/bin/python3', ['python3', '-uV'])).toBe(false);
      expect(fires('/usr/bin/perl', ['perl', '-wv'])).toBe(false);
      expect(fires('/usr/bin/python3', ['python3', '-u'])).toBe(true);
    });
    test('ruby -v - reads the piped script; perl -v - does not (perl prints and exits)', () => {
      expect(fires('/usr/bin/ruby', ['ruby', '-v', '-'])).toBe(true);
      expect(fires('/usr/bin/ruby', ['ruby', '-v'])).toBe(false);
      expect(fires('/usr/bin/perl', ['perl', '-v', '-'])).toBe(false);
    });
  });

  test('csrutil enable --without is a partial SIP disable, high, hedged', () => {
    const f = setting('/usr/bin/csrutil', ['csrutil', 'enable', '--without', 'debug'])!;
    expect(f.severity).toBe('high');
    expect(f.mitre).toEqual(['T1562.001']);
    expect(f.explanation).toMatch(/Recovery/);
    expect(setting('/usr/bin/csrutil', ['csrutil', 'enable'])).toBeUndefined();
  });
});

describe('spctl --disable naming, rule explanations, ruby and perl probes', () => {
  const findingsOf = (path: string, args: string[], o: Parameters<typeof apple>[2] = {}) =>
    allFindings(analyze(capture([proc('100:1', [apple(path, args, o)])])));
  const setting = (args: string[]) => findingsOf('/usr/sbin/spctl', ['spctl', ...args]).find(f => f.ruleId === 'security-setting-change');
  const fires = (path: string, args: string[]) => findingsOf(path, args, { stdinIsPipe: true }).some(f => f.ruleId === 'shell-from-pipe');

  test('spctl --disable on a named rule is med; unnamed, master and global stay high', () => {
    for (const args of [['--disable', '--label', 'X'], ['--disable', '--rule', '42'], ['--disable', '--path', '/Applications/X.app'], ['--disable', '/Applications/X.app']])
      expect(setting(args)!.severity, args.join(' ')).toBe('med');
    for (const args of [['--disable'], ['--disable', '--type', 'execute'], ['--master-disable'], ['--global-disable']])
      expect(setting(args)!.severity, args.join(' ')).toBe('high');
    expect(setting(['--disable', '--type', 'execute'])!.title).toBe('Tried to disable Gatekeeper rules');
    expect(setting(['--disable'])!.explanation).toMatch(/may have stopped the checks/);
  });

  test('rule-level explanations', () => {
    expect(RULES.find(r => r.id === 'security-setting-change')!.explanation).toMatch(/turn Gatekeeper off, change a Gatekeeper rule, or add an exception/);
    expect(RULES.find(r => r.id === 'keychain-access')!.explanation).toMatch(/an app's Safe Storage key \(Chromium-based browsers and Electron apps\)/);
    const f = findingsOf('/usr/bin/security', ['security', 'find-generic-password', '-w', '-s', 'Chrome Safe Storage']).find(x => x.ruleId === 'keychain-access')!;
    expect(f.explanation).toMatch(/Chromium-based browsers and Electron apps/);
  });

  test('ruby -v, alone or in a cluster, is a probe unless - follows, which reads the piped script', () => {
    expect(fires('/usr/bin/ruby', ['ruby', '-wv'])).toBe(false);
    expect(fires('/usr/bin/ruby', ['ruby', '-vw'])).toBe(false);
    expect(fires('/usr/bin/ruby', ['ruby', '-v'])).toBe(false);
    expect(fires('/usr/bin/ruby', ['ruby', '-wv', '-'])).toBe(true);
    expect(fires('/usr/bin/ruby', ['ruby', '-vw', '-'])).toBe(true);
    expect(fires('/usr/bin/ruby', ['ruby', '-vv', '-'])).toBe(true);
    expect(fires('/usr/bin/ruby', ['ruby', '-v', '-'])).toBe(true);
    expect(fires('/usr/bin/ruby', ['ruby', '-w'])).toBe(true);
  });
  test('ruby -h and -V, alone or in a cluster, stay hard probes', () => {
    expect(fires('/usr/bin/ruby', ['ruby', '-h', '-'])).toBe(false);
    expect(fires('/usr/bin/ruby', ['ruby', '-wh', '-'])).toBe(false);
    expect(fires('/usr/bin/ruby', ['ruby', '-vV', '-'])).toBe(false);
  });

  test('perl -i<ext> carries its value attached', () => {
    expect(fires('/usr/bin/perl', ['perl', '-i.bak'])).toBe(true);
    expect(fires('/usr/bin/perl', ['perl', '-ie'])).toBe(true);
  });
});

describe('uid-mismatch', () => {
  const T = '2026-11-12T00:00:00.000Z';
  const mm = (o: Partial<{ ruid: number; euid: number; rgid: number; egid: number; seq: number; imgIndex: number }> = {}) =>
    ({ ruid: 501, euid: 0, rgid: 20, egid: 20, seq: 1, time: T, imgIndex: 0, ...o });
  const one = (image: ReturnType<typeof img>, c?: ReturnType<typeof mm>) =>
    analyze(capture([proc('100:1', [image], c ? { credMismatches: [c] } : {})]));
  const finding = (a: ReturnType<typeof analyze>) => allFindings(a).find(f => f.ruleId === 'uid-mismatch');

  test('allow-listed ps is low and context-only', () => {
    const a = one(apple('/bin/ps', ['ps']), mm());
    expect(finding(a)?.severity).toBe('low');
    expect(a.queue.some(q => q.procId === '100:1')).toBe(false);
    expect(a.contextOnly.get('100:1')?.some(f => f.ruleId === 'uid-mismatch')).toBe(true);
  });
  test('unlisted platform binary is med and queued', () => {
    const a = one(apple('/usr/bin/foo', ['foo']), mm());
    expect(finding(a)?.severity).toBe('med');
    expect(a.queue.find(q => q.procId === '100:1')?.findings.map(f => f.ruleId)).toContain('uid-mismatch');
  });
  test('lookalike sudo is high', () => {
    const a = one(img({ path: '/tmp/sudo', signingId: 'com.apple.sudo', isPlatform: false }), mm());
    expect(finding(a)?.severity).toBe('high');
    expect(a.queue.find(q => q.procId === '100:1')?.severity).toBe('high');
  });
  test('a non-Apple binary is high', () => {
    expect(finding(one(img({ path: '/opt/x/tool', signingId: 'com.example.tool', teamId: 'ABCDE12345' }), mm()))?.severity).toBe('high');
  });
  test('evidence names the differing pair', () => {
    const ev = (o: Parameters<typeof mm>[0]) => finding(one(apple('/usr/bin/foo', ['foo']), mm(o)))!.evidence;
    expect(ev({ euid: 0, egid: 20 })).toBe('euid 0 ≠ ruid 501 (foo)');
    expect(ev({ euid: 501, egid: 80 })).toBe('egid 80 ≠ rgid 20 (foo)');
    expect(ev({ euid: 0, egid: 80 })).toBe('euid 0 ≠ ruid 501, egid 80 ≠ rgid 20 (foo)');
  });
  test('uses the image recorded with the mismatch', () => {
    const early = apple('/bin/zsh', ['zsh'], { seq: 1 });
    const late = img({ path: '/tmp/x', signingId: 'com.example.x', seq: 5, token: '100:1' });
    const p = proc('100:1', [early, late], { credMismatches: [mm({ seq: 5, imgIndex: 1 })] });
    expect(finding(analyze(capture([p])))?.severity).toBe('high');
    const p2 = proc('101:1', [early, late], { credMismatches: [mm({ seq: 5, imgIndex: 0 })] });
    expect(finding(analyze(capture([p2])))?.severity).toBe('med');
  });
  test('several images: the worst one grades the finding, and each distinct pair is named once', () => {
    const imgs = [apple('/usr/bin/crontab', ['crontab'], { seq: 1 }), apple('/bin/sh', ['sh', '-p'], { seq: 2 }), apple('/bin/sh', ['sh'], { seq: 3 })];
    const p = proc('100:1', imgs, { credMismatches: [mm({ imgIndex: 0 }), mm({ seq: 2, imgIndex: 1 }), mm({ seq: 3, imgIndex: 2 })] });
    const f = finding(analyze(capture([p])))!;
    expect(f.severity).toBe('med');
    expect(f.evidence).toBe('euid 0 ≠ ruid 501 (crontab); euid 0 ≠ ruid 501 (sh)');
  });
  const DROP = 'Running as root with a user\'s effective id: it dropped its privileges and can take them back. Common for system and vendor daemons acting for the logged-in user; context, not escalation.';
  const agentd = () => img({ path: '/Library/Agent/agentd', signingId: 'com.vendor.agentd', teamId: 'ABCDE12345' });
  test('a root process with a user\'s effective uid dropped its privileges: low, context-only, explained as a drop', () => {
    const a = one(agentd(), mm({ ruid: 0, euid: 501 }));
    const f = finding(a)!;
    expect(f.severity).toBe('low');
    expect(f.title).toBe('Dropped privileges');
    expect(f.explanation).toBe(DROP);
    expect(f.evidence).toBe('euid 501 ≠ ruid 0 (agentd)');
    expect(a.queue.some(q => q.procId === '100:1')).toBe(false);
  });
  test('a gid-only drop from root\'s group is a drop too, worded for the group', () => {
    const f = finding(one(agentd(), mm({ ruid: 501, euid: 501, rgid: 0, egid: 20 })))!;
    expect(f.severity).toBe('low');
    expect(f.title).toBe('Dropped privileges');
    expect(f.explanation).toBe('Its real group is wheel (gid 0) but its effective group is another one: it dropped its group privileges and can take them back. Context, not escalation.');
  });
  const MIXED_NOTE = 'Entries marked drop or root group are not climbs: root giving its privileges up, or root running with another group, is context. The grade comes from the others.';
  const ROOT_GROUP = 'Its real and effective user is root, so it already holds every privilege; a different effective group gives it nothing new. Context, not escalation.';
  test('a real-root process that gains wheel as its effective group is not an escalation', () => {
    const a = one(agentd(), mm({ ruid: 0, euid: 0, rgid: 20, egid: 0 }));
    const f = finding(a)!;
    expect(f.severity).toBe('low');
    expect(f.title).toBe('Root with another effective group');
    expect(f.explanation).toBe(ROOT_GROUP);
    expect(f.evidence).toBe('egid 0 ≠ rgid 20 (agentd)');
    expect(a.queue.some(q => q.procId === '100:1')).toBe(false);
  });
  test('a root group change next to a user climbing to root is graded as the climb', () => {
    const imgs = [img({ path: '/Library/Agent/agentd', signingId: 'com.vendor.agentd', seq: 1 }), img({ path: '/tmp/x', signingId: null, seq: 2 })];
    const p = proc('100:1', imgs, { credMismatches: [mm({ ruid: 0, euid: 0, rgid: 20, egid: 0 }), mm({ seq: 2, imgIndex: 1 })] });
    const f = finding(analyze(capture([p])))!;
    expect(f.severity).toBe('high');
    expect(f.title).toBe('Running with borrowed privileges');
    expect(f.evidence).toBe('egid 0 ≠ rgid 20 (agentd, root group); euid 0 ≠ ruid 501 (x)');
  });
  test('a user process gaining wheel as its effective group still climbs', () => {
    expect(finding(one(agentd(), mm({ ruid: 501, euid: 501, rgid: 20, egid: 0 })))!.severity).toBe('high');
  });
  test('a uid drop and a gid-only drop together are explained as the uid drop', () => {
    const imgs = [img({ path: '/Library/Agent/agentd', signingId: 'com.vendor.agentd', seq: 1 }), img({ path: '/Library/Agent/helper', signingId: 'com.vendor.helper', seq: 2 })];
    const p = proc('100:1', imgs, { credMismatches: [mm({ ruid: 501, euid: 501, rgid: 0, egid: 20 }), mm({ ruid: 0, euid: 501, seq: 2, imgIndex: 1 })] });
    expect(finding(analyze(capture([p])))!.explanation).toBe(DROP);
  });
  test('climbing to root from a user keeps its tier and explanation', () => {
    const f = finding(one(agentd(), mm({ ruid: 501, euid: 0 })))!;
    expect(f.severity).toBe('high');
    expect(f.title).toBe('Running with borrowed privileges');
    expect(f.explanation).toBe(RULES.find(r => r.id === 'uid-mismatch')!.explanation);
  });
  test('a drop and an escalation together: graded and explained as the escalation', () => {
    const imgs = [img({ path: '/Library/Agent/agentd', signingId: 'com.vendor.agentd', seq: 1 }), img({ path: '/tmp/x', signingId: null, seq: 2 })];
    const p = proc('100:1', imgs, { credMismatches: [mm({ ruid: 0, euid: 501 }), mm({ seq: 2, imgIndex: 1 })] });
    const f = finding(analyze(capture([p])))!;
    expect(f.severity).toBe('high');
    expect(f.title).toBe('Running with borrowed privileges');
    // The drop is marked in the evidence, and the explanation says why it does not count.
    expect(f.evidence).toBe('euid 501 ≠ ruid 0 (agentd, drop); euid 0 ≠ ruid 501 (x)');
    expect(f.explanation).toBe(`${RULES.find(r => r.id === 'uid-mismatch')!.explanation} ${MIXED_NOTE}`);
  });
  test('only escalations: no marks, no note', () => {
    const f = finding(one(agentd(), mm({ ruid: 501, euid: 0 })))!;
    expect(f.evidence).toBe('euid 0 ≠ ruid 501 (agentd)');
    expect(f.explanation).not.toContain(MIXED_NOTE);
  });
  test('an allow-listed low finding is queued when its process is in a flagged chain', () => {
    // top: allow-listed, and no other rule fires on it (ps would also be recon, which queues in a chain by itself).
    const child = (o = {}) => proc('100:1', [apple('/usr/bin/top', ['top'])], { credMismatches: [mm()], ...o });
    const alone = analyze(capture([child()]));
    expect(alone.queue.some(x => x.procId === '100:1')).toBe(false);
    expect(alone.contextOnly.get('100:1')?.map(f => f.ruleId)).toEqual(['uid-mismatch']);
    const parent = proc('200:1', [img({ path: '/tmp/dropper', signingId: null, token: '200:1' })], { credMismatches: [mm()] });
    const a = analyze(capture([parent, child({ originalParent: '200:1' })]));
    const q = a.queue.find(x => x.procId === '100:1');
    expect(q?.inFlaggedChain).toBe(true);
    expect(q?.findings.map(f => [f.ruleId, f.severity])).toEqual([['uid-mismatch', 'low']]);
  });
  test('no mismatch, no finding', () => {
    expect(finding(one(apple('/bin/ps', ['ps'])))).toBeUndefined();
  });
  test('cites T1548.001, which has a name', () => {
    const r = RULES.find(x => x.id === 'uid-mismatch')!;
    expect(r.mitre).toEqual(['T1548.001']);
    expect(MITRE_NAMES['T1548.001']).toBe('Abuse Elevation Control Mechanism: Setuid and Setgid');
  });
});
