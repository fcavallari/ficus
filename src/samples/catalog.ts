import amos from './data/amos.jsonl.gz?inline';
import banshee from './data/banshee.jsonl.gz?inline';
import heartbreaker from './data/heartbreaker.jsonl.gz?inline';
import koistealer from './data/koistealer.jsonl.gz?inline';
import rustdoor from './data/rustdoor.jsonl.gz?inline';

/**
 * A capture bundled with the page, for people to look at before they have one of their own. Each is a real eslogger
 * capture from the Ficus malware lab (a throwaway macOS VM on a fake internet, see lab/README.md), trimmed by
 * lab/make-samples.sh to the processes of the sample, the ones that started it, and the launch items. The data is a
 * gzip file held in the page as a data URI; it is unpacked in the browser, never fetched.
 */
export interface Sample {
  id: string;
  title: string;
  /** What kind of malware, in two or three words. */
  kind: string;
  /** Where the lab got it. */
  source: string;
  /** What it did in the lab, in plain words. */
  story: string;
  /** What to open first, and why. */
  lookAt: string[];
  /** The capture: a gzip file as a `data:` URI. */
  data: string;
}

export const SAMPLES: Sample[] = [
  {
    id: 'heartbreaker',
    title: 'HeartBreaker',
    kind: 'Ransomware',
    source: 'objective-see/malware',
    story: 'Encrypted every file in Downloads in about a second, renamed each one to end in .heartbreaker, wrote a ransom note and a launch agent, then ran curl piped into sh to install Rust.',
    lookAt: [
      'The “Many files renamed to one new extension” row: fifteen renames in a fraction of a second.',
      'The launch agent it registered to run again at login.',
      'The shell that read its commands from a pipe: what curl … | sh looks like here.',
    ],
    data: heartbreaker,
  },
  {
    id: 'amos',
    title: 'AMOS',
    kind: 'Stealer',
    source: 'MalwareBazaar',
    story: 'In under a second it read the Chrome keychain key, copied browser, wallet and Notes files into a temporary folder, zipped them, posted the archive to a bare IP address and fetched a second stage.',
    lookAt: [
      'The credential-store row: what was staged, and where.',
      'The archive and the upload (“Local file sent to a server”) that follow it.',
      'The Tree, to see every step hang from one shell.',
    ],
    data: amos,
  },
  {
    id: 'rustdoor',
    title: 'RustDoor',
    kind: 'Backdoor',
    source: 'MalwareBazaar',
    story: 'Cloned the whole home folder, SSH key and cloud credentials included, into a hidden folder in about a second, then stayed running and called its server every fifteen seconds.',
    lookAt: [
      'The “Credential store copied” row: a copy away from the folder its tool keeps it in.',
      'What it did, in the detail pane: the clone events (copies) with their source and destination.',
      'How little else it does: a backdoor is mostly quiet.',
    ],
    data: rustdoor,
  },
  {
    id: 'koistealer',
    title: 'KoiStealer',
    kind: 'Stealer, in a loop',
    source: 'objective-see/malware',
    story: 'Looped 528 times on a fake password helper that kept crashing, each time checking an empty password with dscl. The queue shows the loop as three rows, not a thousand.',
    lookAt: [
      'The rows marked ×528 and ×527: identical processes grouped, with a list of the members.',
      'Press c on a grouped row: one verdict covers all of them.',
      'The password check (dscl -authonly) that it tried every time.',
    ],
    data: koistealer,
  },
  {
    id: 'banshee',
    title: 'Banshee',
    kind: 'Stealer that quit',
    source: 'MalwareBazaar',
    story: 'Closed Terminal, asked the Mac what model it was and how much memory it had, saw it was a virtual machine and exited in a third of a second. It stole nothing here.',
    lookAt: [
      'The recon commands, close together: this is a check, not a theft.',
      'How short its life is, in the Timeline.',
      'The Coverage line: what a capture can and cannot show.',
    ],
    data: banshee,
  },
];

/** The name of the session a sample opens in. */
export const sampleSessionName = (s: Sample): string => `Sample: ${s.title}`;

/** The sample a session was opened for, from its name, or undefined for any other session. */
export const sampleForSession = (name: string): Sample | undefined => SAMPLES.find(s => sampleSessionName(s) === name);

/** The bytes of a `data:` URI's base64 payload. */
function fromDataUri(uri: string): Uint8Array {
  const bin = atob(uri.slice(uri.indexOf(',') + 1));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return bytes;
}

async function gunzip(bytes: Uint8Array): Promise<Uint8Array<ArrayBuffer>> {
  const source = new ReadableStream<Uint8Array>({ start(c) { c.enqueue(bytes); c.close(); } });
  // The cast only quiets the DOM typings (a stream of BufferSource against one of Uint8Array); the bytes are the same.
  const gz = new DecompressionStream('gzip') as unknown as ReadableWritablePair<Uint8Array, Uint8Array>;
  const reader = source.pipeThrough(gz).getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    chunks.push(value);
    total += value.length;
  }
  const out = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) { out.set(c, at); at += c.length; }
  return out;
}

/** The sample as the file a person would have dropped: `<id>.jsonl`, unpacked from the page. */
export async function sampleFile(s: Sample): Promise<File> {
  return new File([await gunzip(fromDataUri(s.data))], `${s.id}.jsonl`, { type: 'application/x-ndjson' });
}
