import { observe } from './observe-session';

const vmName = /^[a-zA-Z0-9][a-zA-Z0-9_-]*$/;
const [guest, gateway, capture, ...extra] = process.argv.slice(2);
if (!guest || !gateway || !capture || extra.length || guest === gateway || !vmName.test(guest) || !vmName.test(gateway)) {
  process.stderr.write('Usage: node dist-observe/lab-observe.mjs GUEST GATEWAY NEW_CAPTURE.jsonl\n');
  process.exitCode = 2;
} else {
  observe(guest, gateway, capture).catch((error: unknown) => {
    process.stderr.write(`Observation failed: ${error instanceof Error ? error.message : String(error)}\n`);
    process.exitCode = 1;
  });
}
