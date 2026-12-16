// Verify the exact files served by the binary that this test starts.
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import path from 'node:path';
import { ROOT, startHub } from './lib/map-wire.mjs';
import { stopFixture } from './lib/fixture-process.cjs';

const digest = process.env.WSNET_WASM_SHA256;
if (!/^[a-f0-9]{64}$/.test(digest ?? '')) {
  throw new Error('Set WSNET_WASM_SHA256 to the expected build digest');
}
if (process.env.HUB_URL) throw new Error('This check requires a local Hub');
const exe = process.platform === 'win32' ? 'wsnet.exe' : 'wsnet';
process.env.HUB_EXE ??= path.join(ROOT, 'target/release', exe);
const hub = await startHub(18701, { config: 'web/e2e/hub.toml' });
try {
  const { stdout } = await promisify(execFile)(
    process.env.PYTHON ?? (process.platform === 'win32' ? 'python' : 'python3'),
    ['web/e2e/lib/check_assets.py', hub.spawnfile, digest],
    { cwd: ROOT, timeout: 60000 },
  );
  process.stdout.write(stdout);
} finally {
  await stopFixture(hub, 'asset Hub');
}
console.log('E2E OK: embedded assets match the build');
