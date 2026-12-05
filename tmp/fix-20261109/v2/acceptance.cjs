const fs = require('node:fs');
const path = require('node:path');
const { spawn, execFileSync } = require('node:child_process');
const out = __dirname;
const exe = 'C:/Users/Administrator/wsnet/wsnet.exe';
const python = 'C:/Users/Administrator/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe';
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const now = () => Date.now() / 1000;
const results = { phases: [], kind: 'same-executor-live-acceptance' };
const save = () => fs.writeFileSync(path.join(out, 'phases.json'), JSON.stringify(results.phases, null, 2));
function run(cmd, args, name) {
  return new Promise((resolve, reject) => {
    const fd = fs.openSync(path.join(out, name + '.log'), 'wx');
    const child = spawn(cmd, args, { windowsHide: true, stdio: ['ignore', fd, fd] });
    child.on('error', reject);
    child.on('exit', code => {
      fs.closeSync(fd);
      fs.writeFileSync(path.join(out, name + '.exit'), String(code));
      resolve(code);
    });
  });
}
function status(name) {
  const text = execFileSync(exe, ['status', '--json'], {
    windowsHide: true, encoding: 'utf8', timeout: 10000
  });
  fs.writeFileSync(path.join(out, name + '.json'), text);
  fs.writeFileSync(path.join(out, name + '.exit'), '0');
  return JSON.parse(text);
}
const ready = value => value.hubs.some(hub => hub.hub_id === 'hub-a' && hub.state === 'ready');
(async () => {
  let phase = { name: 'browser-baseline', start: now(), end: 0 };
  results.phases.push(phase); save();
  results.browserExit = await run(process.execPath, [path.join(out, 'browser-baseline.cjs')], 'browser');
  phase.end = now(); save();
  if (results.browserExit !== 0) throw Error('browser baseline failed');
  phase = { name: 'client-startup', start: now(), end: 0 };
  results.phases.push(phase); save();
  const stdout = fs.openSync(path.join(out, 'client.stdout.log'), 'wx');
  const stderr = fs.openSync(path.join(out, 'client.stderr.log'), 'wx');
  const env = { ...process.env, RUST_LOG: 'info' };
  delete env.WSNET_A1_CLOSE_DIAG;
  const client = spawn(exe, ['run', '--config', 'C:/Users/Administrator/wsnet/client.toml'], {
    cwd: 'C:/Users/Administrator/wsnet', windowsHide: true, detached: true,
    stdio: ['ignore', stdout, stderr], env
  });
  client.on('error', error => { console.error(error); process.exitCode = 1; });
  results.clientPid = client.pid;
  client.unref(); fs.closeSync(stdout); fs.closeSync(stderr);
  fs.writeFileSync(path.join(out, 'client.pid'), String(client.pid));
  for (let i = 0; i < 40; i++) {
    await sleep(1000);
    try { results.initialStatus = status('client-initial-status'); } catch {}
    if (results.initialStatus && ready(results.initialStatus)) break;
  }
  if (!results.initialStatus || !ready(results.initialStatus)) throw Error('Client not Ready in 40s');
  phase.end = now(); save();
  phase = { name: 'client-idle', start: now(), end: 0 };
  results.phases.push(phase); save();
  console.log('Client Ready; beginning unchanged 120s idle', JSON.stringify(results.initialStatus));
  for (let i = 0; i < 120; i++) await sleep(1000);
  results.afterIdle = status('client-after-idle');
  phase.end = now(); save();
  if (!ready(results.afterIdle) || results.afterIdle.counters.streams_open !== 0) throw Error('idle state failed');
  console.log('Idle passed; beginning original 20-round byte-exact business driver');
  results.businessExit = await run(python, [path.join(out, 'business-curl.py')], 'business');
  // The unchanged driver owns the active phase; reload its saved phase list.
  results.phases = JSON.parse(fs.readFileSync(path.join(out, 'phases.json'), 'utf8'));
  await sleep(3000);
  results.finalStatus = status('client-final-status');
  results.passed = results.businessExit === 0 && ready(results.finalStatus)
    && results.finalStatus.counters.streams_open === 0;
  if (!results.passed) process.exitCode = 1;
})().catch(error => {
  results.error = String(error);
  process.exitCode = 1;
}).finally(() => {
  results.ended = now();
  fs.writeFileSync(path.join(out, 'acceptance.json'), JSON.stringify(results, null, 2));
  console.log(JSON.stringify(results));
});
