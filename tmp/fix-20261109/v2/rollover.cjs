const fs = require('node:fs');
const path = require('node:path');
const { spawn, execFileSync } = require('node:child_process');
const out = __dirname;
const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
const exe = 'C:/Users/Administrator/wsnet/wsnet.exe';
const python = 'C:/Users/Administrator/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe';
function status(name) {
  const text = execFileSync(exe, ['status', '--json'], { windowsHide: true, encoding: 'utf8', timeout: 10000 });
  fs.writeFileSync(path.join(out, name + '.json'), text);
  fs.writeFileSync(path.join(out, name + '.exit'), '0');
  return JSON.parse(text);
}
(async () => {
  const before = status('client-before-natural-rollover');
  let log, auth, expiry;
  const deadline = Date.now() + 600000;
  while (true) {
    log = fs.readFileSync(path.join(out, 'client.stderr.log'), 'utf8');
    auth = log.split('\n').filter(line => line.includes('wsnet hub session authenticated'));
    expiry = log.split('\n').filter(line => line.includes('the authenticated session lifetime expired'));
    if (expiry.length && auth.length >= 2) break;
    if (Date.now() >= deadline) throw Error('natural rollover did not finish inside the observation bound');
    await sleep(2000);
  }
  await sleep(1000);
  const after = status('client-after-natural-rollover');
  if (!after.hubs.some(hub => hub.hub_id === 'hub-a' && hub.state === 'ready'))
    throw Error('Client is not Ready after rollover');
  const times = { firstAuth: auth[0].split(' ')[0], expired: expiry[0].split(' ')[0], reauth: auth[1].split(' ')[0] };
  const result = { before, after, times,
    lifetimeSeconds: (Date.parse(times.expired) - Date.parse(times.firstAuth)) / 1000,
    reauthSeconds: (Date.parse(times.reauth) - Date.parse(times.expired)) / 1000 };
  fs.writeFileSync(path.join(out, 'natural-rollover.json'), JSON.stringify(result, null, 2));
  console.log('Natural rollover observed', JSON.stringify(times));
  const business = path.join(out, 'rollover-business');
  fs.mkdirSync(business);
  fs.copyFileSync(path.join(out, 'business-curl.py'), path.join(business, 'business-curl.py'));
  fs.writeFileSync(path.join(business, 'phases.json'), '[]');
  const fd = fs.openSync(path.join(business, 'business.log'), 'wx');
  const code = await new Promise((resolve, reject) => {
    const child = spawn(python, [path.join(business, 'business-curl.py')], {
      windowsHide: true, stdio: ['ignore', fd, fd]
    });
    child.on('error', reject);
    child.on('exit', resolve);
  });
  fs.closeSync(fd);
  fs.writeFileSync(path.join(business, 'business.exit'), String(code));
  result.businessExit = code;
  result.finalStatus = status('client-final-after-rollover-business');
  result.passed = code === 0 && result.finalStatus.counters.streams_open === 0
    && result.finalStatus.hubs.some(hub => hub.hub_id === 'hub-a' && hub.state === 'ready');
  fs.writeFileSync(path.join(out, 'natural-rollover.json'), JSON.stringify(result, null, 2));
  console.log(JSON.stringify(result));
  if (!result.passed) process.exitCode = 1;
})().catch(error => { console.error(error); process.exitCode = 1; });
