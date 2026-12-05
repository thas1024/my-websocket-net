// Diagnostic: does the disguised build's offscreen document load its wasm core?
const path = require('node:path');
const { chromium } = require('playwright-core');

const EXT = path.resolve(process.env.EXT_DIR ?? 'build/extension-disguise');

(async () => {
  const ctx = await chromium.launchPersistentContext('', {
    channel: 'msedge',
    headless: false,
    args: [
      `--disable-extensions-except=${EXT}`,
      `--load-extension=${EXT}`,
      '--disable-features=DisableLoadExtensionCommandLineSwitch',
      '--no-first-run',
      '--no-default-browser-check',
      '--no-proxy-server',
    ],
  });
  let [worker] = ctx.serviceWorkers();
  if (!worker) worker = await ctx.waitForEvent('serviceworker', { timeout: 10000 });
  const id = new URL(worker.url()).host;
  console.log('extension id:', id);

  const page = await ctx.newPage();
  page.on('console', (m) => console.log(`[console:${m.type()}]`, m.text()));
  page.on('pageerror', (e) => console.log('[pageerror]', e.message));

  await page.goto(`chrome-extension://${id}/offscreen.html`);
  await page.waitForTimeout(500);

  const result = await page.evaluate(async () => {
    try {
      const mod = await import('./pkg/engine.js');
      if (typeof mod.default === 'function') await mod.default();
      return `import ok, exports=${Object.keys(mod).join(',')}`;
    } catch (error) {
      return `import failed: ${error && error.message}`;
    }
  });
  console.log('wasm:', result);

  const bridge = await page.evaluate(() => ({
    bridge: typeof window.__x,
    hasArm: typeof window.addEventListener,
  }));
  console.log('page:', JSON.stringify(bridge));

  await ctx.close();
})();
