// Use an isolated Chromium installed for testing, never an existing user profile.
const { chromium } = require('playwright-core');

async function launchExtension(directory) {
  const installed = process.env.WSNET_CHROMIUM;
  const browser = installed
    ? { executablePath: installed, headless: true, ignoreDefaultArgs: ['--disable-extensions'] }
    : { channel: 'msedge', headless: false };
  const context = await chromium.launchPersistentContext('', {
    ...browser,
    args: [
      `--disable-extensions-except=${directory}`,
      `--load-extension=${directory}`,
      ...(!installed ? ['--disable-features=DisableLoadExtensionCommandLineSwitch'] : []),
      '--no-first-run',
      '--no-default-browser-check',
      '--no-proxy-server',
      '--host-resolver-rules=MAP trust.test 127.0.0.1',
    ],
  });
  try {
    const extension = worker => worker.url().startsWith('chrome-extension://')
      && new URL(worker.url()).pathname === '/background.js';
    const worker = context.serviceWorkers().find(extension) ??
      await context.waitForEvent('serviceworker', { predicate: extension, timeout: 8000 });
    console.log('test browser:', context.browser()?.version(), 'worker:', worker.url());
    return { context, id: new URL(worker.url()).host };
  } catch (error) {
    await context.close();
    throw new Error('extension worker did not start', { cause: error });
  }
}

module.exports = { launchExtension };
