// 一次性验证：打开管理页，确认字段按动作切换、目录候选已填充、控制台无报错。
const { chromium } = require('playwright');

const BASE = 'http://192.168.100.71:18444/';

(async () => {
  const browser = await chromium.launch({ channel: 'msedge' });
  const context = await browser.newContext({
    httpCredentials: { username: 'admin', password: process.env.ADMIN_KEY },
    viewport: { width: 1280, height: 1200 },
  });
  const page = await context.newPage();
  const errors = [];
  page.on('console', (message) => {
    if (message.type() === 'error') errors.push(message.text());
  });
  page.on('pageerror', (error) => errors.push(String(error)));

  await page.goto(BASE, { waitUntil: 'networkidle' });
  await page.waitForTimeout(700);
  await page.screenshot({ path: 'tmp/admin-1-default.png', fullPage: true });

  const shown = () =>
    page.locator('.fields').evaluateAll((groups) =>
      groups.filter((group) => !group.hidden).map((group) => group.dataset.for),
    );

  const byService = await shown();
  await page.selectOption('#acl-action', 'connect_address');
  await page.waitForTimeout(200);
  const byAddress = await shown();
  await page.screenshot({ path: 'tmp/admin-2-address.png', fullPage: true });

  await page.selectOption('#acl-action', 'relay');
  await page.waitForTimeout(200);
  const byRelay = await shown();
  await page.screenshot({ path: 'tmp/admin-3-relay.png', fullPage: true });

  await page.selectOption('#acl-action', 'connect_node_address');
  await page.waitForTimeout(200);
  const byNodeAddr = await shown();

  // 服务候选应跟随目标节点：先填 netease-mac，再看候选。
  await page.selectOption('#acl-action', 'connect_service');
  await page.fill('#acl-node', 'netease-mac');
  await page.waitForTimeout(300);
  const servicesForNode = await page
    .locator('#service-options option')
    .evaluateAll((options) => options.map((option) => option.value));
  const nodeOptions = await page
    .locator('#node-options option')
    .evaluateAll((options) => options.map((option) => option.value));

  const onlineRows = await page.locator('#online tr').count();
  const aclRows = await page.locator('#acl tr').count();
  const hint = await page.locator('#acl-hint').textContent();

  console.log(
    JSON.stringify(
      {
        fieldsShown: { byService, byAddress, byRelay, byNodeAddr },
        nodeOptions,
        servicesForNode,
        onlineRows,
        aclRows,
        hintLength: (hint || '').length,
        errors,
      },
      null,
      2,
    ),
  );
  await browser.close();
})();
