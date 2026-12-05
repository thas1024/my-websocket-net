// wsnet Exit Arm — popup UI.
//
// This is where the origin grant happens (§10.3). The arm is a CORS-exempt
// proxy for whatever origin drives it, so the grant has to come from a place a
// web page cannot reach: this popup runs in the extension's own context and
// reads the tab's origin from `chrome.tabs`, not from the page's claims.

'use strict';

const $ = (id) => document.getElementById(id);

/** The tab this popup should speak about, plus its web origin. */
async function activeTab() {
  const web = (tab) => {
    try {
      const url = new URL(tab?.url ?? '');
      return url.protocol === 'http:' || url.protocol === 'https:' ? url.origin : null;
    } catch {
      return null;
    }
  };
  // Normal case: the popup is an overlay over the active tab.
  const [active] = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
  if (web(active)) return { id: active.id, origin: web(active) };
  // Opened as a plain tab (or the active tab is not a web page): name the most
  // recently used web page instead of this popup's own URL.
  const tabs = await chrome.tabs.query({});
  const candidates = tabs
    .filter((tab) => web(tab))
    .sort((a, b) => (b.lastAccessed ?? 0) - (a.lastAccessed ?? 0));
  return candidates.length
    ? { id: candidates[0].id, origin: web(candidates[0]) }
    : { id: null, origin: null };
}

/** The host part of a dial address, for a one-line "last target". */
function hostOf(addr) {
  try {
    return new URL(addr).host;
  } catch {
    return String(addr ?? '—');
  }
}

/// The arm's state in one tab: connected (a Port is open), paired (the portal
/// said hello), and how much has actually gone through it. `pair` is not a
/// credential — it is this tab's portal telling the worker "my arm is up" — but
/// it is the difference between "trusted" and "in use", which is exactly what
/// someone opening this popup wants to know.
async function renderArm(tabId) {
  const state = $('arm-state');
  const detail = $('arm-detail');
  let arm = { connected: false };
  if (tabId !== null && tabId !== undefined) {
    try {
      arm = (await chrome.runtime.sendMessage({ op: 'ARM_STATE', tabId })) ?? arm;
    } catch {
      /* worker asleep or extension reloading — leave the last reading */
      return;
    }
  }
  if (!arm.connected) {
    state.textContent = '本标签页未连接';
    state.className = 'state';
    state.dataset.state = 'disconnected';
    detail.textContent =
      '门户还没有在本标签页打开出口臂。打开门户并按“连接”；一个只被信任、从未配对的页面看起来也是这样。';
    return;
  }
  state.textContent = arm.paired ? '已配对——本标签页可以发起请求' : '已连接，尚未配对';
  state.className = arm.paired ? 'state ok' : 'state warn';
  state.dataset.state = arm.paired ? 'paired' : 'connected';
  detail.textContent = arm.dials
    ? `已有 ${arm.dials} 次请求经过出口臂 · 最近：${hostOf(arm.lastTarget)}`
    : '已连接，还没有发起过请求';
}

/// The session that outlives tabs. Worth a card of its own because it is the
/// only thing here that is *not* about this tab: when it runs, the portal tab is
/// only a launcher, and closing it changes nothing.
async function renderBackground() {
  const state = $('bg-state');
  const detail = $('bg-detail');
  const stop = $('bg-stop');
  let reply;
  try {
    reply = await chrome.runtime.sendMessage({ op: 'CTL', payload: { op: 'session.status' } });
  } catch {
    return; // worker asleep — the next tick will catch up
  }
  const status = reply?.status;
  const active = Boolean(status && (status.running || (status.state && status.state !== 'idle')));
  if (!active) {
    state.textContent = '未运行';
    state.className = 'state';
    state.dataset.state = 'none';
    detail.textContent =
      '会话现在活在门户标签页里。在那里按“在后台运行”，标签页关闭后它才会继续活着。';
    stop.hidden = true;
    return;
  }
  state.textContent = status.running ? `正在以“${status.nodeId}”运行` : status.state;
  state.className = status.running ? 'state ok' : 'state warn';
  state.dataset.state = status.running ? 'running' : 'connecting';
  detail.textContent = [status.exitState, reply.autostart ? '随浏览器启动自动恢复' : '']
    .filter(Boolean)
    .join(' · ');
  stop.hidden = false;
  stop.onclick = async () => {
    stop.disabled = true;
    await chrome.runtime.sendMessage({ op: 'CTL', payload: { op: 'session.stop' } });
    stop.disabled = false;
    await renderBackground();
  };
}

async function state() {
  return chrome.runtime.sendMessage({ op: 'LIST' });
}

function row(origin, label, primary, onClick) {
  const li = document.createElement('li');
  const span = document.createElement('span');
  span.className = 'origin';
  span.textContent = origin;
  const btn = document.createElement('button');
  btn.textContent = label;
  if (primary) btn.className = 'primary';
  btn.addEventListener('click', async () => {
    btn.disabled = true;
    await onClick();
    await render();
  });
  li.append(span, btn);
  return li;
}

async function render() {
  const { id: tabId, origin: here } = await activeTab();
  const { trusted, pending } = await state();
  const isLocal =
    here !== null &&
    ['127.0.0.1', 'localhost', 'portal.local', '[::1]', '::1'].includes(
      new URL(here).hostname,
    );

  // ---- this tab
  $('here').textContent = here ?? '不是网页';
  const hereState = $('here-state');
  const hereBtn = $('here-btn');
  hereBtn.hidden = true;
  if (here === null) {
    hereState.textContent = '先在标签页里打开门户，再重新打开本弹窗。';
    hereState.className = 'state';
    hereState.dataset.state = 'not-a-page';
  } else if (isLocal) {
    hereState.textContent = '始终受信任——本机';
    hereState.className = 'state ok';
    hereState.dataset.state = 'local';
  } else if (trusted.includes(here)) {
    hereState.textContent = '已受信任——门户可以使用出口臂';
    hereState.className = 'state ok';
    hereState.dataset.state = 'trusted';
    hereBtn.hidden = false;
    hereBtn.textContent = '撤销';
    hereBtn.className = '';
    hereBtn.onclick = async () => {
      hereBtn.disabled = true;
      await chrome.runtime.sendMessage({ op: 'REVOKE', origin: here });
      await render();
    };
  } else {
    hereState.textContent = '未受信任——门户会提示本站点不受信任';
    hereState.className = 'state warn';
    hereState.dataset.state = 'untrusted';
    hereBtn.hidden = false;
    hereBtn.textContent = '信任本站点';
    hereBtn.className = 'primary';
    hereBtn.onclick = async () => {
      hereBtn.disabled = true;
      await chrome.runtime.sendMessage({ op: 'GRANT', origin: here });
      await render();
    };
  }

  // ---- requested access (origins that tried to pair and were refused)
  const list = $('pending');
  list.textContent = '';
  const waiting = pending.filter((origin) => !trusted.includes(origin));
  $('pending-empty').hidden = waiting.length > 0;
  for (const origin of waiting) {
    list.append(
      row(origin, '信任', true, () =>
        chrome.runtime.sendMessage({ op: 'GRANT', origin }),
      ),
    );
  }

  // ---- trusted sites
  const granted = $('trusted');
  granted.textContent = '';
  $('trusted-empty').hidden = trusted.length > 0;
  for (const origin of trusted) {
    granted.append(
      row(origin, '撤销', false, () =>
        chrome.runtime.sendMessage({ op: 'REVOKE', origin }),
      ),
    );
  }

  // ---- exit arm in this tab (kept out of `render`'s list rebuilds)
  await renderArm(tabId);
  await renderBackground();
  return tabId;
}

let currentTab = null;
let tickNo = 0;
async function tick() {
  // Only the two live cards are polled. Rebuilding the lists on a timer would
  // swap the button out from under a click, so those are rendered once and
  // after actions. The background session changes on the scale of seconds, so
  // it is polled every third tick — the arm is the one that needs to feel live.
  if (currentTab !== null) await renderArm(currentTab);
  if (tickNo++ % 3 === 0) await renderBackground();
}

render().then((tabId) => {
  currentTab = tabId;
  const timer = setInterval(tick, 700);
  window.addEventListener('unload', () => clearInterval(timer));
});
