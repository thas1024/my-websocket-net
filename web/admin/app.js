// The management page's driver.
//
// Four rules shape it:
//
//   * one call loads everything (`GET /api/state`), and every mutation re-reads
//     it, so the tables never disagree with the Hub;
//   * every mutation is a POST with a JSON body, so nothing an operator does here
//     can be triggered by a link somebody sent them;
//   * no inline HTML is ever built from Hub-supplied strings — cells are filled
//     with `textContent`, so a node id like `<img onerror=…>` is displayed rather
//     than executed;
//   * the rule form shows only the fields the chosen action reads. A rule matches
//     on *every* field it states, so an extra field is not harmless: it makes the
//     rule silently never match. Which is why the form hides what it does not use
//     and the submit handler never sends it.

const status = document.getElementById('status');

/// The last `/api/state` document. Kept so the service suggestions can follow the
/// node the operator is typing without another round trip.
let latest = { requests: [], nodes: [], acl: [], online: [] };

/// Writes the one status line: the Chinese text a person reads, plus a stable
/// token on `data-state` (the e2e suite matches the token, never the prose).
function say(text, kind) {
  status.textContent = text;
  status.className = kind ? `state ${kind}` : 'state';
  status.dataset.state = kind || 'idle';
}

async function api(path, body) {
  const options = body === undefined
    ? { credentials: 'same-origin' }
    : {
        method: 'POST',
        credentials: 'same-origin',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(body),
      };
  const response = await fetch(path, options);
  const text = await response.text();
  let parsed = null;
  try {
    parsed = text ? JSON.parse(text) : null;
  } catch {
    parsed = null;
  }
  if (!response.ok) {
    // A Hub answers JSON. Anything else — a proxy error page, a static host, a
    // wrong port — is markup, and markup pasted into the status line is worse
    // than the status code it came with.
    const detail = (parsed && parsed.error) || (text && !text.includes('<') ? text : '');
    throw new Error(detail || `HTTP ${response.status}`);
  }
  return parsed;
}

function cell(row, text, className) {
  const td = document.createElement('td');
  if (text !== undefined && text !== null) td.textContent = String(text);
  if (className) td.className = className;
  row.appendChild(td);
  return td;
}

function actionCell(row, label, onClick, danger) {
  const td = document.createElement('td');
  const button = document.createElement('button');
  button.textContent = label;
  if (danger) button.className = 'danger';
  button.addEventListener('click', async () => {
    button.disabled = true;
    try {
      await onClick();
    } catch (error) {
      say(String(error.message || error), 'bad');
      button.disabled = false;
    }
  });
  td.appendChild(button);
  row.appendChild(td);
}

function when(seconds) {
  if (!seconds) return '—';
  return new Date(seconds * 1000).toLocaleString();
}

function renderRequests(requests) {
  const body = document.getElementById('requests');
  body.replaceChildren();
  const pending = requests.filter((request) => request.status === 'pending');
  document.getElementById('requests-empty').hidden = pending.length > 0;
  for (const request of pending) {
    const row = document.createElement('tr');
    cell(row, request.node_id);
    cell(row, request.platform || '—');
    cell(row, request.note || '—');
    cell(row, when(request.created_at));
    const actions = document.createElement('td');
    const approve = document.createElement('button');
    approve.textContent = '批准';
    approve.addEventListener('click', async () => {
      approve.disabled = true;
      try {
        const reply = await api('/api/approve', { request_id: request.request_id });
        say(
          `已批准 ${request.node_id}（key ID ${reply.node.key_id}）；客户端会在下一次轮询时领取密钥`,
          'ok',
        );
        await refresh();
      } catch (error) {
        say(String(error.message || error), 'bad');
        approve.disabled = false;
      }
    });
    const deny = document.createElement('button');
    deny.textContent = '拒绝';
    deny.className = 'danger';
    deny.addEventListener('click', async () => {
      deny.disabled = true;
      try {
        await api('/api/deny', { request_id: request.request_id });
        say(`已拒绝 ${request.node_id}`, 'ok');
        await refresh();
      } catch (error) {
        say(String(error.message || error), 'bad');
        deny.disabled = false;
      }
    });
    actions.append(approve, document.createTextNode(' '), deny);
    row.appendChild(actions);
    body.appendChild(row);
  }
}

function renderNodes(nodes) {
  const body = document.getElementById('nodes');
  body.replaceChildren();
  document.getElementById('nodes-empty').hidden = nodes.length > 0;
  for (const node of nodes) {
    const row = document.createElement('tr');
    cell(row, node.node_id);
    cell(row, node.key_id);
    cell(row, when(node.approved_at));
    cell(row, node.note || '—');
    actionCell(
      row,
      '撤销',
      async () => {
        await api('/api/revoke', { node_id: node.node_id });
        say(`已撤销 ${node.node_id}`, 'ok');
        await refresh();
      },
      true,
    );
    body.appendChild(row);
  }
}

/// The live directory: one row per published service, so a node that publishes
/// three of them is three rows and the names are easy to copy into a rule.
///
/// A node with no services still gets a row. It is the case an operator is most
/// likely to be confused by — "the node is connected, why is nothing listed?" —
/// and an absent row would read as "not connected" instead of "connected, but
/// publishing nothing".
function renderOnline(online) {
  const body = document.getElementById('online');
  body.replaceChildren();
  let rows = 0;
  for (const node of online) {
    const services = node.services || [];
    if (!services.length) {
      const row = document.createElement('tr');
      cell(row, node.node_id);
      cell(row, '（在线，未发布服务）', 'muted');
      cell(row, '—');
      cell(row, '—');
      body.appendChild(row);
      rows += 1;
      continue;
    }
    for (const service of services) {
      const row = document.createElement('tr');
      cell(row, node.node_id);
      cell(row, service.service_name);
      cell(row, service.proto || '—');
      cell(row, service.revision ?? '—');
      body.appendChild(row);
      rows += 1;
    }
  }
  document.getElementById('online-empty').hidden = rows > 0;
}

function describe(rule) {
  const parts = [];
  if (rule.action === 'connect_service') {
    if (rule.node) parts.push(rule.node);
    if (rule.service) parts.push(rule.service);
  } else if (rule.action === 'connect_node_address') {
    if (rule.node) parts.push(`${rule.node} 的内网`);
    if (rule.host_cidr) parts.push(rule.host_cidr);
    if (rule.ports && rule.ports.length) parts.push(`端口 ${rule.ports.join(',')}`);
    if (rule.proto) parts.push(rule.proto);
  } else if (rule.action === 'connect_address') {
    if (rule.host_cidr) parts.push(rule.host_cidr);
    if (rule.ports && rule.ports.length) parts.push(`端口 ${rule.ports.join(',')}`);
    if (rule.proto) parts.push(rule.proto);
  } else if (rule.action === 'relay') {
    parts.push('仅中转能力');
  }
  return parts.length ? parts.join(' · ') : '—';
}

function renderAcl(rules) {
  const body = document.getElementById('acl');
  body.replaceChildren();
  rules.forEach((rule, index) => {
    const row = document.createElement('tr');
    cell(row, rule.caller);
    cell(row, rule.action);
    cell(row, describe(rule));
    cell(row, rule.allow ? '放行' : '拒绝');
    actionCell(
      row,
      '删除',
      async () => {
        await api('/api/acl/remove', { index });
        say('规则已删除', 'ok');
        await refresh();
      },
      true,
    );
    body.appendChild(row);
  });
}

// ---------------------------------------------------------------------------
// The rule form
// ---------------------------------------------------------------------------

const actionSelect = document.getElementById('acl-action');
const hint = document.getElementById('acl-hint');

/// What each action actually authorises, in the words an operator needs before
/// they pick it. The names in the `<select>` are translated for the same reason:
/// `connect_node_address` says nothing to someone who has not read DESIGN.md.
const HINTS = {
  connect_service:
    '让「调用方」能打开「目标节点」发布的那个服务。真实地址由发布方决定，调用方只能点名——这就是浏览器出口（web-exit）用的规则。',
  connect_node_address:
    '让「调用方」能访问「目标节点」视角里的原始地址。比命名服务危险：目标节点会替调用方拨它的内网，所以节点、网段、端口都要写。',
  connect_address:
    '让「调用方」经 Hub 或出口节点访问这些地址。SOCKS5 和 router 出口用的是这条；端口留空表示不限端口。',
  relay:
    '允许「调用方」当中间跳，替别人转发流量。这不授权任何目标——链上的每一跳和终点还要各自的规则。',
};

/// Shows only the fields the chosen action reads.
function syncAction() {
  const action = actionSelect.value;
  for (const group of document.querySelectorAll('.fields')) {
    group.hidden = group.dataset.for !== action;
  }
  hint.textContent = HINTS[action] || '';
}

/// Fills a `<datalist>` from a set of strings, sorted.
function fillList(id, values) {
  const list = document.getElementById(id);
  list.replaceChildren();
  for (const value of [...values].sort()) {
    const option = document.createElement('option');
    option.value = value;
    list.appendChild(option);
  }
}

/// Node suggestions: everyone currently connected plus everyone already admitted.
///
/// Both, because the two answer different questions. `online` is who can be a
/// target right now; `nodes` includes a node that is approved but temporarily
/// disconnected — and writing a rule for it ahead of time is normal.
function fillNodeOptions(state) {
  const ids = new Set();
  for (const node of state.online || []) ids.add(node.node_id);
  for (const node of state.nodes || []) ids.add(node.node_id);
  fillList('node-options', ids);
}

/// Service suggestions follow the target node being typed, because a service name
/// only means something together with its publisher. With no node typed, every
/// service name in the deployment is offered — enough to jog a memory, and the
/// operator still has to name the node.
function fillServiceOptions(state) {
  const node = document.getElementById('acl-node').value.trim();
  const names = new Set();
  for (const entry of state.online || []) {
    if (node && entry.node_id !== node) continue;
    for (const service of entry.services || []) names.add(service.service_name);
  }
  fillList('service-options', names);
}

/// Parses `22,443` into `[22, 443]`, or `null` when the field is empty.
///
/// Empty means "no port constraint", which is a real choice for
/// `connect_address` and a dangerous one for `connect_node_address` — so the
/// caller decides whether to allow it, not this function.
function portsOf(id) {
  const parts = document
    .getElementById(id)
    .value.split(',')
    .map((part) => part.trim())
    .filter((part) => part.length > 0);
  if (!parts.length) return null;
  const ports = parts.map(Number);
  for (const port of ports) {
    if (!Number.isInteger(port) || port < 1 || port > 65535) {
      throw new Error('端口必须是 1–65535 之间的整数，多个用逗号分隔');
    }
  }
  return ports;
}

/// Builds the rule from the fields the chosen action reads — and only those.
///
/// Throws with an explanation rather than sending something the Hub would either
/// reject or, worse, accept as a much broader rule than intended.
function readRule() {
  const action = actionSelect.value;
  const caller = document.getElementById('acl-caller').value.trim();
  if (!caller) throw new Error('先填调用方：这条规则是给谁用的');

  const rule = {
    caller,
    action,
    allow: document.getElementById('acl-allow').value === 'true',
  };

  if (action === 'connect_service') {
    const node = document.getElementById('acl-node').value.trim();
    const service = document.getElementById('acl-service').value.trim();
    if (!node || !service) {
      throw new Error('目标节点和服务名都要写：只写调用方会放通它可用的所有服务');
    }
    rule.node = node;
    rule.service = service;
  } else if (action === 'connect_node_address') {
    const node = document.getElementById('acl-node-addr').value.trim();
    const cidr = document.getElementById('acl-cidr-addr').value.trim();
    if (!node || !cidr) {
      throw new Error('目标节点和网段都要写：只写节点等于放通它的全部内网');
    }
    rule.node = node;
    rule.host_cidr = cidr;
    rule.ports = portsOf('acl-ports-addr');
    if (!rule.ports) {
      throw new Error('端口要写：只写网段等于放通这个网段的全部端口');
    }
    rule.proto = document.getElementById('acl-proto-addr').value || null;
  } else if (action === 'connect_address') {
    const cidr = document.getElementById('acl-cidr').value.trim();
    if (!cidr) throw new Error('目标网段要写，例如 0.0.0.0/0 或 10.0.0.0/8');
    rule.host_cidr = cidr;
    rule.ports = portsOf('acl-ports');
    rule.proto = document.getElementById('acl-proto').value || null;
  }

  return rule;
}

// ---------------------------------------------------------------------------
// Wiring
// ---------------------------------------------------------------------------

async function refresh() {
  latest = await api('/api/state');
  renderRequests(latest.requests || []);
  renderNodes(latest.nodes || []);
  renderOnline(latest.online || []);
  renderAcl(latest.acl || []);
  fillNodeOptions(latest);
  fillServiceOptions(latest);
}

actionSelect.addEventListener('change', syncAction);
document
  .getElementById('acl-node')
  .addEventListener('input', () => fillServiceOptions(latest));

document.getElementById('acl-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  let rule;
  try {
    rule = readRule();
  } catch (error) {
    say(String(error.message || error), 'bad');
    return;
  }
  try {
    await api('/api/acl/add', { rule });
    say('规则已添加，对下一次连接生效', 'ok');
    event.target.reset();
    syncAction();
    await refresh();
  } catch (error) {
    say(String(error.message || error), 'bad');
  }
});

syncAction();
refresh().then(
  () => say('已加载', 'ok'),
  (error) => say(String(error.message || error), 'bad'),
);
