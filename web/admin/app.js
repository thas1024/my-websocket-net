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

// ---------------------------------------------------------------------------
// Configuration management
// ---------------------------------------------------------------------------

/// `GET /api/config` answers with three documents: the TOML bootstrap, the
/// merged effective configuration, and the overlay that produced the difference.
///
/// The page's job is to make the *difference* editable and the *bootstrap*
/// legible. A field is writable exactly when the overlay has a key for it; every
/// other field is shown with its value and tagged `TOML 固定`, because a page that
/// offers an input the daemon will ignore is worse than one that says no.
let configData = null;
let activeTab = 'effective';
/// Working copy of the overlay.
///
/// Saved as a whole document, never as a patch: the overlay is a single JSON
/// file, so posting only the fields on screen would delete the ones the page
/// did not render.
let pending = {};
let saving = false;

const configSection = document.getElementById('config-section');
const configBody = document.getElementById('config-body');
const configSaveStatus = document.getElementById('config-save-status');
const configDirtyLabel = document.getElementById('config-dirty');
const configSaveButton = document.getElementById('config-save');
const configResetButton = document.getElementById('config-reset');

/// Field path → overlay key.
///
/// Two tables, chosen by the document's `kind`, because the two overlays are
/// different Rust structs: the Hub has no `acl` override (its rules are added
/// through the ACL form, which applies immediately) and the client has no
/// `server.*` at all. A shared table would put an editor on the Hub page for a
/// key `HubOverlay` does not have — and since the overlay is written as a whole
/// document, that key would be refused at the API and the operator would see a
/// save that changed nothing.
///
/// Every value must exist in `HubOverlay` or `ClientOverlay` in
/// `crates/wsnet-config`; a path absent from its table is a field the page shows
/// as `TOML 固定`.
const HUB_OVERLAY_KEYS = {
  'server.relay_allow': 'relay_allow',
  'server.decoy_site': 'decoy_site',
  'server.portal': 'portal',
  'server.flow_window_bytes': 'flow_window_bytes',
  'server.session_window_bytes': 'session_window_bytes',
  'server.gate.key': 'gate_key',
  'server.gate.protect_portal': 'gate_protect_portal',
  'server.gate.enter': 'gate_enter',
  'server.gate.expose_peers': 'gate_expose_peers',
  'server.enroll.enabled': 'enroll_enabled',
  'server.enroll.auto_approve': 'enroll_auto_approve',
  'server.enroll.ttl_secs': 'enroll_ttl_secs',
  'server.admin.allow_from': 'admin_allow_from',
  'server.admin.cookie_ttl_secs': 'admin_cookie_ttl_secs',
  'server.downloads': 'downloads',
};

const CLIENT_OVERLAY_KEYS = {
  'client.socks_listen': 'socks_listen',
  'client.allow_from': 'allow_from',
  'client.allow_node_address': 'allow_node_address',
  'client.relay_forward': 'relay_forward',
  'client.udp_enabled': 'udp_enabled',
  'client.udp_max_payload_bytes': 'udp_max_payload_bytes',
  'client.udp_queue_ttl_ms': 'udp_queue_ttl_ms',
  'client.carrier': 'carrier',
  'servers': 'servers',
  'services': 'services',
  'forwards': 'forwards',
  'acl': 'acl',
  'router': 'router',
  'http_inbound.listen': 'http_inbound_listen',
  'http_inbound.listen_tls': 'http_inbound_listen_tls',
  'http_inbound.allow_from': 'http_inbound_allow_from',
  'browser_exit.http_ports': 'browser_exit_http_ports',
  'browser_exit.max_body_bytes': 'browser_exit_max_body_bytes',
  'browser_exit.ws': 'browser_exit_ws',
  'transport.data_fallback': 'transport_data_fallback',
  'transport.max_candidates': 'transport_max_candidates',
  'transport.resume_grace_secs': 'transport_resume_grace_secs',
  'transport.flow_window_bytes': 'transport_flow_window_bytes',
  'transport.session_window_bytes': 'transport_session_window_bytes',
  'transport.user_agent': 'transport_user_agent',
  'transport.padding_max_bytes': 'transport_padding_max_bytes',
  'transport.page_load_prefix': 'transport_page_load_prefix',
  'decoy': 'decoy',
};

function overlayKeyFor(path) {
  const table = configData && configData.kind === 'client' ? CLIENT_OVERLAY_KEYS : HUB_OVERLAY_KEYS;
  const key = table[path];
  return typeof key === 'string' ? key : null;
}

function configSay(text, kind) {
  if (!configSaveStatus) return;
  configSaveStatus.textContent = text;
  configSaveStatus.className = kind ? `config-status ${kind}` : 'config-status muted';
}

function cloneJson(value) {
  return value === undefined || value === null ? value : JSON.parse(JSON.stringify(value));
}

async function loadConfig() {
  try {
    configData = await api('/api/config');
  } catch (error) {
    // An older Hub build has no config endpoint; there is nothing to manage.
    configSection.hidden = true;
    return;
  }
  configSection.hidden = false;
  pending = cloneJson(configData.overlay) || {};
  const pathDisplay = document.getElementById('overlay-path-display');
  if (pathDisplay) {
    pathDisplay.textContent = configData.overlay_path || '(没有 overlay 路径，不能保存)';
  }
  const kindDisplay = document.getElementById('config-kind');
  if (kindDisplay) {
    kindDisplay.textContent = configData.kind === 'client'
      ? '本机客户端 · client.toml'
      : 'Hub · server.toml';
  }
  renderConfig();
  syncSaveBar();
}

function pendingCount() {
  return Object.keys(pending).filter((key) => pending[key] !== undefined).length;
}

function dirtyCount() {
  const original = (configData && configData.overlay) || {};
  const keys = new Set([...Object.keys(original), ...Object.keys(pending)]);
  let changed = 0;
  for (const key of keys) {
    const before = original[key];
    const after = pending[key];
    if (after === undefined) {
      if (before !== undefined) changed += 1;
      continue;
    }
    if (JSON.stringify(before) !== JSON.stringify(after)) changed += 1;
  }
  return changed;
}

function syncSaveBar() {
  const changed = dirtyCount();
  if (configDirtyLabel) {
    configDirtyLabel.textContent = changed === 0
      ? `当前 overlay 有 ${pendingCount()} 项覆盖`
      : `${changed} 项未保存`;
    configDirtyLabel.className = changed === 0 ? 'config-dirty muted' : 'config-dirty pending';
  }
  const writable = Boolean(configData && configData.overlay_path);
  if (configSaveButton) {
    configSaveButton.disabled = saving || changed === 0 || !writable;
    configSaveButton.textContent = saving ? '保存中…' : '保存';
  }
  if (configResetButton) {
    configResetButton.disabled = saving || changed === 0;
  }
}

function renderConfig() {
  if (!configData) return;
  const doc = activeTab === 'effective' ? configData.effective : configData.bootstrap;
  const editable = activeTab === 'effective';
  configBody.replaceChildren();
  for (const name of Object.keys(doc).sort()) {
    const value = doc[name];
    if (Array.isArray(value)) {
      renderComplexField(configBody, name, value, editable);
    } else if (value !== null && typeof value === 'object') {
      // A table that is itself one overlay key (`[decoy]` on the client) is one
      // JSON document, not a group of independently overridable fields — its
      // members are not keys of the overlay.
      if (editable && overlayKeyFor(name) !== null) {
        renderComplexField(configBody, name, value, editable);
      } else {
        renderGroup(configBody, name, value, editable);
      }
    } else {
      renderRow(configBody, name, value, editable);
    }
  }
}

function renderGroup(parent, name, object, editable) {
  const group = document.createElement('div');
  group.className = 'config-group';
  const heading = document.createElement('h3');
  heading.textContent = `[${name}]`;
  group.appendChild(heading);
  for (const [key, value] of Object.entries(object)) {
    const path = `${name}.${key}`;
    if (value !== null && typeof value === 'object' && !Array.isArray(value)) {
      if (editable && overlayKeyFor(path) !== null) {
        renderComplexField(group, path, value, editable);
        continue;
      }
      const sub = document.createElement('div');
      sub.className = 'config-subgroup';
      const subTitle = document.createElement('h4');
      subTitle.textContent = path;
      sub.appendChild(subTitle);
      for (const [innerKey, innerValue] of Object.entries(value)) {
        renderRow(sub, `${path}.${innerKey}`, innerValue, editable);
      }
      group.appendChild(sub);
    } else if (Array.isArray(value) && value.some((item) => typeof item === 'object' && item !== null)) {
      renderComplexField(group, path, value, editable);
    } else {
      renderRow(group, path, value, editable);
    }
  }
  parent.appendChild(group);
}

function renderRow(parent, path, value, editable) {
  const key = overlayKeyFor(path);
  const overlaid = key !== null && pending[key] !== undefined;
  const row = document.createElement('div');
  row.className = `config-field ${overlaid ? 'overlaid' : 'bootstrap'}`;

  const label = document.createElement('span');
  label.className = 'config-label';
  label.textContent = path;
  row.appendChild(label);

  const canEdit = editable && key !== null && isSimpleValue(value);
  if (canEdit) {
    row.appendChild(buildEditor(key, overlaid ? pending[key] : value));
    if (overlaid) row.appendChild(buildUndo(key));
  } else {
    const shown = document.createElement('span');
    shown.className = 'config-value';
    shown.textContent = formatValue(value);
    row.appendChild(shown);
  }

  const tag = document.createElement('span');
  tag.className = `config-tag ${overlaid ? 'tag-overlay' : 'tag-bootstrap'}`;
  tag.textContent = overlaid ? 'overlay' : (key === null ? 'TOML 固定' : 'TOML');
  row.appendChild(tag);

  parent.appendChild(row);
}

/// Arrays of tables (and the nested `[decoy]` table) are edited as JSON: a
/// per-field form for every member of `[[servers]]` would be a second
/// configuration language, and the daemon validates JSON just as strictly.
function renderComplexField(parent, path, value, editable) {
  const key = overlayKeyFor(path);
  const overlaid = key !== null && pending[key] !== undefined;
  const row = document.createElement('div');
  row.className = `config-field config-field-wide ${overlaid ? 'overlaid' : 'bootstrap'}`;

  const label = document.createElement('span');
  label.className = 'config-label';
  label.textContent = path;
  row.appendChild(label);

  if (editable && key !== null) {
    const area = document.createElement('textarea');
    area.className = 'config-input config-json';
    area.rows = Math.min(10, Math.max(3, JSON.stringify(value, null, 2).split('\n').length));
    area.spellcheck = false;
    area.value = JSON.stringify(overlaid ? pending[key] : value, null, 2);
    area.addEventListener('change', () => {
      try {
        const parsed = JSON.parse(area.value);
        area.classList.remove('invalid');
        setOverlay(key, parsed);
      } catch (error) {
        area.classList.add('invalid');
        configSay(`JSON 无效：${error.message}`, 'bad');
      }
    });
    row.appendChild(area);
    if (overlaid) row.appendChild(buildUndo(key));
  } else {
    const shown = document.createElement('pre');
    shown.className = 'config-json-view';
    shown.textContent = JSON.stringify(value, null, 2);
    row.appendChild(shown);
  }

  const tag = document.createElement('span');
  tag.className = `config-tag ${overlaid ? 'tag-overlay' : 'tag-bootstrap'}`;
  tag.textContent = overlaid ? 'overlay' : (key === null ? 'TOML 固定' : 'TOML');
  row.appendChild(tag);

  parent.appendChild(row);
}

function isSimpleValue(value) {
  if (typeof value === 'boolean' || typeof value === 'number' || typeof value === 'string') {
    return true;
  }
  // `null` is "unset", not "not editable": `transport.user_agent` and
  // `http_inbound.listen` are `Option<Option<_>>` on the Rust side, and their
  // effective value is null until an operator names one. Refusing to render an
  // editor for them would leave exactly the fields that are hardest to write by
  // hand — the ones that are empty — as the ones the page cannot set.
  if (value === null) return true;
  return Array.isArray(value) && value.every((item) => typeof item === 'string');
}

function formatValue(value) {
  if (value === null || value === undefined) return '—';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (Array.isArray(value)) return value.length ? value.join(', ') : '(空)';
  if (typeof value === 'object') return JSON.stringify(value);
  return String(value);
}

function buildEditor(key, value) {
  if (typeof value === 'boolean') {
    const input = document.createElement('input');
    input.type = 'checkbox';
    input.className = 'config-input config-check';
    input.checked = value;
    input.addEventListener('change', () => setOverlay(key, input.checked));
    return input;
  }
  if (typeof value === 'number') {
    const input = document.createElement('input');
    input.type = 'number';
    input.className = 'config-input config-number';
    input.value = String(value);
    input.addEventListener('change', () => {
      const parsed = Number(input.value);
      if (!Number.isFinite(parsed)) {
        configSay('这个字段需要一个数字', 'bad');
        input.classList.add('invalid');
        return;
      }
      input.classList.remove('invalid');
      setOverlay(key, parsed);
    });
    return input;
  }
  if (Array.isArray(value)) {
    // One entry per line: CIDRs and node ids contain no newline, so this is
    // unambiguous, and a comma-separated box would silently split on the commas
    // inside nothing at all — a list of one is still a list.
    const area = document.createElement('textarea');
    area.className = 'config-input config-textarea';
    area.rows = Math.min(6, Math.max(2, value.length));
    area.spellcheck = false;
    area.value = value.join('\n');
    area.addEventListener('change', () => {
      const items = area.value
        .split('\n')
        .map((line) => line.trim())
        .filter((line) => line.length > 0);
      setOverlay(key, items);
    });
    return area;
  }
  const input = document.createElement('input');
  input.type = 'text';
  input.className = 'config-input';
  input.value = value === null || value === undefined ? '' : String(value);
  input.addEventListener('change', () => setOverlay(key, input.value));
  return input;
}

function buildUndo(key) {
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'config-undo';
  button.textContent = '还原';
  button.title = '删除这一项覆盖，回到 TOML 的值';
  button.addEventListener('click', () => {
    delete pending[key];
    renderConfig();
    syncSaveBar();
  });
  return button;
}

function setOverlay(key, value) {
  pending[key] = value;
  syncSaveBar();
  // Re-render so the row's tag switches from `TOML` to `overlay` immediately.
  // The editor keeps focus because the click that changed it is already over.
  renderConfig();
}

async function saveOverlay() {
  if (!configData || !configData.overlay_path || saving) return;
  saving = true;
  syncSaveBar();
  try {
    const result = await api('/api/config/update', { overlay: pending });
    // The API answers in English because the same strings go to the CLI; the
    // page says what the operator needs to know, in the language the page is in.
    configSay('已写入 overlay；重启守护进程后生效', 'ok');
    void result;
    saving = false;
    await loadConfig();
  } catch (error) {
    configSay(String(error.message || error), 'bad');
    saving = false;
    syncSaveBar();
  }
}

if (configSaveButton) {
  configSaveButton.addEventListener('click', () => {
    saveOverlay();
  });
}

if (configResetButton) {
  configResetButton.addEventListener('click', () => {
    pending = cloneJson((configData && configData.overlay) || {}) || {};
    renderConfig();
    syncSaveBar();
    configSay('已丢弃未保存的修改', 'muted');
  });
}

// Tab switching
document.querySelectorAll('.tab').forEach((tab) => {
  tab.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach((other) => other.classList.remove('active'));
    tab.classList.add('active');
    activeTab = tab.dataset.tab;
    renderConfig();
  });
});

// Load config after the main state load
loadConfig();
