// The management page's driver.
//
// Three rules shape it:
//
//   * one call loads everything (`GET /api/state`), and every mutation re-reads
//     it, so the tables never disagree with the Hub;
//   * every mutation is a POST with a JSON body, so nothing an operator does here
//     can be triggered by a link somebody sent them;
//   * no inline HTML is ever built from Hub-supplied strings — cells are filled
//     with `textContent`, so a node id like `<img onerror=…>` is displayed rather
//     than executed.

const status = document.getElementById('status');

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

function describe(rule) {
  const parts = [];
  if (rule.node) parts.push(`节点 ${rule.node}`);
  if (rule.service) parts.push(`服务 ${rule.service}`);
  if (rule.host_cidr) parts.push(rule.host_cidr);
  if (rule.ports && rule.ports.length) parts.push(`端口 ${rule.ports.join(',')}`);
  if (rule.proto) parts.push(rule.proto);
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

async function refresh() {
  const state = await api('/api/state');
  renderRequests(state.requests || []);
  renderNodes(state.nodes || []);
  renderAcl(state.acl || []);
}

document.getElementById('acl-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const ports = document
    .getElementById('acl-ports')
    .value.split(',')
    .map((part) => part.trim())
    .filter((part) => part.length > 0)
    .map((part) => Number(part));
  const rule = {
    caller: document.getElementById('acl-caller').value.trim(),
    action: document.getElementById('acl-action').value,
    allow: true,
    node: document.getElementById('acl-node').value.trim() || null,
    service: document.getElementById('acl-service').value.trim() || null,
    host_cidr: document.getElementById('acl-cidr').value.trim() || null,
    ports: ports.length ? ports : null,
    proto: document.getElementById('acl-proto').value || null,
  };
  try {
    await api('/api/acl/add', { rule });
    say('规则已添加', 'ok');
    event.target.reset();
    await refresh();
  } catch (error) {
    say(String(error.message || error), 'bad');
  }
});

refresh().then(
  () => say('已加载', 'ok'),
  (error) => say(String(error.message || error), 'bad'),
);
