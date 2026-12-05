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

/// Field path → overlay key. Every entry must exist in `HubOverlay` or
/// `ClientOverlay` in `crates/wsnet-config`; a path absent from this table is a
/// field the page cannot change.
const OVERLAY_KEYS = {
  // Hub (`server.toml`)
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
  // Client (`client.toml`)
  'client.node_id': null,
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
  const key = OVERLAY_KEYS[path];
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
      renderGroup(configBody, name, value, editable);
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
  if (value === null) return false;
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
    configSay((result && result.note) || '已保存', 'ok');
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
