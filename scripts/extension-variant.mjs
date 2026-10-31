#!/usr/bin/env node
// Build a DISGUISED variant of the browser extension.
//
// The normal extension states what it is: its name, its description and its
// comments all say "proxy exit arm". A deployment that has to look like an
// ordinary browser helper cannot ship that. This script produces a second
// build from the SAME source, with:
//
//   1. neutral manifest identity (name / description / action title),
//   2. neutral UI copy (the popup's text never mentions exits or portals),
//   3. renamed files that leak the architecture (arm-bridge, exit-service, pkg),
//   4. terser minification with identifier mangling (comments are dropped —
//      they are the single largest leak in this codebase),
//   5. string-literal encryption for the remaining code (AST-guided, so object
//      keys, directives and import specifiers stay literal).
//
// Nothing is duplicated into the repository: the variant is generated into
// `build/` on demand and optionally zipped into `release/`.
//
//   node scripts/extension-variant.mjs --variant disguise
//   node scripts/extension-variant.mjs --variant disguise --zip release/extension-disguise.zip
//
// Requires `terser` and `acorn`. They are looked up in the usual place and then
// in `<workspace>/.tools/node-tools/node_modules`, so a sandbox install outside
// the repo works without touching the project.
//
// KNOWN RESIDUAL LEAKS (documented, not fixable here):
//   * `wsnet-exit-arm` — the window.postMessage token is a wire constant shared
//     with the portal page; changing it would break pairing against a stock Hub.
//   * the wasm core carries crate/panic strings from its own build.
'use strict';

import fs from 'node:fs';
import path from 'node:path';
import { createRequire } from 'node:module';
import { fileURLToPath } from 'node:url';

const require = createRequire(import.meta.url);
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

function loadModule(name) {
  const candidates = [
    name,
    path.join(ROOT, '..', '.tools', 'node-tools', 'node_modules', name),
  ];
  for (const candidate of candidates) {
    try {
      return require(candidate);
    } catch {
      /* try the next one */
    }
  }
  return null;
}

const terser = loadModule('terser');
const acorn = loadModule('acorn');

// ---- arguments -------------------------------------------------------------

function parseArgs(argv) {
  const out = { variant: null, source: 'web/extension', out: null, zip: null };
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    const next = () => {
      const value = argv[i + 1];
      if (value === undefined) throw new Error(`${arg} needs a value`);
      i += 1;
      return value;
    };
    if (arg === '--variant') out.variant = next();
    else if (arg === '--source') out.source = next();
    else if (arg === '--out') out.out = next();
    else if (arg === '--zip') out.zip = next();
    else if (arg === '--help' || arg === '-h') {
      console.log('usage: extension-variant.mjs --variant <name> [--source dir] [--out dir] [--zip file]');
      process.exit(0);
    } else throw new Error(`unknown option ${arg}`);
  }
  if (!out.variant) throw new Error('--variant is required');
  if (!out.out) out.out = path.join('build', `extension-${out.variant}`);
  return out;
}

// ---- file helpers ----------------------------------------------------------

function copyTree(from, to) {
  fs.mkdirSync(to, { recursive: true });
  for (const entry of fs.readdirSync(from, { withFileTypes: true })) {
    const src = path.join(from, entry.name);
    const dst = path.join(to, entry.name);
    if (entry.isDirectory()) copyTree(src, dst);
    else fs.copyFileSync(src, dst);
  }
}

function walk(dir, visit, rel = '') {
  for (const entry of fs.readdirSync(path.join(dir, rel), { withFileTypes: true })) {
    const next = rel ? path.join(rel, entry.name) : entry.name;
    if (entry.isDirectory()) walk(dir, visit, next);
    else visit(next);
  }
}

const isText = (rel) => /\.(js|mjs|json|html|css|txt|md)$/i.test(rel);

// ---- transforms ------------------------------------------------------------

/// Rename files whose names describe the architecture, then repair every
/// reference to the old name (manifest, HTML script tags, ES imports, and the
/// wasm-bindgen glue's own `new URL('<file>.wasm')`).
function renameFiles(out, renames) {
  const repair = [];
  for (const [from, to] of Object.entries(renames)) {
    const src = path.join(out, from);
    if (!fs.existsSync(src)) continue;
    const dst = path.join(out, to);
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.renameSync(src, dst);
    repair.push([path.basename(from), path.basename(to)]);
  }
  walk(out, (rel) => {
    if (!isText(rel)) return;
    const file = path.join(out, rel);
    let text = fs.readFileSync(file, 'utf8');
    const before = text;
    for (const [from, to] of repair) {
      // Only whole-name references: `./arm-bridge.js`, `'pkg/wsnet_web.js'`,
      // `wsnet_web_bg.wasm`. A bare substring replace is safe here because the
      // names are distinctive, but boundaries keep it honest.
      const escaped = from.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
      text = text.replace(new RegExp(`(?<![A-Za-z0-9_])${escaped}`, 'g'), to);
    }
    if (text !== before) fs.writeFileSync(file, text);
  });
}

/// Rewrite brand and architecture wording. `protect` entries are swapped to
/// placeholders first so a later broad rule cannot damage them.
function rewriteCopy(out, terms, protect) {
  const shields = protect.map(([from], index) => [from, `\u0000P${index}\u0000`]);
  walk(out, (rel) => {
    if (!isText(rel) || rel.startsWith('pkg' + path.sep)) return;
    const file = path.join(out, rel);
    let text = fs.readFileSync(file, 'utf8');
    for (const [from, to] of shields) text = text.split(from).join(to);
    for (const [from, to] of terms) text = text.split(from).join(to);
    for (const [from, to] of shields) text = text.split(to).join(from);
    fs.writeFileSync(file, text);
  });
}

function rewriteManifest(out, variant) {
  const file = path.join(out, 'manifest.json');
  const manifest = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (variant.name) manifest.name = variant.name;
  if (variant.description) manifest.description = variant.description;
  delete manifest.short_name;
  manifest.action = { ...(manifest.action ?? {}) };
  if (variant.actionTitle) manifest.action.default_title = variant.actionTitle;
  fs.writeFileSync(file, `${JSON.stringify(manifest, null, 2)}\n`);
  return manifest;
}

// ---- string encryption -----------------------------------------------------

/// Drop comments without a parser round-trip. A comment is replaced by a space,
/// not deleted: `a/*x*/b` must not become `ab`.
function stripComments(code, sourceType) {
  if (!acorn) return code;
  const ranges = [];
  try {
    acorn.parse(code, {
      ecmaVersion: 'latest',
      sourceType,
      onComment: (_block, _text, start, end) => ranges.push([start, end]),
    });
  } catch {
    return code;
  }
  let out = code;
  for (const [start, end] of ranges.sort((a, b) => b[0] - a[0])) {
    out = out.slice(0, start) + ' ' + out.slice(end);
  }
  return out;
}

const KEY = [0x5a, 0x31, 0x9c, 0x07, 0xe4, 0x6b, 0x22, 0xd8];

function encrypt(text) {
  const bytes = Buffer.from(text, 'utf8');
  const out = Buffer.alloc(bytes.length);
  for (let i = 0; i < bytes.length; i += 1) out[i] = bytes[i] ^ KEY[i % KEY.length];
  return out.toString('base64');
}

/// Replace string literals with calls to a decoder, leaving anything that must
/// stay literal for the parser or the platform alone: object keys, member
/// property names, import/export sources, and directive prologues.
function encodeStrings(code, sourceType) {
  let ast;
  try {
    ast = acorn.parse(code, { ecmaVersion: 'latest', sourceType, allowHashBang: false });
  } catch {
    return { code, encoded: 0 };
  }

  const table = [];
  const index = new Map();
  const edits = [];

  // Pick a decoder name that cannot collide with terser's mangled identifiers
  // (or with anything the source already defines).
  let prefix = '_s';
  while (new RegExp(`(?<![A-Za-z0-9_$])${prefix}(?![A-Za-z0-9_$])`).test(code)) prefix += '$';

  const skip = new Set([
    'ImportDeclaration',
    'ExportAllDeclaration',
    'ExportNamedDeclaration',
  ]);

  function keep(parent, key, node) {
    if (!parent) return false;
    if (parent.type === 'Property' && parent.key === node && !parent.computed) return true;
    if (parent.type === 'MethodDefinition' && parent.key === node && !parent.computed) return true;
    if (parent.type === 'MemberExpression' && parent.property === node && !parent.computed) return true;
    if (skip.has(parent.type) && parent.source === node) return true;
    if (parent.type === 'ExpressionStatement' && parent.directive !== undefined) return true;
    if (node.value === 'use strict') return true;
    if (typeof node.value !== 'string' || node.value.length === 0) return true;
    return false;
  }

  function visit(node, parent, key) {
    if (!node || typeof node.type !== 'string') return;
    if (node.type === 'Literal' && typeof node.value === 'string' && !keep(parent, key, node)) {
      let at = index.get(node.value);
      if (at === undefined) {
        at = table.length;
        table.push(encrypt(node.value));
        index.set(node.value, at);
      }
      // The leading space matters: terser writes `case"X":` and `typeof"X"`,
      // so a bare `_s(0)` would glue onto the keyword (`case_s(0)`).
      edits.push([node.start, node.end, ` ${prefix}(${at})`]);
    }
    for (const [childKey, value] of Object.entries(node)) {
      if (childKey === 'start' || childKey === 'end' || childKey === 'loc') continue;
      if (Array.isArray(value)) {
        for (const child of value) visit(child, node, childKey);
      } else if (value && typeof value.type === 'string') {
        visit(value, node, childKey);
      }
    }
  }

  visit(ast, null, null);
  if (!edits.length) return { code, encoded: 0 };

  edits.sort((a, b) => b[0] - a[0]);
  let out = code;
  for (const [start, end, text] of edits) out = out.slice(0, start) + text + out.slice(end);

  const x = `${prefix}x`;
  const k = `${prefix}k`;
  const header =
    `const ${x}=${JSON.stringify(table)},${k}=${JSON.stringify(KEY)};` +
    `const ${prefix}=i=>{const b=atob(${x}[i]),u=new Uint8Array(b.length);` +
    `for(let j=0;j<b.length;j++)u[j]=b.charCodeAt(j)^${k}[j%${k}.length];` +
    `return new TextDecoder().decode(u)};`;
  return { code: header + out, encoded: edits.length };
}

// ---- zip (store only) ------------------------------------------------------

const CRC_TABLE = (() => {
  const table = new Int32Array(256);
  for (let n = 0; n < 256; n += 1) {
    let c = n;
    for (let k = 0; k < 8; k += 1) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    table[n] = c;
  }
  return table;
})();

function crc32(buf) {
  let c = -1;
  for (let i = 0; i < buf.length; i += 1) c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ -1) >>> 0;
}

function writeZip(dir, files, target) {
  const locals = [];
  const centrals = [];
  let offset = 0;
  for (const rel of files) {
    const name = Buffer.from(rel.split(path.sep).join('/'), 'utf8');
    const data = fs.readFileSync(path.join(dir, rel));
    const crc = crc32(data);

    const local = Buffer.alloc(30);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0, 6);
    local.writeUInt16LE(0, 8);
    local.writeUInt16LE(0, 10);
    local.writeUInt16LE(0, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(data.length, 18);
    local.writeUInt32LE(data.length, 22);
    local.writeUInt16LE(name.length, 26);
    local.writeUInt16LE(0, 28);
    locals.push(local, name, data);

    const central = Buffer.alloc(46);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0, 8);
    central.writeUInt16LE(0, 10);
    central.writeUInt16LE(0, 12);
    central.writeUInt16LE(0, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(data.length, 20);
    central.writeUInt32LE(data.length, 24);
    central.writeUInt16LE(name.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(offset, 42);
    centrals.push(central, name);

    offset += local.length + name.length + data.length;
  }
  const centralSize = centrals.reduce((n, b) => n + b.length, 0);
  const end = Buffer.alloc(22);
  end.writeUInt32LE(0x06054b50, 0);
  end.writeUInt16LE(0, 4);
  end.writeUInt16LE(0, 6);
  end.writeUInt16LE(files.length, 8);
  end.writeUInt16LE(files.length, 10);
  end.writeUInt32LE(centralSize, 12);
  end.writeUInt32LE(offset, 16);
  end.writeUInt16LE(0, 20);

  fs.mkdirSync(path.dirname(target), { recursive: true });
  fs.writeFileSync(target, Buffer.concat([...locals, ...centrals, end]));
}

// ---- main ------------------------------------------------------------------

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const configFile = path.join(ROOT, 'scripts', 'extension-variants.json');
  const config = JSON.parse(fs.readFileSync(configFile, 'utf8'));
  const variant = config[args.variant];
  if (!variant) {
    throw new Error(`variant "${args.variant}" is not defined in scripts/extension-variants.json`);
  }

  const source = path.join(ROOT, args.source);
  const out = path.join(ROOT, args.out);
  fs.rmSync(out, { recursive: true, force: true });
  copyTree(source, out);

  if (variant.renames) renameFiles(out, variant.renames);
  if (variant.terms) rewriteCopy(out, variant.terms, variant.protect ?? []);
  const manifest = rewriteManifest(out, variant);

  const moduleFiles = new Set(['background.js', 'offscreen.js']);
  for (const rel of ['shared']) {
    walk(path.join(out, rel), (inner) => moduleFiles.add(path.join(rel, inner)));
  }

  let encodedTotal = 0;
  const jsFiles = [];
  walk(out, (rel) => {
    if (rel.toLowerCase().endsWith('.js')) jsFiles.push(rel);
  });

  for (const rel of jsFiles) {
    // wasm-bindgen glue is generated code and it is *coupled to the binary*: the
    // wasm's import section names the module `./<crate>_bg.js`, so renaming the
    // glue's identifiers or its import-object keys breaks instantiation
    // ("Import #0 ... is not an object or function"). Comments still come off —
    // they are Rust doc text and the crate path — but nothing else changes.
    if (rel.startsWith('pkg' + path.sep)) {
      const file = path.join(out, rel);
      const code = fs.readFileSync(file, 'utf8');
      fs.writeFileSync(file, stripComments(code, 'module'));
      continue;
    }
    const file = path.join(out, rel);
    let code = fs.readFileSync(file, 'utf8');
    let isModule = moduleFiles.has(rel) || /^\s*(import|export)\s/m.test(code);
    if (terser) {
      const result = await terser.minify(code, {
        module: isModule,
        compress: { passes: 2 },
        mangle: { toplevel: isModule },
        format: { comments: false },
      });
      if (result.error) throw new Error(`${rel}: ${result.error.message}`);
      code = result.code;
      isModule = moduleFiles.has(rel) || /^\s*(import|export)\s/m.test(code);
    } else {
      // No minifier available: at least drop the comments, which are the largest
      // leak by far. Identifiers stay readable and the build says so.
      code = stripComments(code, isModule ? 'module' : 'script');
    }
    const encoded = encodeStrings(code, isModule ? 'module' : 'script');
    encodedTotal += encoded.encoded;
    fs.writeFileSync(file, encoded.code);
  }

  // ---- leak scan -----------------------------------------------------------
  const watch = ['wsnet', '出口', '代理', '门户', 'socks', 'carrier', 'exit', 'proxy', 'psk'];
  const leaks = [];
  for (const rel of jsFiles) {
    const text = fs.readFileSync(path.join(out, rel), 'utf8');
    const hits = watch
      .map((term) => [term, (text.match(new RegExp(term, 'gi')) ?? []).length])
      .filter(([, n]) => n > 0);
    if (hits.length) leaks.push(`${rel}: ${hits.map(([t, n]) => `${t}×${n}`).join(', ')}`);
  }

  const files = [];
  // `.d.ts` is a TypeScript declaration: no browser reads it, and the one next
  // to the wasm glue still carries the product name in its doc comments. The
  // embedded build's own `build.rs` drops these too, so excluding them here keeps
  // the two archives the same shape.
  walk(out, (rel) => {
    if (!rel.endsWith('.d.ts')) files.push(rel);
  });
  const total = files.reduce((n, rel) => n + fs.statSync(path.join(out, rel)).size, 0);

  // How the operator publishes this build. A wsnet deployment hands out extra
  // files through `[[server.downloads]]` — a path on the host read at request
  // time — so the variant is *not* compiled into the Hub. Printing the stanza
  // instead of a sidecar keeps that route the only one: a build artifact is not
  // a reason to recompile the binary that would serve it.
  const name = variant.download ?? `${args.variant}.zip`;
  const summary = variant.summary ?? '浏览器扩展';
  const stanza = [
    '[[server.downloads]]',
    `name = "${name}"`,
    `path = "/opt/wsnet/downloads/${name}"`,
    `summary = "${summary}"`,
  ].join('\n');

  console.log(`variant   : ${args.variant} (${manifest.name})`);
  console.log(`output    : ${path.relative(ROOT, out)}`);
  console.log(`files     : ${files.length}, ${total} bytes`);
  console.log(`strings   : ${encodedTotal} literal(s) encrypted`);
  console.log(`terser    : ${terser ? 'yes' : 'MISSING (comments kept, identifiers not mangled)'}`);
  console.log('leak scan :');
  if (!leaks.length) console.log('  (no watched term found)');
  for (const line of leaks) console.log(`  ${line}`);

  if (args.zip) {
    const target = path.join(ROOT, args.zip);
    writeZip(out, files, target);
    console.log(`archive   : ${path.relative(ROOT, target)} (${fs.statSync(target).size} bytes)`);
  }

  console.log('\n发布（不需要重新编译 Hub）：');
  console.log(`  1. 把 archive 传到 /opt/wsnet/downloads/${name}`);
  console.log('  2. 把下面这段加进 server.toml 的 [server] 之后：\n');
  console.log(
    stanza
      .split('\n')
      .map((line) => `     ${line}`)
      .join('\n'),
  );
  console.log('\n  3. systemctl restart wsnet，然后打开 /download/ 就能看到它');
}

try {
  await main();
} catch (error) {
  console.error(`extension-variant: ${error.message}`);
  process.exit(1);
}
