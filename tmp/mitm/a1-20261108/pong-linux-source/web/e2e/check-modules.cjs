// Parse every browser-side module as a MODULE, not as a script.
//
// `node --check file.js` parses a `.js` file as CommonJS and is far too
// forgiving: a duplicate `const` in an ES module is an early error that never
// surfaces there, and the module then fails to evaluate in the browser — which
// for the offscreen host means "no listener" and a worker error that says
// nothing about the real cause. `vm.SourceTextModule` parses with module
// semantics and reports exactly those early errors.
//
//   node web/e2e/check-modules.cjs [files…]
//
// With no arguments it checks the whole web/ tree.
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const ROOT = path.resolve(__dirname, '../..');

function walk(dir, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      // Generated glue and third-party copies are not ours to lint.
      if (['pkg', 'pkg-web', 'node_modules'].includes(entry.name)) continue;
      walk(full, out);
    } else if (entry.name.endsWith('.js')) {
      out.push(full);
    }
  }
  return out;
}

// Directories whose `.js` files are always ES modules, whether or not they
// happen to contain an `import`/`export` statement. `web/admin` is one: the page
// loads it with `<script type="module">` and it is a single self-contained file,
// so the "does it look like a module" heuristic would parse it as a script and
// miss exactly the early errors this checker exists to catch.
const MODULE_DIRS = ['web/admin'];

const files = process.argv.length > 2 ? process.argv.slice(2) : walk(path.join(ROOT, 'web'));

let bad = 0;
for (const file of files) {
  const source = fs.readFileSync(file, 'utf8');
  const rel = path.relative(ROOT, file);
  // Classic scripts have no `import`/`export`; parse those as scripts so the
  // checker does not complain about valid code.
  const relDir = path.relative(ROOT, file).split(path.sep).slice(0, -1).join('/');
  const isModule =
    MODULE_DIRS.some((dir) => relDir === dir || relDir.startsWith(`${dir}/`)) ||
    /^\s*(import|export)\b/m.test(source);
  try {
    if (isModule) new vm.SourceTextModule(source, { identifier: rel });
    else new vm.Script(source, { filename: rel });
    console.log(`ok    ${rel}${isModule ? '' : '  (script)'}`);
  } catch (e) {
    bad += 1;
    console.log(`FAIL  ${rel}\n      ${e.message}`);
  }
}

process.exit(bad === 0 ? 0 : 1);
