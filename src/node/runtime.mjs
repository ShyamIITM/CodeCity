// Node runtime for the browser analysis code: loads Tree-sitter (WebAssembly) and the two classic scripts
// the parser worker uses (src/core/ast.js, src/core/taint.js), so tests and the CLI run the exact same logic.
import { createRequire } from 'node:module';
import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

export const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..', '..');
const require = createRequire(import.meta.url);

/** Run a classic (non-module) browser script and return what it attached to `self`. */
function loadClassic(file, name) {
  const self = {};
  // codecity-ignore eval: runs our own bundled script file, never user input
  new Function('self', 'module', readFileSync(join(ROOT, file), 'utf8'))(self, undefined);
  return self[name];
}
export const CodeCityAST = loadClassic('src/core/ast.js', 'CodeCityAST');
export const CodeCityTaint = loadClassic('src/core/taint.js', 'CodeCityTaint');

// Required once: after init, the Emscripten runtime replaces its own module.exports.
const TreeSitterLib = require(join(ROOT, 'vendor/tree-sitter/tree-sitter.js'));
let ready = null;
const langs = new Map();
/** Tree-sitter, initialised once. */
export async function treeSitter() {
  await (ready ||= TreeSitterLib.init());
  return TreeSitterLib;
}
/** Parse `text` as `lang` (a grammar name like 'javascript'); returns a tree the caller must .delete(). */
export async function parse(lang, text) {
  const TreeSitter = await treeSitter();
  if (!langs.has(lang)) langs.set(lang, await TreeSitter.Language.load(join(ROOT, `vendor/tree-sitter/tree-sitter-${lang}.wasm`)));
  const p = new TreeSitter(); p.setLanguage(langs.get(lang));
  try { return p.parse(text); } finally { p.delete(); }
}
