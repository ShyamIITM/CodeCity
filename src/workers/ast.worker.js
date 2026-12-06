// Parser worker: real parsing with Tree-sitter (the parser GitHub uses for code navigation), compiled to WebAssembly.
// For each file: code structure (src/core/ast.js) and taint tracking (src/core/taint.js).
/* global TreeSitter, CodeCityAST, CodeCityTaint */
importScripts('../../vendor/tree-sitter/tree-sitter.js', '../core/ast.js', '../core/taint.js');

const BASE = '../../vendor/tree-sitter/';
const TAINT_LANGS = new Set(['javascript', 'typescript', 'tsx', 'python', 'php', 'java', 'go']);
const TEST_PATH = /(^|\/)(__tests__|tests?|spec|fixtures?|__mocks__|e2e)\/|[._-](test|spec)\.[a-z]+$|_test\.go$|Test\.(java|kt|php)$/i;

let ready = null;
const langs = new Map();
const init = () => (ready ||= TreeSitter.init({ locateFile: (f) => BASE + f }));
async function parserFor(lang) {
  await init();
  if (!langs.has(lang)) langs.set(lang, TreeSitter.Language.load(`${BASE}tree-sitter-${lang}.wasm`));
  const L = await langs.get(lang), p = new TreeSitter(); p.setLanguage(L);
  return p;
}

self.onmessage = async (e) => {
  const { id, path, text } = e.data;
  const lang = CodeCityAST.langOf(path);
  if (!lang || text.length > 400000) { self.postMessage({ id, result: null }); return; }
  try {
    const p = await parserFor(lang), tree = p.parse(text);
    const result = { lang, ...CodeCityAST.analyse(tree), taint: [] };
    if (TAINT_LANGS.has(lang) && !TEST_PATH.test(path)) {
      try { result.taint = CodeCityTaint.analyse(tree, text); } catch (err) { result.taintError = String(err?.message || err); }
    }
    tree.delete(); p.delete();
    self.postMessage({ id, result });
  } catch (err) {
    // a grammar's scanner can crash inside WebAssembly; its memory may then be unusable, so ask for a fresh worker
    self.postMessage({ id, result: null, error: String(err?.message || err), fatal: true });
  }
};
