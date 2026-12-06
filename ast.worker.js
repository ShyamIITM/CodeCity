// Real parsing with Tree-sitter (the parser GitHub uses for code navigation), compiled to WebAssembly.
// Classic worker: tree-sitter.js defines a global `TreeSitter`.
// For each file it returns the functions (with exact line ranges, cyclomatic complexity, nesting depth,
// parameter count), every call site by name, and the lines that hold only comments.
// It also runs taint tracking (taint.js): does untrusted input reach a dangerous call?
/* global TreeSitter, CodeCityTaint */
importScripts('vendor/tree-sitter/tree-sitter.js', 'taint.js?v=5');
const TAINT_LANGS = new Set(['javascript', 'typescript', 'tsx', 'python', 'php', 'java', 'go']);
const TEST_PATH = /(^|\/)(__tests__|tests?|spec|fixtures?|__mocks__|e2e)\/|[._-](test|spec)\.[a-z]+$|_test\.go$|Test\.(java|kt|php)$/i;

const BASE = 'vendor/tree-sitter/';
const LANG_BY_EXT = {
  js: 'javascript', jsx: 'javascript', mjs: 'javascript', cjs: 'javascript', ts: 'typescript', tsx: 'tsx',
  py: 'python', java: 'java', go: 'go', rs: 'rust', c: 'c', h: 'c', cc: 'cpp', cpp: 'cpp', cxx: 'cpp', hpp: 'cpp', hh: 'cpp',
  cs: 'c_sharp', php: 'php', kt: 'kotlin', kts: 'kotlin', sh: 'bash', bash: 'bash', // Ruby: its grammar needs a newer runtime, so Ruby uses the text analysis
};
const FUNC = new Set(['function_declaration', 'function_expression', 'arrow_function', 'method_definition', 'generator_function_declaration',
  'function_definition', 'method_declaration', 'constructor_declaration', 'func_literal', 'function_item', 'closure_expression',
  'lambda_expression', 'local_function_statement', 'anonymous_function_creation_expression', 'method', 'singleton_method', 'lambda_literal']);
const DECISION = new Set(['if_statement', 'elif_clause', 'else_if_clause', 'for_statement', 'for_in_statement', 'for_of_statement', 'enhanced_for_statement',
  'foreach_statement', 'while_statement', 'do_statement', 'switch_case', 'case_clause', 'switch_label', 'case_statement', 'expression_case', 'type_case',
  'communication_case', 'case_item', 'catch_clause', 'except_clause', 'rescue', 'conditional_expression', 'ternary_expression', 'match_arm',
  'if_expression', 'while_expression', 'for_expression', 'loop_expression', 'if', 'unless', 'while', 'until', 'for', 'when', 'if_modifier',
  'unless_modifier', 'when_entry', 'catch_block', 'conditional', 'list_comprehension', 'guard_statement']);
const NEST = new Set(['if_statement', 'for_statement', 'for_in_statement', 'for_of_statement', 'enhanced_for_statement', 'foreach_statement',
  'while_statement', 'do_statement', 'switch_statement', 'switch_expression', 'try_statement', 'match_expression', 'if_expression',
  'while_expression', 'for_expression', 'loop_expression', 'if', 'unless', 'while', 'until', 'for', 'case', 'begin', 'when_expression',
  'select_statement', 'expression_switch_statement', 'type_switch_statement', 'with_statement', 'try_expression']);
const CALL = new Set(['call_expression', 'call', 'method_invocation', 'invocation_expression', 'function_call_expression', 'member_call_expression',
  'scoped_call_expression', 'object_creation_expression', 'new_expression', 'macro_invocation', 'command']);
const LOGIC = new Set(['&&', '||', 'and', 'or', '??']);

let ready = null;
const langs = new Map();
function init() {
  return (ready ||= TreeSitter.init({ locateFile: (f) => BASE + f }));
}
async function parserFor(lang) {
  await init();
  if (!langs.has(lang)) langs.set(lang, TreeSitter.Language.load(`${BASE}tree-sitter-${lang}.wasm`));
  const L = await langs.get(lang), p = new TreeSitter(); p.setLanguage(L);
  return p;
}

function nameOf(n) {
  const direct = n.childForFieldName('name');
  if (direct) return direct.text;
  if (/declaration|definition|^method$/.test(n.type)) { // grammars without a `name` field (Kotlin)
    const id = n.namedChildren.find((c) => /^(simple_)?identifier$|^name$/.test(c.type)); if (id) return id.text;
  }
  if (n.type === 'function_definition' || n.type === 'function_declaration') { // C/C++: name sits inside the declarator
    let d = n.childForFieldName('declarator');
    while (d && d.childForFieldName('declarator')) d = d.childForFieldName('declarator');
    if (d) return d.text.replace(/\(.*$/s, '');
  }
  const p = n.parent; // const foo = () => {} / foo: function() {} / self.foo = lambda
  if (p) for (const f of ['name', 'left', 'key', 'pattern']) { const c = p.childForFieldName(f); if (c && c !== n) return c.text.slice(0, 60); }
  return '(anonymous)';
}
function calleeName(n, depth = 0) {
  if (!n || depth > 6) return null;
  if (/identifier$/.test(n.type) || n.type === 'name' || n.type === 'constant' || n.type === 'command_name') return n.text;
  for (const f of ['property', 'attribute', 'field', 'name', 'method', 'function', 'constructor', 'type', 'macro']) {
    const c = n.childForFieldName(f); if (c && c !== n) { const r = calleeName(c, depth + 1); if (r) return r; }
  }
  for (let i = n.namedChildCount - 1; i >= 0; i--) { const r = calleeName(n.namedChild(i), depth + 1); if (r) return r; }
  return null;
}

function analyse(tree) {
  const functions = [], calls = {}, codeRows = new Set(), commentRows = new Set();
  const stack = []; // open functions
  const walk = (n, nest) => {
    const t = n.type, isComment = t.includes('comment');
    if (isComment) { for (let r = n.startPosition.row; r <= n.endPosition.row; r++) commentRows.add(r + 1); return; }
    if (n.childCount === 0) for (let r = n.startPosition.row; r <= n.endPosition.row; r++) codeRows.add(r + 1);
    let fn = null;
    if (FUNC.has(t)) {
      let params = n.childForFieldName('parameters') || n.childForFieldName('parameter_list') || n.children.find((c) => /parameters?$|parameter_list/.test(c.type));
      for (let d = n.childForFieldName('declarator'); !params && d; d = d.childForFieldName('declarator')) params = d.childForFieldName('parameters'); // C/C++
      fn = { name: nameOf(n), line: n.startPosition.row + 1, endLine: n.endPosition.row + 1, complexity: 1, nesting: 0, params: params ? params.namedChildCount : 0, calls: 0 };
      functions.push(fn); stack.push(fn); nest = 0;
    }
    const cur = stack[stack.length - 1];
    if (cur && n.isNamed()) { // keyword tokens like `if`/`for` are unnamed nodes — don't count them
      if (DECISION.has(t)) cur.complexity++;
      if ((t === 'binary_expression' || t === 'boolean_operator' || t === 'binary') && LOGIC.has(n.childForFieldName('operator')?.text ?? n.child(1)?.text)) cur.complexity++;
      // `else if` continues a chain: same depth, not one level deeper
      const p = n.parent, elseIf = p && (/else/.test(p.type) || (p.type === t && p.childForFieldName('alternative')?.id === n.id));
      if (NEST.has(t) && !elseIf) { nest++; if (nest > cur.nesting) cur.nesting = nest; }
    }
    if (CALL.has(t)) {
      const name = calleeName(n.childForFieldName('function') || n.childForFieldName('name') || n.childForFieldName('method') || n.childForFieldName('constructor') || n.childForFieldName('type') || n.namedChild(0));
      if (name && name.length < 60) { calls[name] = (calls[name] || 0) + 1; if (cur) cur.calls++; }
    }
    for (let i = 0; i < n.childCount; i++) walk(n.child(i), nest);
    if (fn) stack.pop();
  };
  walk(tree.rootNode, 0);
  const commentOnly = [...commentRows].filter((r) => !codeRows.has(r));
  return { functions, calls, commentOnly, errors: tree.rootNode.hasError() };
}

self.onmessage = async (e) => {
  const { id, path, text } = e.data;
  const ext = (path.match(/\.([a-z0-9]+)$/i) || [])[1]?.toLowerCase(), lang = LANG_BY_EXT[ext];
  if (!lang || text.length > 400000) { self.postMessage({ id, result: null }); return; }
  try {
    const p = await parserFor(lang), tree = p.parse(text);
    const result = { lang, ...analyse(tree), taint: [] };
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
