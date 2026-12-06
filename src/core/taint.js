// Taint tracking: does untrusted input reach a dangerous call?
// Works on Tree-sitter syntax trees (any of the parsed languages). For each function, walks the code in order,
// remembers which variables hold user input, follows assignments, string building and method calls, and
// reports a finding when tainted data reaches a sink — with every step of the path as evidence.
// Sanitizers (parseInt, escaping, quoting…) clear the taint. One level of same-file calls is followed:
// passing tainted data into a local function taints that function's parameter.
// Classic script: used by ast.worker.js (importScripts) and by Node tests (require).
(function (root) {
  // ---- where untrusted data comes from (matched against the start of an expression's source text)
  const SOURCES = [
    [/^process\.argv\b|^sys\.argv\b|^os\.Args\b|^\$_SERVER\s*\[\s*['"]argv/, 'command-line argument', 'local'],
    [/^req(uest)?\.(query|body|params|headers|cookies|files|hostname|path|url|originalUrl)\b/, 'HTTP request', 'web'],
    [/^ctx\.(query|request\.body|params|headers)\b/, 'HTTP request', 'web'],
    [/^(window\.)?location\.(search|hash|href|pathname)\b|^document\.(cookie|URL|referrer|location)\b|^window\.name\b/, 'browser URL/cookie', 'browser'],
    [/^(e|ev|evt|event)\.target\.value\b/, 'form input', 'browser'],
    [/^request\.(args|form|values|json|get_json|data|files|cookies|headers|GET|POST|COOKIES|META|query_params|path_params|body)\b/, 'HTTP request', 'web'],
    [/^input\s*\(/, 'keyboard input', 'local'],
    [/^\$_(GET|POST|REQUEST|COOKIE|SERVER|FILES)\b/, 'HTTP request', 'web'],
    [/^\w*[rR]equest\.(getParameter|getParameterValues|getHeader|getQueryString|getCookies|getInputStream|getReader)\s*\(/, 'HTTP request', 'web'],
    [/^r\.(URL\.Query\(\)|URL\.RawQuery|FormValue|PostFormValue|Form\b|PostForm\b|Header\.Get|Body\b)/, 'HTTP request', 'web'],
    [/^c\.(Query|Param|PostForm|GetHeader|DefaultQuery|FormValue|QueryParam)\s*\(/, 'HTTP request', 'web'],
  ];
  // which sinks matter for which kind of source: a person running a CLI already controls their own files and shell,
  // (eval of a CLI argument is how many dev scripts work), and a browser page can't reach the server's database or files.
  const RELEVANT = { web: null, browser: new Set(['xss', 'eval', 'redirect']), local: new Set(['sql']) };
  // ---- dangerous calls: callee name -> [kind, which argument carries the danger]
  const SINK = {
    sql: { executemany: 0, raw: 0, executeQuery: 0, executeUpdate: 0, prepareStatement: 0, createQuery: 0, createNativeQuery: 0,
      mysqli_query: 1, mysql_query: 0, pg_query: 1, rawQuery: 0, $queryRawUnsafe: 0, $executeRawUnsafe: 0, sequelize_query: 0 },
    command: { execSync: 0, spawn: 0, spawnSync: 0, execFile: 0, system: 0, popen: 0, shell_exec: 0, passthru: 0, proc_open: 0, check_output: 0, check_call: 0, getoutput: 0, getstatusoutput: 0 },
    eval: { eval: 0, Function: 0, setTimeout: 0, setInterval: 0, runInNewContext: 0, runInThisContext: 0, compile: 0, assert: 0, create_function: 1 },
    path: { readFile: 0, readFileSync: 0, createReadStream: 0, writeFile: 0, writeFileSync: 0, sendFile: 0, download: 0, send_file: 0, send_from_directory: 1,
      file_get_contents: 0, fopen: 0, readfile: 0, unlink: 0, unlinkSync: 0, ReadFile: 0, Open: 0, OpenFile: 0 },
    ssrf: { fetch: 0, urlopen: 0, curl_init: 0, NewRequest: 1 },
    redirect: { redirect: 0, sendRedirect: 0 },
    xss: { write: 0, writeln: 0, insertAdjacentHTML: 1, render_template_string: 0, Markup: 0, html: 0 },
  };
  const DB = /db|conn|cursor|^cur$|sql|knex|pool|client|stmt|statement|^tx$|session|database|repo|engine|prisma|sequelize/i;
  const AMBIG = { // names that are sinks only on certain receivers
    exec: (recv) => (/child_process|^cp$|shell|^os$|^subprocess$|^getRuntime$|^Runtime$/.test(recv) || recv === '' ? ['command', 0] : /db|conn|cursor|cur|sql|knex|pool|client|stmt|tx/i.test(recv) ? ['sql', 0] : null),
    get: (recv) => (/^(axios|requests|http|https|got|needle|superagent|httpx|urllib3)$/.test(recv) ? ['ssrf', 0] : null),
    post: (recv) => (/^(axios|requests|httpx)$/.test(recv) ? ['ssrf', 0] : null),
    request: (recv) => (/^(axios|http|https|requests)$/.test(recv) ? ['ssrf', 0] : null),
    open: (recv) => (recv === '' ? ['path', 0] : null),
    run: (recv) => (recv === 'subprocess' ? ['command', 0] : null),
    call: (recv) => (recv === 'subprocess' ? ['command', 0] : null),
    Popen: () => ['command', 0],
    Command: (recv) => (recv === 'exec' ? ['command', -1] : null), // Go exec.Command: only with "sh -c"
    write: (recv) => (/^document$/.test(recv) ? ['xss', 0] : null),
    writeln: (recv) => (/^document$/.test(recv) ? ['xss', 0] : null),
    html: (recv) => (/^\$$|^jQuery$|^\$\(/.test(recv) ? ['xss', 0] : null),
    compile: (recv) => (recv === '' ? ['eval', 0] : null),
    assert: (recv) => (recv === '' ? null : null),
    execute: (recv) => (DB.test(recv) ? ['sql', 0] : null),
    Query: (recv) => (DB.test(recv) ? ['sql', 0] : null),
    QueryRow: (recv) => (DB.test(recv) ? ['sql', 0] : null),
    Exec: (recv) => (DB.test(recv) ? ['sql', 0] : null),
    QueryContext: (recv) => (DB.test(recv) ? ['sql', 1] : null),
    ExecContext: (recv) => (DB.test(recv) ? ['sql', 1] : null),
    query: (recv) => (/^(req|request|ctx|url|location|URLSearchParams)$/.test(recv) ? null : ['sql', 0]),
    raw: (recv) => (/String$/.test(recv) ? null : ['sql', 0]),
    Open: (recv) => (recv === 'os' ? ['path', 0] : /sql/.test(recv) ? null : null),
    redirect: () => ['redirect', 0],
    download: (recv) => (/^res|response$/.test(recv) ? ['path', 0] : null),
  };
  const SANITIZERS = new Set(['parseInt', 'parseFloat', 'Number', 'Boolean', 'int', 'float', 'bool', 'encodeURIComponent', 'encodeURI', 'escape', 'escapeHtml',
    'escape_string', 'real_escape_string', 'mysqli_real_escape_string', 'htmlspecialchars', 'htmlentities', 'intval', 'floatval', 'quote', 'escapeshellarg',
    'escapeshellcmd', 'sanitize', 'sanitizeHtml', 'clean', 'basename', 'secure_filename', 'Atoi', 'ParseInt', 'ParseFloat', 'parseLong', 'fromString',
    'isValid', 'validate', 'length', 'len', 'count', 'size', 'strlen', 'hash', 'md5', 'sha256', 'uuid', 'bcrypt', 'escapeId', 'format_html', 'QuoteIdentifier']);
  const KIND_RULE = { sql: 'taint-sql', command: 'taint-command', eval: 'taint-eval', path: 'taint-path', ssrf: 'taint-ssrf', redirect: 'taint-redirect', xss: 'taint-xss' };
  const FUNC = /^(function_declaration|function_expression|arrow_function|method_definition|function_definition|method_declaration|constructor_declaration|func_literal|lambda|lambda_expression|anonymous_function_creation_expression)$/;
  const IDENT = /^(identifier|shorthand_property_identifier_pattern|shorthand_property_identifier|variable_name)$/;
  const LITERAL = /^(string|string_literal|template_string|interpreted_string_literal|raw_string_literal|encapsed_string|number|integer|float|true|false|null|none|nil|comment|regex)$/;

  function analyse(tree, text) {
    const lines = text.split('\n'), findings = [], seen = new Set();
    const lineOf = (n) => n.startPosition.row + 1;
    const snip = (n) => (lines[n.startPosition.row] || '').trim().slice(0, 140);
    const fnDefs = new Map(); // name -> {node, params:[names]}
    const paramTaint = new Map(); // fn name -> Map(index -> steps)

    const isSource = (n) => { const t = n.text.slice(0, 120); for (const [re, what, cls] of SOURCES) if (re.test(t)) return [what, cls]; return null; };
    // a flow keeps its source and its last few steps
    const chain = (tt, step) => (tt.length >= 5 ? [tt[0], ...tt.slice(-3), step] : [...tt, step]);
    const calleeOf = (n) => {
      const f = n.childForFieldName('function') || n.childForFieldName('name') || n.childForFieldName('constructor');
      if (!f) return { name: '', recv: '' };
      const obj = n.childForFieldName('object'); // Java method_invocation / PHP member call
      if (obj) return { name: f.text, recv: obj.text.replace(/\([^()]*\)/g, '').split(/\.|->|::/).pop() || '' };
      const parts = f.text.replace(/\s+/g, '').split(/\.|->|::/);
      return { name: parts.pop(), recv: parts.join('.').split('.').pop() || '' };
    };
    const argsOf = (n) => { const a = n.childForFieldName('arguments'); return a ? a.namedChildren.map((x) => (x.type === 'argument' ? x.namedChild(0) || x : x)) : []; };

    // returns steps[] if the expression carries untrusted data, else null
    function taintOf(n, env) {
      if (!n || LITERAL.test(n.type) && n.type !== 'template_string' && n.type !== 'encapsed_string') return null;
      if (FUNC.test(n.type)) return null;
      const src = isSource(n);
      if (src && !/^(arguments|argument_list)$/.test(n.type)) return [{ line: lineOf(n), code: snip(n), note: `${src[0]}: ${n.text.slice(0, 60)}`, src: src[1] }];
      if (IDENT.test(n.type) || n.type === 'member_expression' || n.type === 'attribute' || n.type === 'field_access' || n.type === 'selector_expression') {
        const hit = env.get(n.text); if (hit) return hit;
      }
      if (/call|invocation/.test(n.type)) {
        const { name } = calleeOf(n);
        if (SANITIZERS.has(name)) return null;
      }
      for (let i = 0; i < n.namedChildCount; i++) {
        const c = n.namedChild(i);
        if (n.type === 'pair' && c === n.childForFieldName('key')) continue;
        const t = taintOf(c, env); if (t) return t;
      }
      return null;
    }
    const targets = (n) => { // names bound by the left side of an assignment
      if (!n) return [];
      if (IDENT.test(n.type) || /member_expression|attribute|field_access|selector_expression|subscript/.test(n.type) && !/^(pair)$/.test(n.type)) return [n.text];
      const out = [];
      for (let i = 0; i < n.namedChildCount; i++) { const c = n.namedChild(i); if (n.type === 'pair_pattern' && c === n.childForFieldName('key')) continue; out.push(...targets(c)); }
      return out;
    };
    const report = (kind, sinkNode, steps, how) => {
      const rel = RELEVANT[steps[0].src]; if (rel && !rel.has(kind)) return;
      const line = lineOf(sinkNode), key = kind + ':' + line; if (seen.has(key)) return; seen.add(key);
      findings.push({ rule: KIND_RULE[kind], line, snippet: snip(sinkNode), source: steps[0].src, flow: chain(steps, { line, code: snip(sinkNode), note: how }) });
    };

    function walk(n, env) {
      if (FUNC.test(n.type)) { analyseFunction(n, new Map(env)); return; }
      const t = n.type;
      // assignments / declarations / for-in loops: anything with left+right or name+value
      const left = n.childForFieldName('left') || (t === 'variable_declarator' ? n.childForFieldName('name') : null) || (/declarator|let_declaration|const_spec|var_spec/.test(t) ? n.childForFieldName('pattern') || n.childForFieldName('name') : null);
      const right = n.childForFieldName('right') || n.childForFieldName('value');
      if (left && right && /assign|declarator|for|range|let_declaration|short_var|var_spec|const_spec/.test(t)) {
        walk(right, env);
        const tt = taintOf(right, env);
        // element.innerHTML = tainted
        if (tt && /innerHTML|outerHTML|srcdoc/.test(left.text)) report('xss', n, tt, `written into ${left.text.split('.').pop()} (HTML)`);
        for (const name of targets(left)) {
          if (tt) env.set(name, chain(tt, { line: lineOf(n), code: snip(n), note: `stored in ${name}` }));
          else if (!/augmented|compound/.test(t)) env.delete(name);
        }
        return;
      }
      if (/call|invocation|object_creation|new_expression/.test(t)) {
        for (let i = 0; i < n.namedChildCount; i++) walk(n.namedChild(i), env);
        const { name, recv } = calleeOf(n);
        let sink = null;
        const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
        if (own(AMBIG, name)) sink = AMBIG[name](recv);
        // PHP header("Location: " . $x) is a redirect; other headers are not
        if (!sink && name === 'header' && !recv && /^["']\s*location\s*:/i.test(argsOf(n)[0]?.text || '')) sink = ['redirect', 0];
        if (!sink) for (const [kind, names] of Object.entries(SINK)) if (own(names, name) && !own(AMBIG, name)) { sink = [kind, names[name]]; break; }
        const args = argsOf(n);
        if (sink) {
          const [kind, idx] = sink;
          if (idx === -1) { // Go exec.Command("sh", "-c", x)
            if (args.some((a) => a.text === '"-c"')) for (const a of args) { const tt = taintOf(a, env); if (tt) { report('command', n, tt, `run by a shell: ${name}()`); break; } }
          } else if (args[idx]) {
            const a = kind === 'redirect' && args.length > 1 && /^\d+$/.test(args[0].text) ? args[1] : args[idx]; // res.redirect(301, url)
            // a fixed own-site prefix ('/users/' + id, `https://mysite/${x}`) can't send the visitor elsewhere
            if (kind === 'redirect' && /^['"`](\s*location\s*:\s*)?(\/(?!\/)|https?:\/\/[\w.-]+\/)/i.test(a.text)) { /* safe */ }
            // Express res.sendFile / res.download with a { root } option refuse paths that leave root ("../" -> 403)
            else if (kind === 'path' && /^(sendFile|download)$/.test(name) && args.slice(idx + 1).some((o) => /^\{[\s\S]*\broot\s*:/.test(o.text))) { /* safe */ }
            else if (!(kind === 'command' && /^(array|list)$/.test(a.type) && !/shell\s*=\s*True/.test(n.text))) {
              const tt = taintOf(a, env);
              if (tt && !(kind === 'eval' && /setTimeout|setInterval/.test(name) && FUNC.test(a.type))) report(kind, n, tt, `${kind === 'sql' ? 'used in SQL' : kind === 'command' ? 'run as a command' : kind === 'eval' ? 'executed as code' : kind === 'path' ? 'used as a file path' : kind === 'ssrf' ? 'used as a URL to fetch' : kind === 'redirect' ? 'used as a redirect target' : 'written into HTML'}: ${name}()`);
            }
          }
        }
        // one level of same-file calls: tainted argument -> tainted parameter
        const def = fnDefs.get(name);
        if (def) args.forEach((a, i) => { const tt = taintOf(a, env); if (tt && def.params[i]) { const m = paramTaint.get(name) || new Map(); if (!m.has(i)) { m.set(i, chain(tt, { line: lineOf(n), code: snip(n), note: `passed into ${name}(${def.params[i]})` })); paramTaint.set(name, m); } } });
        return;
      }
      if (t === 'echo_statement' || t === 'print_intrinsic') { const tt = taintOf(n, env); if (tt) report('xss', n, tt, 'printed into the page (echo)'); }
      for (let i = 0; i < n.namedChildCount; i++) walk(n.namedChild(i), env);
    }
    function paramsOf(fn) {
      const p = fn.childForFieldName('parameters') || fn.childForFieldName('parameter');
      if (!p) return [];
      if (IDENT.test(p.type)) return [p.text];
      return p.namedChildren.map((c) => (c.childForFieldName('pattern') || c.childForFieldName('name') || c).text.replace(/[:=].*$/s, '').trim());
    }
    function nameOfFn(fn) {
      const n = fn.childForFieldName('name'); if (n) return n.text;
      const p = fn.parent; if (p && p.type === 'variable_declarator') return p.childForFieldName('name')?.text;
      return null;
    }
    function analyseFunction(fn, env) {
      const name = nameOfFn(fn), pt = name && paramTaint.get(name);
      if (pt) paramsOf(fn).forEach((p, i) => pt.has(i) && env.set(p, pt.get(i)));
      const body = fn.childForFieldName('body') || fn;
      if (body === fn) for (let i = 0; i < fn.namedChildCount; i++) walk(fn.namedChild(i), env); else walk(body, env);
    }
    // collect local function definitions for the inter-procedural step
    (function collect(n) {
      if (FUNC.test(n.type)) { const nm = nameOfFn(n); if (nm) fnDefs.set(nm, { node: n, params: paramsOf(n) }); }
      for (let i = 0; i < n.namedChildCount; i++) collect(n.namedChild(i));
    })(tree.rootNode);
    walk(tree.rootNode, new Map());
    if (paramTaint.size) { // second pass with tainted parameters
      for (const [nm] of paramTaint) { const d = fnDefs.get(nm); if (d) analyseFunction(d.node, new Map()); }
    }
    return findings.sort((a, b) => a.line - b.line);
  }
  const api = { analyse, SOURCES, SINK, SANITIZERS };
  root.CodeCityTaint = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof self !== 'undefined' ? self : globalThis);
