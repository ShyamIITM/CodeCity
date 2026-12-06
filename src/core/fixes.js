// Suggested fixes: turn a finding into a concrete before/after edit built from the real code.
// Only problems with a safe, mechanical fix get one; everything else keeps the rule's written advice.
// A suggestion is a starting point for the developer to review, never applied automatically.

const langOf = (path) => {
  const e = (path.match(/\.([a-z0-9]+)$/i) || [])[1]?.toLowerCase();
  return { js: 'js', jsx: 'js', mjs: 'js', cjs: 'js', ts: 'js', tsx: 'js', vue: 'js', svelte: 'js', py: 'py', php: 'php', java: 'java', kt: 'java', go: 'go', rb: 'rb', cs: 'cs' }[e] || null;
};
const SQL_WORD = /\b(SELECT|INSERT|UPDATE|DELETE|REPLACE|MERGE|WHERE|FROM)\b/i;

/** Split `a + "b" + c` (or PHP `a . "b"`) at top-level operators, outside strings, parentheses and brackets. */
export function splitConcat(expr, op = '+') {
  const parts = []; let depth = 0, q = null, cur = '';
  for (let i = 0; i < expr.length; i++) {
    const ch = expr[i];
    if (q) { cur += ch; if (ch === '\\') { cur += expr[++i] ?? ''; continue; } if (ch === q) q = null; continue; }
    if (ch === '"' || ch === "'" || ch === '`') { q = ch; cur += ch; continue; }
    if ('([{'.includes(ch)) depth++; else if (')]}'.includes(ch)) depth--;
    if (depth === 0 && ch === op && expr[i + 1] !== '=' && expr[i - 1] !== op && expr[i + 1] !== op) { parts.push(cur.trim()); cur = ''; continue; }
    cur += ch;
  }
  parts.push(cur.trim());
  return parts.filter((p) => p !== '');
}
const isStr = (p) => /^(["'])(?:\\.|(?!\1).)*\1$/s.test(p);
const unq = (p) => p.slice(1, -1);

/**
 * Rewrite an SQL string built from pieces into one string with placeholders, plus the values in order.
 * Understands `"..." + x`, template literals `${x}`, Python f-strings `{x}` and `"%s" % x`, PHP `"... $x"` and `.` joins.
 * @returns {{ sql, values, quote }} or null if the expression isn't a recognisable SQL string build.
 */
export function parameterize(expr, lang, ph = '?') {
  expr = expr.trim().replace(/;$/, '');
  const values = []; let sql = null;
  const n = () => (ph === '$n' ? '$' + (values.length) : ph);
  let m;
  if ((m = expr.match(/^`([^`]*)`$/s))) { // template literal
    sql = m[1].replace(/(['"]?)\$\{([^}]+)\}\1/g, (_, _q, v) => { values.push(v.trim()); return n(); });
  } else if (lang === 'py' && (m = expr.match(/^[fF](["'])(.*)\1$/s))) { // f-string
    sql = m[2].replace(/(['"]?)\{([^}]+)\}\1/g, (_, _q, v) => { values.push(v.trim()); return n(); });
  } else if (lang === 'py' && (m = expr.match(/^(["'])(.*)\1\s*%\s*(.+)$/s))) { // "..." % x  /  % (a, b)
    const args = m[3].trim().replace(/^\((.*)\)$/s, '$1').split(',').map((s) => s.trim()).filter(Boolean);
    let k = 0; sql = m[2].replace(/(['"]?)%[sdif]\1/g, () => { values.push(args[k++] ?? '?'); return n(); });
  } else if (lang === 'php' && (m = expr.match(/^"(.*)"$/s)) && /\$\w/.test(m[1])) { // "... $id ..."
    sql = m[1].replace(/(['"]?)\{?\$(\w+(?:->\w+|\[[^\]]+\])*)\}?\1/g, (_, _q, v) => { values.push('$' + v); return n(); });
  } else {
    const parts = splitConcat(expr, lang === 'php' ? '.' : '+');
    if (parts.length < 2 || !parts.some(isStr)) return null;
    sql = '';
    for (const p of parts) {
      if (isStr(p)) { sql += unq(p); continue; }
      // a value wrapped in quotes inside the SQL ('" + x + "') becomes a bare placeholder
      if (/['"]$/.test(sql)) sql = sql.slice(0, -1);
      values.push(p); sql += n() + '\u0000';
    }
    sql = sql.replace(/\u0000['"]/g, '').replace(/\u0000/g, '');
  }
  if (!sql || !values.length || !SQL_WORD.test(sql)) return null;
  return { sql, values };
}

/** The line of the flow (or the snippet) that builds the SQL text. */
function sqlLine(x) {
  const cands = [...(x.flow || []).map((s) => s.code), x.snippet].filter(Boolean);
  return cands.find((c) => SQL_WORD.test(c) && /["'`]/.test(c)) || null;
}
/** Name of the dangerous call, from the last flow step ("used in SQL: query()"). */
const sinkName = (x) => (x.flow?.at(-1)?.note.match(/(\w+)\(\)\s*$/) || [])[1] || null;

/**
 * Find a call `name(...)` in a line, with balanced parentheses.
 * @returns {{ start, open, close, args: string[] }} (start = index of the name) or null
 */
export function findCall(line, names) {
  const re = new RegExp(`\\b(${names.join('|')})\\s*\\(`, 'g'); let m;
  while ((m = re.exec(line))) {
    const open = m.index + m[0].length - 1; let depth = 0, q = null, i = open, firstComma = -1;
    for (; i < line.length; i++) {
      const ch = line[i];
      if (q) { if (ch === '\\') { i++; continue; } if (ch === q) q = null; continue; }
      if (ch === '"' || ch === "'" || ch === '`') { q = ch; continue; }
      if (ch === ',' && depth === 1 && firstComma < 0) firstComma = i;
      if (ch === '(' || ch === '[' || ch === '{') depth++; else if ((ch === ')' || ch === ']' || ch === '}') && --depth === 0) break;
    }
    if (depth === 0 && i < line.length) return { name: m[1], start: m.index, open, close: i, args: splitArgs(line.slice(open + 1, i)) };
    // the call continues on the next lines (e.g. a callback): usable only up to its first argument
    if (firstComma > 0) return { name: m[1], start: m.index, open, close: -1, firstComma, args: [line.slice(open + 1, firstComma).trim()] };
  }
  return null;
}
const replaceCall = (line, c, text) => line.slice(0, c.start) + text + line.slice(c.close + 1);
const SQL_SINKS = ['query', 'execute', 'executemany', 'raw', 'executeQuery', 'executeUpdate', 'Query', 'QueryRow', 'Exec', 'QueryContext', 'ExecContext', 'mysqli_query', 'mysql_query', 'pg_query', 'rawQuery', '\\$queryRawUnsafe'];

function fixSql(x, lang) {
  const build = sqlLine(x); if (!build || !lang) return null;
  const ph = lang === 'py' ? '%s' : lang === 'go' ? '$n' : '?';
  const semi = lang === 'py' || lang === 'go' ? '' : ';';
  const name = sinkName(x), sinkLine = (x.flow?.at(-1)?.code || x.snippet || '').trim();
  const call = findCall(sinkLine, name ? [name] : SQL_SINKS); if (!call) return null;
  const sqlIdx = /^(mysqli_query|pg_query)$/.test(call.name) || (/Context$/.test(call.name)) ? 1 : 0;
  // where is the SQL built: inline in the call, or assigned to a variable on an earlier line?
  let p, sqlRef, built = null, before;
  const inline = call.args[sqlIdx] && /["'`]/.test(call.args[sqlIdx]) && SQL_WORD.test(call.args[sqlIdx]);
  if (inline) {
    p = parameterize(call.args[sqlIdx], lang, ph); before = [sinkLine];
  } else {
    const m = build.trim().match(/^((?:(?:const|let|var|final|String|string)\s+)?(\$?[\w.]+)(?:\s*:\s*\w+)?\s*:?=)\s*(.+?);?$/);
    if (!m) return null;
    p = parameterize(m[3], lang, ph); sqlRef = m[2];
    if (p) built = `${m[1]} ${quoteSql(p.sql, lang, m[3])}${semi}`;
    before = [build.trim(), sinkLine];
  }
  if (!p) return null;
  const sqlArg = inline ? quoteSql(p.sql, lang, call.args[sqlIdx]) : sqlRef, vals = p.values;
  const args = [...call.args]; args[sqlIdx] = sqlArg;
  let after;
  if (lang === 'js') { args.splice(sqlIdx + 1, 0, `[${vals.join(', ')}]`); after = [built, replaceCall(sinkLine, call, `${call.name}(${args.join(', ')})`)]; }
  else if (lang === 'py') { args.splice(sqlIdx + 1, 0, `(${vals.join(', ')}${vals.length === 1 ? ',' : ''})`); after = [built, replaceCall(sinkLine, call, `${call.name}(${args.join(', ')})`)]; }
  else if (lang === 'go') { args.splice(sqlIdx + 1, 0, ...vals); after = [built, replaceCall(sinkLine, call, `${call.name}(${args.join(', ')})`)]; }
  else if (lang === 'php') {
    const recv = sinkLine.slice(0, call.start).match(/(\$\w+)\s*->\s*$/);
    const conn = /^(mysqli_query|pg_query)$/.test(call.name) ? call.args[0] : recv ? recv[1] : '$conn';
    after = [built, `$stmt = ${conn}->prepare(${sqlArg});`, `$stmt->bind_param("${'s'.repeat(vals.length)}", ${vals.join(', ')});`, '$stmt->execute();'];
  } else if (lang === 'java') {
    after = [built, `PreparedStatement ps = conn.prepareStatement(${sqlArg});`, ...vals.map((v, i) => `ps.setString(${i + 1}, ${v});`), `ResultSet rs = ps.${/Update/.test(call.name) ? 'executeUpdate' : 'executeQuery'}();`];
  } else return null;
  const note = { js: 'Use ? for MySQL/SQLite; for PostgreSQL (pg) write $1, $2… instead.', py: 'The driver quotes each value itself; never format values into the string.', go: 'Use ? instead of $1 for MySQL.', php: 'Use "i" instead of "s" in bind_param for integer columns.', java: 'Use setInt / setLong for numeric columns; conn is your java.sql.Connection.' }[lang];
  return { title: 'Pass the values as query parameters', before, after: after.filter(Boolean), note };
}
function quoteSql(sql, lang, original) {
  const q = lang === 'js' && /^['`]/.test(original.trim()) ? original.trim()[0] === '`' ? '"' : "'" : '"';
  return q + sql.replace(new RegExp(q, 'g'), '\\' + q) + q;
}

/** Split call arguments at top-level commas. */
export function splitArgs(s) {
  const out = []; let depth = 0, q = null, cur = '';
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (q) { cur += ch; if (ch === '\\') { cur += s[++i] ?? ''; continue; } if (ch === q) q = null; continue; }
    if (ch === '"' || ch === "'" || ch === '`') { q = ch; cur += ch; continue; }
    if ('([{'.includes(ch)) depth++; else if (')]}'.includes(ch)) depth--;
    if (ch === ',' && depth === 0) { out.push(cur.trim()); cur = ''; continue; }
    cur += ch;
  }
  if (cur.trim()) out.push(cur.trim());
  return out;
}

/** "ping -c 1 " + host  ->  ['"ping"', '"-c"', '"1"', 'host'] ; null if the command can't be split safely. */
function commandArgs(expr, lang) {
  let pieces;
  const t = expr.trim();
  if (/^`[^`]*`$/s.test(t)) pieces = t.slice(1, -1).split(/(\$\{[^}]+\})/).map((p) => (p.startsWith('${') ? { v: p.slice(2, -1).trim() } : { s: p }));
  else if (lang === 'py' && /^[fF]["']/.test(t)) pieces = t.slice(2, -1).split(/(\{[^}]+\})/).map((p) => (p.startsWith('{') ? { v: p.slice(1, -1).trim() } : { s: p }));
  else pieces = splitConcat(t, lang === 'php' ? '.' : '+').map((p) => (isStr(p) ? { s: unq(p) } : { v: p }));
  if (!pieces.some((p) => p.v)) return null;
  // split into shell words; a word can mix text and values ('/backups/' + name + '.tgz' is one argument)
  const words = []; let cur = null;
  for (const p of pieces) {
    if (p.v) { (cur ||= []).push(p); continue; }
    if (/[|;&<>$`*?~]/.test(p.s)) return null; // pipes, redirects and globs need a real shell: no mechanical fix
    const segs = p.s.split(/(\s+)/);
    for (const sg of segs) {
      if (/^\s+$/.test(sg)) { if (cur) words.push(cur); cur = null; }
      else if (sg) (cur ||= []).push({ s: sg });
    }
  }
  if (cur) words.push(cur);
  if (words.length < 2) return null;
  const join = lang === 'php' ? ' . ' : ' + ';
  return words.map((w) => (w.every((x) => x.s != null) ? JSON.stringify(w.map((x) => x.s).join(''))
    : w.length === 1 ? w[0].v : w.map((x) => (x.s != null ? JSON.stringify(x.s) : lang === 'py' ? `str(${x.v})` : x.v)).join(join)));
}

function fixCommand(x, lang) {
  const line = (x.flow?.at(-1)?.code || x.snippet || '').trim();
  let c;
  if (lang === 'js' && (c = findCall(line, ['execSync', 'exec']))) {
    const w = commandArgs(c.args[0], lang); if (!w) return null;
    const fn = c.name === 'exec' ? 'execFile' : 'execFileSync', head = `${fn}(${w[0]}, [${w.slice(1).join(', ')}]`;
    const after = c.close < 0 ? line.slice(0, c.start) + head + line.slice(c.firstComma) : replaceCall(line, c, `${[head, ...c.args.slice(1)].join(', ')})`);
    return { title: 'Run the program directly, without a shell', before: [line], after: [after],
      note: `Import ${fn} from 'child_process'. Arguments in an array are passed as-is, so ; | $( ) in user input can't start other commands.` };
  }
  if (lang === 'py' && (c = findCall(line, ['system', 'popen'])) && /\bos\.\s*$/.test(line.slice(0, c.start))) {
    const w = commandArgs(c.args[0], lang); if (!w) return null;
    const at = c.start - line.slice(0, c.start).match(/os\.\s*$/)[0].length;
    return { title: 'Use subprocess with a list of arguments', before: [line], after: [line.slice(0, at) + `subprocess.run([${w.join(', ')}], check=True${c.name === 'popen' ? ', capture_output=True, text=True' : ''})` + line.slice(c.close + 1)], note: 'import subprocess. A list is passed to the program directly; no shell parses the user input.' };
  }
  if (lang === 'py' && (c = findCall(line, ['run', 'call', 'check_output', 'check_call', 'Popen'])) && c.args.some((a) => /^shell\s*=\s*True$/.test(a))) {
    const w = commandArgs(c.args[0], lang), rest = c.args.slice(1).filter((a) => !/^shell\s*=/.test(a));
    return { title: 'Drop shell=True and pass a list', before: [line], after: [replaceCall(line, c, `${c.name}(${[w ? `[${w.join(', ')}]` : `shlex.split(${c.args[0]})`, ...rest].join(', ')})`)], note: w ? 'Without shell=True, metacharacters in the input are just text.' : 'shlex.split keeps the shell from interpreting the input; better still, build the list of arguments explicitly.' };
  }
  if (lang === 'php' && (c = findCall(line, ['shell_exec', 'exec', 'system', 'passthru']))) {
    const parts = splitConcat(c.args[0], '.'); if (parts.length < 2) return null;
    return { title: 'Quote every user value with escapeshellarg', before: [line], after: [replaceCall(line, c, `${c.name}(${parts.map((p) => (isStr(p) ? p : `escapeshellarg(${p})`)).join(' . ')})`)], note: 'escapeshellarg wraps the value in quotes the shell will not break out of.' };
  }
  if (lang === 'go' && (c = findCall(line, ['Command'])) && /^"(sh|bash)"$/.test(c.args[0]) && c.args[1] === '"-c"') {
    const w = commandArgs(c.args[2], 'go'); if (!w) return null;
    return { title: 'Call the program directly instead of sh -c', before: [line], after: [replaceCall(line, c, `Command(${w.join(', ')})`)], note: 'Arguments are passed as-is; no shell parses them.' };
  }
  return null;
}

function fixSecret(x, lang) {
  const line = (x.snippet || '').trim();
  const m = line.match(/^(.*?)(\b[A-Za-z_][\w]*)(\s*[:=]\s*)(["'`]).*?\4(.*)$/);
  if (!m || !lang) return null;
  const name = m[2], env = name.replace(/([a-z])([A-Z])/g, '$1_$2').toUpperCase();
  const read = { js: `process.env.${env}`, py: `os.environ["${env}"]`, php: `getenv('${env}')`, java: `System.getenv("${env}")`, go: `os.Getenv("${env}")`, rb: `ENV.fetch("${env}")`, cs: `Environment.GetEnvironmentVariable("${env}")` }[lang];
  return { title: 'Read the secret from the environment', before: [line], after: [`${m[1]}${name}${m[3]}${read}${m[5]}`],
    note: `Add ${env}= to .env.example (without the value), keep the real value in .env or your host's secret settings, and rotate the leaked one: it stays in git history.` };
}

/**
 * @param x     a finding {rule, file, line, snippet, flow?, fixed?, pkg?, version?, ecosystem?}
 * @returns {{ title, before: string[], after: string[], note? }} or null
 */
export function suggestFix(x) {
  const lang = langOf(x.file || ''), line = (x.snippet || '').trim();
  let m;
  switch (x.rule) {
    case 'taint-sql': case 'sql-injection': return fixSql(x, lang);
    case 'taint-command': case 'command-injection': return fixCommand(x, lang);
    case 'taint-xss': case 'js-xss-innerhtml': {
      const l = (x.flow?.at(-1)?.code || line).trim();
      if ((m = l.match(/^(.*?)\.(innerHTML|outerHTML)(\s*\+?=\s*)(.+)$/))) return { title: 'Insert it as text, not HTML', before: [l], after: [`${m[1]}.textContent${m[3]}${m[4]}`], note: 'If you really need HTML, clean it first: element.innerHTML = DOMPurify.sanitize(html).' };
      if (lang === 'php' && (m = l.match(/^(.*?\becho\s+)(.+?);?\s*$/))) return { title: 'Escape it before printing', before: [l], after: [`${m[1]}htmlspecialchars(${m[2]}, ENT_QUOTES, 'UTF-8');`] };
      if ((m = l.match(/^(.*?)document\.write(ln)?\((.+)\)(;?)$/))) return { title: 'Build the element as text', before: [l], after: [`${m[1]}document.body.append(document.createTextNode(${m[3]}))${m[4]}`] };
      return null;
    }
    case 'taint-eval': {
      // only for traced flows: we know user data reaches eval, so the intent is to read data, not to run code
      const l = (x.flow?.at(-1)?.code || line).trim(), c = findCall(l, ['eval']);
      if (!c || c.args.length !== 1 || /^\s*(['"`]|\/\/|#)/.test(l.slice(0, c.start).replace(/^.*[=(,:]\s*/, ''))) return null;
      if (lang === 'js') return { title: 'Parse the data instead of running it', before: [l], after: [replaceCall(l, c, `JSON.parse(${c.args[0]})`)], note: 'If the input is a math expression or a choice of action, use a small parser or a lookup table instead.' };
      if (lang === 'py') return { title: 'Use a safe literal parser', before: [l], after: [replaceCall(l, c, `ast.literal_eval(${c.args[0]})`)], note: 'import ast. literal_eval accepts only numbers, strings, lists, dicts… never code.' };
      return null;
    }
    case 'taint-redirect': {
      const l = (x.flow?.at(-1)?.code || line).trim();
      if ((m = l.match(/^(.*?\bredirect\(\s*(?:\d+\s*,\s*)?)([^)]+)\)(.*)$/))) return { title: 'Only allow redirects within your site', before: [l], after: ['const isLocalPath = (u) => typeof u === "string" && u.startsWith("/") && !u.startsWith("//") && !u.startsWith("/\\\\");', `${m[1]}isLocalPath(${m[2].trim()}) ? ${m[2].trim()} : "/")${m[3]}`] };
      return null;
    }
    case 'taint-path': {
      const l = (x.flow?.at(-1)?.code || line).trim();
      if (lang === 'js' && (m = l.match(/^(.*?\b(?:readFile|readFileSync|createReadStream|sendFile|writeFile|writeFileSync|unlink|unlinkSync|download)\()([^,)]+)(.*)$/)))
        return { title: 'Keep the path inside an allowed folder', before: [l], after: ['const safePath = (base, p) => { const full = path.resolve(base, p); if (!full.startsWith(path.resolve(base) + path.sep)) throw new Error("bad path"); return full; };', `${m[1]}safePath(BASE_DIR, ${m[2].trim()})${m[3]}`], note: 'Set BASE_DIR to the folder files may come from; "../" can no longer escape it.' };
      if (lang === 'py' && (m = l.match(/^(.*?\b(?:open|send_file)\()([^,)]+)(.*)$/)))
        return { title: 'Keep the path inside an allowed folder', before: [l], after: ['def safe_path(base, p):', '    full = os.path.realpath(os.path.join(base, p))', '    if not full.startswith(os.path.realpath(base) + os.sep): raise ValueError("bad path")', '    return full', `${m[1]}safe_path(BASE_DIR, ${m[2].trim()})${m[3]}`] };
      return null;
    }
    case 'secret-hardcoded-password': case 'secret-aws-key': case 'secret-github-token': case 'secret-google-key': case 'secret-stripe-key': case 'secret-slack-token': case 'secret-db-url':
      return fixSecret(x, lang);
    case 'js-loose-equality':
      if (!/[^=!]==[^=]|!=[^=]/.test(line)) return null;
      return { title: 'Use strict equality', before: [line], after: [line.replace(/([^=!<>])==(?!=)/g, '$1===').replace(/!=(?!=)/g, '!==')], note: '== converts types first ("1" == 1 is true); === compares as they are.' };
    case 'py-bare-except':
      return /except\s*:/.test(line) ? { title: 'Catch real errors only', before: [line], after: [line.replace(/except\s*:/, 'except Exception as e:')], note: 'A bare except also swallows Ctrl+C (KeyboardInterrupt) and SystemExit.' } : null;
    case 'py-except-pass':
      return { title: 'Log the error instead of hiding it', before: [line, '    pass'], after: [line.replace(/except\s*:/, 'except Exception as e:'), '    logging.exception("…failed")  # or re-raise'], note: 'import logging' };
    case 'empty-catch':
      if (lang === 'js' && (m = line.match(/catch\s*\((\w+)\)\s*\{\s*\}/))) return { title: 'Handle or report the error', before: [line], after: [line.replace(m[0], `catch (${m[1]}) { console.error(${m[1]}); throw ${m[1]}; }`)], note: 'Keep the throw unless this failure is truly expected; then log why it is safe to ignore.' };
      if ((lang === 'java' || lang === 'cs') && (m = line.match(/catch\s*\(([\w.]+)\s+(\w+)\)\s*\{\s*\}/))) return { title: 'Handle or report the error', before: [line], after: [line.replace(m[0], `catch (${m[1]} ${m[2]}) { logger.error("…failed", ${m[2]}); throw ${m[2]}; }`)] };
      return null;
    case 'weak-random-secret':
      if (lang === 'js' && /Math\.random\(\)/.test(line)) return { title: 'Use a cryptographic random value', before: [line], after: [line.replace(/Math\.random\(\)(\.toString\(\d+\))?(\.(slice|substring|substr)\([^)]*\))?/, 'crypto.randomUUID()')], note: 'crypto.randomUUID() is built into browsers and Node 19+; Math.random can be predicted.' };
      if (lang === 'py' && /random\.\w+\(/.test(line)) return { title: 'Use the secrets module', before: [line], after: [line.replace(/random\.\w+\([^)]*\)/, 'secrets.token_urlsafe(32)')], note: 'import secrets' };
      return null;
    case 'tls-disabled':
      if (/rejectUnauthorized\s*:\s*false/.test(line)) return { title: 'Turn certificate checks back on', before: [line], after: [line.replace(/rejectUnauthorized\s*:\s*false/, 'rejectUnauthorized: true')] };
      if (/verify\s*=\s*False/.test(line)) return { title: 'Turn certificate checks back on', before: [line], after: [line.replace(/verify\s*=\s*False/, 'verify=True')], note: 'For a private CA, pass verify="/path/to/ca.pem" instead.' };
      if (/InsecureSkipVerify\s*:\s*true/.test(line)) return { title: 'Turn certificate checks back on', before: [line], after: [line.replace(/InsecureSkipVerify\s*:\s*true/, 'InsecureSkipVerify: false')] };
      return null;
    case 'js-debugger': return { title: 'Remove the breakpoint', before: [line], after: [line.replace(/\bdebugger\s*;?/, '').trim() || '(delete this line)'] };
    case 'vulnerable-dependency':
      if (!x.fixed || !x.pkg) return null;
      return { title: `Upgrade ${x.pkg} to ${x.fixed}`, before: [`${x.pkg}@${x.version}`], after: [{ npm: `npm install ${x.pkg}@^${x.fixed}`, PyPI: `pip install "${x.pkg}>=${x.fixed}"`, Go: `go get ${x.pkg}@v${x.fixed.replace(/^v/, '')}`, 'crates.io': `cargo update -p ${x.pkg} --precise ${x.fixed}`, Packagist: `composer require ${x.pkg}:^${x.fixed}`, RubyGems: `bundle update ${x.pkg}`, Maven: `<version>${x.fixed}</version>`, Pub: `dart pub upgrade ${x.pkg}` }[x.ecosystem] || `upgrade to ${x.fixed}`], note: 'Run your tests after upgrading; check the changelog for breaking changes.' };
    default: return null;
  }
}
