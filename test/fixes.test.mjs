// Run: node test/fixes.test.mjs
// Suggested fixes are built from real findings (the same taint analysis the app runs) and must produce
// the exact safe code, or no suggestion at all when there is no safe mechanical fix.
import { suggestFix, parameterize, splitConcat } from '../src/core/fixes.js';
import { CodeCityTaint, parse } from '../src/node/runtime.mjs';
import { scanFile } from '../src/core/scan.js';
import { taintFindings } from '../src/core/scan.js';

let pass = 0, fail = 0;
const ok = (c, name, info) => { if (c) pass++; else { fail++; console.log('FAIL', name, info !== undefined ? JSON.stringify(info, null, 1) : ''); } };
const LANG = { js: 'javascript', ts: 'typescript', py: 'python', php: 'php', java: 'java', go: 'go' };
async function traced(file, code, rule) {
  const ext = file.split('.').pop(), tree = await parse(LANG[ext], code);
  try { return taintFindings(file, CodeCityTaint.analyse(tree, code)).find((x) => x.rule === rule); } finally { tree.delete(); }
}
const fixOf = async (file, code, rule) => { const x = await traced(file, code, rule); return x ? suggestFix(x) : 'NO FINDING'; };
const pattern = (file, text, rule) => { const x = scanFile({ path: file, text }).find((f) => f.rule === rule); return x ? suggestFix(x) : 'NO FINDING'; };

// ---- helpers
ok(JSON.stringify(splitConcat(`"a, b" + f(x, y) + c`)) === JSON.stringify(['"a, b"', 'f(x, y)', 'c']), 'splitConcat respects strings and calls');
ok(parameterize(`"SELECT * FROM u WHERE id = " + id`, 'js').sql === 'SELECT * FROM u WHERE id = ?', 'concat -> ?');
ok(parameterize(`"SELECT * FROM u WHERE n = '" + name + "'"`, 'js').sql === 'SELECT * FROM u WHERE n = ?', 'quoted value -> bare ?');
ok(parameterize('`SELECT * FROM u WHERE a = ${a} AND b = \'${b}\'`', 'js').values.join() === 'a,b', 'template literal values in order');
ok(parameterize(`f"SELECT * FROM t WHERE x = {x}"`, 'py', '%s').sql === 'SELECT * FROM t WHERE x = %s', 'python f-string');
ok(parameterize(`"SELECT * FROM t WHERE x = %s" % uid`, 'py', '%s').values[0] === 'uid', 'python % formatting');
ok(parameterize(`"SELECT * FROM u WHERE id = $id"`, 'php').values[0] === '$id', 'php interpolation');
ok(parameterize(`"SELECT * FROM u WHERE id = " + id + " AND n = " + n`, 'go', '$n').sql === 'SELECT * FROM u WHERE id = $1 AND n = $2', 'go numbered placeholders');
ok(parameterize(`"hello " + name`, 'js') === null, 'not SQL -> null');

// ---- SQL injection, from traced flows
{
  const f = await fixOf('a.js', `app.get('/u', (req, res) => {\n  const sql = "SELECT * FROM users WHERE name = '" + req.query.name + "'";\n  db.query(sql, (e, r) => res.json(r));\n});`, 'taint-sql');
  ok(f && f.after[0] === `const sql = "SELECT * FROM users WHERE name = ?";` && f.after[1] === 'db.query(sql, [req.query.name], (e, r) => res.json(r));', 'JS: placeholder + params array, callback kept', f);
}
{
  const f = await fixOf('a.js', `app.get('/u', (req, res) => { db.query("SELECT * FROM t WHERE id = " + req.params.id); });`, 'taint-sql');
  ok(f && f.after.at(-1).includes('db.query("SELECT * FROM t WHERE id = ?", [req.params.id])'), 'JS: inline SQL in the call', f);
}
{
  const f = await fixOf('a.py', `def user():\n    uid = request.args.get("id")\n    q = "SELECT * FROM users WHERE id = %s" % uid\n    cursor.execute(q)`, 'taint-sql');
  ok(f && f.after[0] === 'q = "SELECT * FROM users WHERE id = %s"' && f.after[1] === 'cursor.execute(q, (uid,))', 'Python: execute with a tuple', f);
}
{
  const f = await fixOf('a.php', `<?php\n$id = $_GET["id"];\n$sql = "SELECT * FROM users WHERE id = $id";\nmysqli_query($conn, $sql);`, 'taint-sql');
  ok(f && f.after.includes('$stmt = $conn->prepare($sql);') && f.after.includes('$stmt->bind_param("s", $id);'), 'PHP: prepared statement', f);
}
{
  const f = await fixOf('a.java', `class C { void get(HttpServletRequest request, Statement stmt) throws Exception {\n  String id = request.getParameter("id");\n  String q = "SELECT * FROM users WHERE id = '" + id + "'";\n  stmt.executeQuery(q);\n} }`, 'taint-sql');
  ok(f && f.after.some((l) => l.includes('prepareStatement(q)')) && f.after.includes('ps.setString(1, id);'), 'Java: PreparedStatement', f);
}
{
  const f = await fixOf('a.go', `package main\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tid := r.URL.Query().Get("id")\n\tdb.Query("SELECT * FROM users WHERE id = " + id)\n}`, 'taint-sql');
  ok(f && f.after.at(-1) === 'db.Query("SELECT * FROM users WHERE id = $1", id)', 'Go: $1 + argument', f);
}

// ---- command injection
{
  const f = await fixOf('a.js', "const { exec } = require('child_process');\napp.post('/p', (req, res) => {\n  const { host } = req.body;\n  exec(`ping -c 1 ${host}`, (e, out) => res.send(out));\n});", 'taint-command');
  ok(f && f.after[0] === 'execFile("ping", ["-c", "1", host], (e, out) => res.send(out));', 'JS exec -> execFile with args', f);
}
{
  const f = await fixOf('a.py', `import os\ndef ping():\n    host = request.form["host"]\n    os.system("ping " + host)`, 'taint-command');
  ok(f && f.after[0] === 'subprocess.run(["ping", host], check=True)', 'Python os.system -> subprocess list', f);
}
{
  const f = await fixOf('a.py', `import subprocess\ndef run():\n    cmd = request.args.get("c")\n    subprocess.run(cmd, shell=True)`, 'taint-command');
  ok(f && f.after[0] === 'subprocess.run(shlex.split(cmd))', 'Python shell=True dropped', f);
}
ok((await fixOf('a.php', `<?php shell_exec("ls " . $_GET['dir']);`, 'taint-command'))?.after?.[0] === `<?php shell_exec("ls " . escapeshellarg($_GET['dir']));`, 'PHP escapeshellarg');
{
  const f = await fixOf('a.go', `package main\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tf := r.FormValue("f")\n\texec.Command("sh", "-c", "cat " + f).Run()\n}`, 'taint-command');
  ok(f && f.after[0] === 'exec.Command("cat", f).Run()', 'Go sh -c -> direct', f);
}
ok((await fixOf('a.js', "app.get('/b', (req, res) => { exec('tar czf /backups/' + req.query.name + '.tgz uploads/'); });", 'taint-command'))?.after[0].includes(`{ execFile("tar", ["czf", "/backups/" + req.query.name + ".tgz", "uploads/"]); }`), 'JS exec: argument built from pieces stays one argument');
ok((await fixOf('a.js', "app.get('/b', (req, res) => {\n  const name = req.query.name;\n  exec('tar czf /b/' + name + '.tgz up/', (err) => {\n    res.send('ok');\n  });\n});", 'taint-command'))?.after[0] === `execFile("tar", ["czf", "/b/" + name + ".tgz", "up/"], (err) => {`, 'JS exec with a multi-line callback');
ok(await fixOf('a.js', "app.get('/x', (req, res) => { exec('cat ' + req.query.f + ' | grep x'); });", 'taint-command') === null, 'pipes: no mechanical fix');

// ---- other traced kinds
ok((await fixOf('a.js', `const q = location.search;\ndocument.getElementById('hi').innerHTML = 'Hello ' + q;`, 'taint-xss'))?.after[0] === `document.getElementById('hi').textContent = 'Hello ' + q;`, 'innerHTML -> textContent');
ok((await fixOf('a.php', `<?php\n$name = $_POST['name'];\necho "Hello " . $name;`, 'taint-xss'))?.after[0] === `echo htmlspecialchars("Hello " . $name, ENT_QUOTES, 'UTF-8');`, 'PHP echo escaped');
ok((await fixOf('a.py', `def calc():\n    expr = request.form["expr"]\n    return eval(expr)`, 'taint-eval'))?.after[0] === 'return ast.literal_eval(expr)', 'Python eval -> literal_eval');
ok(pattern('a.py', 'eval(compile(src, path, "exec"), ctx)', 'eval') === null, 'plain eval pattern: no mechanical fix');
ok(pattern('a.js', "var xss = 'javascript:eval(document.body.innerHTML)';", 'eval') === null || pattern('a.js', "var xss = 'javascript:eval(document.body.innerHTML)';", 'eval') === 'NO FINDING', 'eval inside a string: no fix');
ok((await fixOf('a.js', `app.get('/go', (req, res) => { const to = req.query.next; res.redirect(to); });`, 'taint-redirect'))?.after[1].includes('isLocalPath(to) ? to : "/"'), 'open redirect guarded');
ok((await fixOf('a.js', `app.get('/f', (req, res) => { res.sendFile(req.params.file); });`, 'taint-path'))?.after[1].includes('safePath(BASE_DIR, req.params.file)'), 'path traversal guarded');

// ---- pattern rules
ok(pattern('a.js', 'if (a == b) {}', 'js-loose-equality')?.after[0] === 'if (a === b) {}', '== -> ===');
ok(pattern('a.js', 'if (a != 1 && b == 2) {}', 'js-loose-equality')?.after[0] === 'if (a !== 1 && b === 2) {}', '!= and == both');
ok(pattern('a.py', 'try:\n    x()\nexcept:\n    log()', 'py-bare-except')?.after[0] === 'except Exception as e:', 'bare except');
ok(pattern('a.js', 'try { x(); } catch (e) {}', 'empty-catch')?.after[0].includes('catch (e) { console.error(e); throw e; }'), 'empty catch');
ok(pattern('a.js', 'const token = Math.random().toString(36).slice(2);', 'weak-random-secret')?.after[0] === 'const token = crypto.randomUUID();', 'Math.random token');
ok(pattern('a.js', 'https.request({ rejectUnauthorized: false })', 'tls-disabled')?.after[0].includes('rejectUnauthorized: true'), 'TLS on');
{
  const f = pattern('server/auth.js', 'const JWT_SECRET = "mySuperSecret123";', 'secret-hardcoded-password');
  ok(f?.after[0] === 'const JWT_SECRET = process.env.JWT_SECRET;' && /rotate/.test(f.note), 'secret -> env var + rotate note', f);
  const p = pattern('cfg.py', 'password = "Tr0ub4dor3x"', 'secret-hardcoded-password');
  ok(p?.after[0] === 'password = os.environ["PASSWORD"]', 'python env var', p);
}
ok(suggestFix({ rule: 'vulnerable-dependency', file: 'package-lock.json', pkg: 'lodash', version: '4.17.15', fixed: '4.17.21', ecosystem: 'npm' })?.after[0] === 'npm install lodash@^4.17.21', 'dependency bump');
ok(suggestFix({ rule: 'vulnerable-dependency', file: 'x', pkg: 'a', version: '1' }) === null, 'no fixed version -> no fix');
ok(suggestFix({ rule: 'todo-marker', file: 'a.js', snippet: '// TODO' }) === null, 'no fix for TODOs');

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
