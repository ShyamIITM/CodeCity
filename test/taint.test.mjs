// Run: node test/taint.test.mjs
// Taint tracking on real Tree-sitter parses: untrusted input must be followed to the dangerous call,
// and sanitised or constant data must NOT be reported.
import { createRequire } from 'module';
import { fileURLToPath } from 'url';
import path from 'path';
const require = createRequire(import.meta.url);
const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), '..');
const TreeSitter = require(path.join(ROOT, 'vendor/tree-sitter/tree-sitter.js'));
const { analyse } = require(path.join(ROOT, 'taint.js'));

await TreeSitter.init();
const langs = {};
const LANG = { js: 'javascript', ts: 'typescript', py: 'python', php: 'php', java: 'java', go: 'go' };
async function run(ext, code) {
  const l = LANG[ext];
  langs[l] ||= await TreeSitter.Language.load(path.join(ROOT, `vendor/tree-sitter/tree-sitter-${l}.wasm`));
  const p = new TreeSitter(); p.setLanguage(langs[l]);
  const tree = p.parse(code), out = analyse(tree, code);
  tree.delete(); p.delete();
  return out;
}
let pass = 0, fail = 0;
async function has(ext, code, rule, line, minSteps = 2) {
  const f = (await run(ext, code)).filter((x) => x.rule === rule);
  const ok = f.some((x) => (line == null || x.line === line) && x.flow.length >= minSteps);
  if (ok) pass++; else { fail++; console.log('FAIL has', rule, ext, JSON.stringify(f)); console.log(code); }
}
async function not(ext, code, rule) {
  const f = (await run(ext, code)).filter((x) => !rule || x.rule === rule);
  if (!f.length) pass++; else { fail++; console.log('FAIL not', rule, ext, JSON.stringify(f)); console.log(code); }
}

// ---- JavaScript / TypeScript
await has('js', `app.get('/u', (req, res) => {
  const id = req.query.id;
  const sql = "SELECT * FROM users WHERE id = " + id;
  db.query(sql, (e, rows) => res.json(rows));
});`, 'taint-sql', 4, 3);
await not('js', `app.get('/u', (req, res) => {
  const id = parseInt(req.query.id);
  db.query("SELECT * FROM users WHERE id = " + id);
});`, 'taint-sql');
await not('js', `app.get('/u', (req, res) => { db.query("SELECT * FROM users WHERE id = ?", [req.query.id]); });`, 'taint-sql');
await has('js', `const { exec } = require('child_process');
app.post('/ping', (req, res) => {
  const { host } = req.body;
  exec(\`ping -c 1 \${host}\`, (e, out) => res.send(out));
});`, 'taint-command', 4);
await has('js', `const q = location.search;
const name = new URLSearchParams(q).get('name');
document.getElementById('hi').innerHTML = 'Hello ' + name;`, 'taint-xss', 3, 3);
await not('js', `const name = 'world';
document.getElementById('hi').innerHTML = 'Hello ' + name;`, 'taint-xss');
await has('js', `app.get('/f', (req, res) => { res.sendFile(req.params.file); });`, 'taint-path', 1, 2);
await has('js', `app.get('/go', (req, res) => { const to = req.query.next; res.redirect(to); });`, 'taint-redirect', 1);
await has('ts', `function calc(req: Request) { const expr: string = req.body.expr; return eval(expr); }`, 'taint-eval', 1);
await not('js', `setTimeout(() => run(req.query.x), 10);`, 'taint-eval');
// one level of same-file calls: tainted argument -> parameter -> sink
await has('js', `function findUser(name) {
  return db.query("SELECT * FROM users WHERE name = '" + name + "'");
}
app.get('/u', (req, res) => { findUser(req.query.name); });`, 'taint-sql', 2, 3);
// reassignment with a constant clears taint
await not('js', `app.get('/u', (req, res) => { let id = req.query.id; id = 5; db.query("SELECT " + id); });`, 'taint-sql');
await has('js', `app.get('/u', (req, res) => { let w = "x"; w += req.query.w; db.query("SELECT * FROM t WHERE " + w); });`, 'taint-sql');

// ---- Python
await has('py', `@app.route("/u")
def user():
    uid = request.args.get("id")
    q = "SELECT * FROM users WHERE id = %s" % uid
    cursor.execute(q)`, 'taint-sql', 5, 3);
await not('py', `def user():
    uid = request.args.get("id")
    cursor.execute("SELECT * FROM users WHERE id = %s", (uid,))`, 'taint-sql');
await not('py', `def user():
    uid = int(request.args.get("id"))
    cursor.execute("SELECT * FROM users WHERE id = %d" % uid)`, 'taint-sql');
await has('py', `import os
def ping():
    host = request.form["host"]
    os.system("ping " + host)`, 'taint-command', 4);
await not('py', `import shlex, os
def ping():
    host = shlex.quote(request.form["host"])
    os.system("ping " + host)`, 'taint-command');
await has('py', `import subprocess
def run():
    cmd = request.args.get("c")
    subprocess.run(cmd, shell=True)`, 'taint-command', 4);
await not('py', `import subprocess
def run():
    f = request.args.get("f")
    subprocess.run(["ls", f])`, 'taint-command');
await has('py', `def calc():
    expr = request.form["expr"]
    return eval(expr)`, 'taint-eval', 3);
await not('py', `name = input("name? ")
print(eval(name))`, 'taint-eval');   // local user evaluating their own input
await not('php', `<?php $dirs = $_SERVER['argv']; shell_exec("ls " . $dirs[1]);`, 'taint-command');
await has('py', `def show():
    p = request.args["p"]
    return open(p).read()`, 'taint-path', 3);

// ---- PHP
await has('php', `<?php
$id = $_GET["id"];
$sql = "SELECT * FROM users WHERE id = $id";
mysqli_query($conn, $sql);`, 'taint-sql', 4, 3);
await not('php', `<?php
$id = intval($_GET["id"]);
mysqli_query($conn, "SELECT * FROM users WHERE id = " . $id);`, 'taint-sql');
await has('php', `<?php
$name = $_POST['name'];
echo "Hello " . $name;`, 'taint-xss', 3);
await not('php', `<?php
$name = htmlspecialchars($_POST['name']);
echo "Hello " . $name;`, 'taint-xss');
await has('php', `<?php shell_exec("ls " . $_GET['dir']);`, 'taint-command', 1, 2);

// ---- Java
await has('java', `class C { void get(HttpServletRequest request, Statement stmt) throws Exception {
  String id = request.getParameter("id");
  String q = "SELECT * FROM users WHERE id = '" + id + "'";
  stmt.executeQuery(q);
} }`, 'taint-sql', 4, 3);
await not('java', `class C { void get(HttpServletRequest request, Connection c) throws Exception {
  int id = Integer.parseInt(request.getParameter("id"));
  c.createStatement().executeQuery("SELECT * FROM users WHERE id = " + id);
} }`, 'taint-sql');
await has('java', `class C { void run(HttpServletRequest request) throws Exception {
  String cmd = request.getParameter("cmd");
  Runtime.getRuntime().exec(cmd);
} }`, 'taint-command', 3);

// ---- Go
await has('go', `package main
func h(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	db.Query("SELECT * FROM users WHERE id = " + id)
}`, 'taint-sql', 4, 3);
await not('go', `package main
func h(w http.ResponseWriter, r *http.Request) {
	id := r.URL.Query().Get("id")
	db.Query("SELECT * FROM users WHERE id = $1", id)
}`, 'taint-sql');
await has('go', `package main
func h(w http.ResponseWriter, r *http.Request) {
	f := r.FormValue("f")
	exec.Command("sh", "-c", "cat " + f).Run()
}`, 'taint-command', 4);
await not('go', `package main
func h(w http.ResponseWriter, r *http.Request) {
	f := r.FormValue("f")
	exec.Command("cat", f).Run()
}`, 'taint-command');

// ---- false alarms seen on real repositories
await not('js', `app.get('/u/:id', (req, res) => { const id = req.params.id; res.redirect('/users/' + id); });`, 'taint-redirect');
await has('js', `app.get('/x', (req, res) => { res.redirect(302, req.query.to); });`, 'taint-redirect');
await not('js', `const dir = process.argv[2]; fs.readFileSync(dir + '/a.json');`, 'taint-path');   // a CLI user owns their files
await not('py', `import sys, subprocess\nsubprocess.Popen([sys.argv[0], "x"])`);
await not('js', `cli.execute(process.argv);`, 'taint-sql');                                     // not a database
await not('js', `const u = window.location.href; fetch(u + '/poll');`, 'taint-ssrf');            // browser fetch isn't SSRF
await not('go', `package m\nfunc f(r *http.Request) { u := r.URL.RawQuery; pattern.Exec(u) }`, 'taint-sql');
await has('go', `package m\nfunc f(r *http.Request) { u := r.URL.RawQuery; db.Exec("DELETE FROM t WHERE " + u) }`, 'taint-sql');
await has('py', `import sys\nq = sys.argv[1]\ncursor.execute("SELECT * FROM t WHERE n = '" + q + "'")`, 'taint-sql');
// the source is always the first step, even on long chains
{ const f = await run('js', `app.get('/a', (req, res) => { const a = req.query.a; const b = a; const c = b; const d = c; const e = d; const g = e; db.query("SELECT " + g); });`);
  if (f[0]?.flow[0].note.startsWith('HTTP request') && f[0].flow.length <= 5) pass++; else { fail++; console.log('FAIL long chain', JSON.stringify(f)); } }

// ---- nothing tainted at all
await not('js', `const fs = require('fs'); fs.readFileSync('config.json'); db.query('SELECT 1'); eval('2+2');`);

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
