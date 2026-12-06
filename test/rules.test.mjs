// Run: node test/rules.test.mjs
// Every rule gets at least one file that MUST trigger it (with the exact line) and one that must NOT.
import { scanFile, scanRepo, parseManifests, RULES, mask, codePatternRule, astFindings } from '../src/core/scan.js';

let pass = 0, fail = 0;
const has = (path, text, rule, line) => {
  const f = scanFile({ path, text }).filter((x) => x.rule === rule);
  const ok = f.length > 0 && (line == null || f.some((x) => x.line === line));
  report(ok, `${rule} fires in ${path}${line ? ' @L' + line : ''}`, f);
};
const not = (path, text, rule) => {
  const f = scanFile({ path, text }).filter((x) => x.rule === rule);
  report(f.length === 0, `${rule} silent in ${path}`, f);
};
function report(ok, name, f) { if (ok) pass++; else { fail++; console.log('FAIL', name, JSON.stringify(f.map((x) => [x.line, x.snippet]))); } }

const AWS = 'AKIA' + 'ABCDEFGHIJKLMNOP';
// ---- secrets
has('src/config.js', `const a = 1;\nconst key = "${AWS}";`, 'secret-aws-key', 2);
not('src/config.js', `const key = process.env.AWS_KEY;`, 'secret-aws-key');
has('x.py', `TOKEN = "ghp_${'a'.repeat(36)}"`, 'secret-github-token', 1);
has('app.js', `const k = "AIza${'b'.repeat(35)}";`, 'secret-google-key');
has('pay.rb', `Stripe.api_key = "sk_live_${'c'.repeat(24)}"`, 'secret-stripe-key');
has('notify.sh', `SLACK=xoxb-123456789012-abcdefghij`, 'secret-slack-token');
has('deploy/key.txt', `-----BEGIN RSA PRIVATE KEY-----\nMIIE...`, 'secret-private-key', 1);
has('backend/db.js', `mongoose.connect("mongodb+srv://admin:S3cretPass@cluster0.abc.mongodb.net/medi")`, 'secret-db-url');
not('backend/db.js', `mongoose.connect(process.env.MONGO_URI)`, 'secret-db-url');
not('backend/db.js', `// e.g. mongodb://user:password@localhost/db`, 'secret-db-url');
not('lib/pipeline.js', `// connects to mysql://foo:bar@localhost with a throwaway key`, 'secret-db-url');
has('app/x.js', `const re = /^([0-9]+)+$/;`, 'redos-nested-quantifier');
has('app/x.js', `const re = /^(a+)+$/;`, 'redos-nested-quantifier');
not('app/x.js', `if (/^\\d+(\\.\\d+)+$/.test(v)) ok();`, 'redos-nested-quantifier');
not('app/x.js', `const re = /^\\w+(-\\w+)*$/;`, 'redos-nested-quantifier');
has('app/x.js', `src = src.replace( /^(?:\\s*\\/\\/[^\\r\\n]*|\\s*)+/, '' );`, 'redos-nested-quantifier');
not('app/x.js', `const P = /^((?:;[^,;=]+=[^,;]+)*)(;base64)?,/i;`, 'redos-nested-quantifier');
has('server/auth.js', `const JWT_SECRET = "mySuperSecret123";`, 'secret-hardcoded-password', 1);
not('server/auth.js', `const JWT_SECRET = process.env.JWT_SECRET || "changeme";`, 'secret-hardcoded-password');
not('server/auth.js', `const password = "";`, 'secret-hardcoded-password');
not('tests/auth.test.js', `const password = "hunter2hunter";`, 'secret-hardcoded-password');
// masking never prints the secret
const s = scanFile({ path: 'a.js', text: `const password = "hunter2hunter";` })[0];
report(s && !s.snippet.includes('hunter2hunter'), 'snippet is masked', [s]);
report(!mask(`mongodb://u:pass1234@h`).includes('pass1234'), 'db url masked', []);
report(mask('DATABASE_URL=postgres://admin:Pa55w0rd!@db:5432/app') === 'DATABASE_URL=postgres://admin:••••••@db:5432/app', 'url mask keeps the rest readable', [mask('DATABASE_URL=postgres://admin:Pa55w0rd!@db:5432/app')]);
report(!mask('API_SECRET=abcdef123456').includes('abcdef123456'), 'env value masked', []);

// ---- hygiene
has('a.py', `x = 1\n<<<<<<< HEAD\ny = 2\n=======\ny = 3\n>>>>>>> branch`, 'merge-conflict', 2);
not('a.md', `Use <<< to shift`, 'merge-conflict');
has('a.go', `// TODO: handle timeout\nfunc f() {}`, 'todo-marker', 1);
has('.env', `DB_PASS=abc\nPORT=3000`, 'env-committed', 1);
not('.env.example', `DB_PASS=`, 'env-committed');
has('certs/server.key', '', 'key-file-committed');
has('node_modules/x/index.js', '', 'deps-committed');

// ---- code smells
has('svc.js', `try {\n  run();\n} catch (e) {}\n`, 'empty-catch', 3);
has('Svc.java', `try { run(); }\ncatch (Exception e) {\n}\n`, 'empty-catch', 2);
not('svc.js', `try { run(); } catch (e) { console.error(e); }`, 'empty-catch');
has('calc.js', `const r = eval(userInput);`, 'eval', 1);
has('calc.py', `result = eval(expr)`, 'eval', 1);
not('re.js', `const m = /a/.exec(s);`, 'eval');
not('run.js', `exec("ls", cb)`, 'eval');
has('db.js', 'db.query("SELECT * FROM users WHERE id = " + req.params.id);', 'sql-injection', 1);
has('db.js', 'db.query(`SELECT * FROM users WHERE id = ${id}`);', 'sql-injection', 1);
has('db.js', `db.query("SELECT * FROM users WHERE name = '" + req.query.name + "'");`, 'sql-injection', 1); // quote inside the string
has('db.php', `$q = 'SELECT * FROM users WHERE id = ' . $id;`, 'sql-injection', 1);
not('ui.js', 'log("Selected items from list" + x);', 'sql-injection');
has('db.py', 'cur.execute(f"SELECT * FROM users WHERE name = \'{name}\'")', 'sql-injection', 1);
has('db.go', 'q := fmt.Sprintf("SELECT * FROM t WHERE id=%s", id)', 'sql-injection');
not('db.js', 'db.query("SELECT * FROM users WHERE id = ?", [id]);', 'sql-injection');
has('run.js', 'exec(`ls ${dir}`);', 'command-injection', 1);
has('run.py', 'subprocess.run(cmd, shell=True)', 'command-injection', 1);
has('run.py', 'os.system("rm " + path)', 'command-injection', 1);
not('run.py', 'subprocess.run(["ls", path])', 'command-injection');
has('http.js', `https.request({ rejectUnauthorized: false })`, 'tls-disabled', 1);
has('http.py', `requests.get(url, verify=False)`, 'tls-disabled', 1);
has('client.go', `&tls.Config{InsecureSkipVerify: true}`, 'tls-disabled', 1);
not('http.py', `requests.get(url, verify=True)`, 'tls-disabled');
has('otp.js', `const otp = Math.floor(Math.random() * 1e6);`, 'weak-random-secret', 1);
has('tok.py', `token = random.randint(1000, 9999)`, 'weak-random-secret', 1);
not('ui.js', `const hue = Math.random() * 360;`, 'weak-random-secret');
has('auth.php', `$h = md5($password);`, 'weak-hash-password', 1);
not('auth.js', `const h = await bcrypt.hash(password, 10);`, 'weak-hash-password');

// ---- JS
has('ui.js', `el.innerHTML = user.name;`, 'js-xss-innerhtml', 1);
not('ui.js', `el.innerHTML = "<b>Hi</b>";`, 'js-xss-innerhtml');
has('ui.js', 'el.innerHTML = `<b>${user.name}</b>`;', 'js-xss-innerhtml', 1);
not('ui.js', 'el.innerHTML = `<b>${esc(user.name)}</b>`;', 'js-xss-innerhtml');
not('svc.js', `try { run(); } catch { /* storage full: cache is optional */ }`, 'empty-catch');
has('ui.jsx', `<div dangerouslySetInnerHTML={{ __html: post.body }} />`, 'js-xss-innerhtml', 1);
has('a.js', `function f(){\n  debugger;\n}`, 'js-debugger', 2);
has('a.js', `if (a == b) {}`, 'js-loose-equality', 1);
not('a.js', `if (a === b && c !== d) {}`, 'js-loose-equality');
not('a.js', `if (a == null) {}`, 'js-loose-equality');
has('server.js', `app.use(cors());`, 'js-cors-any', 1);
not('server.js', `app.use(cors({ origin: ["https://a.com"] }));`, 'js-cors-any');
has('auth.js', `const user = jwt.decode(token);`, 'js-jwt-no-verify', 1);
not('auth.js', `const user = jwt.verify(token, KEY);\nconst h = jwt.decode(token);`, 'js-jwt-no-verify');
has('src/app.js', `console.log(user);`, 'js-console-log', 1);
not('scripts/seed.js', `console.log("done");`, 'js-console-log');

// ---- Python
has('a.py', `try:\n    x()\nexcept:\n    log()`, 'py-bare-except', 3);
not('a.py', `try:\n    x()\nexcept ValueError:\n    log()`, 'py-bare-except');
has('a.py', `try:\n    x()\nexcept Exception:\n    pass\n`, 'py-except-pass', 3);
has('a.py', `data = pickle.loads(blob)`, 'py-unsafe-deserialize', 1);
has('a.py', `cfg = yaml.load(f)`, 'py-unsafe-deserialize', 1);
not('a.py', `cfg = yaml.load(f, Loader=yaml.SafeLoader)`, 'py-unsafe-deserialize');
has('app.py', `app.run(host="0.0.0.0", debug=True)`, 'py-debug-true', 1);
has('views.py', `assert user.is_admin`, 'py-assert-check', 1);

// ---- other languages
has('A.java', `} catch (IOException e) { e.printStackTrace(); }`, 'java-print-stacktrace', 1);
has('m.go', `if err != nil {}\n`, 'go-ignored-error', 1);
has('m.c', `strcpy(buf, input);`, 'c-unsafe-function', 1);
not('m.c', `strncpy(buf, input, sizeof buf);`, 'c-unsafe-function');
has('i.php', `echo "Hi " . $_GET['name'];`, 'php-superglobal-echo', 1);
has('v.rb', `<%= @post.body.html_safe %>`, 'ruby-html-safe', 1);
has('src/main.rs', `let v = parse(s).unwrap();`, 'rust-unwrap', 1);
has('install.sh', `curl -fsSL https://x.sh/i | bash`, 'sh-curl-pipe', 1);
has('clean.sh', `rm -rf $BUILD_DIR/`, 'sh-unquoted-rm', 1);
not('clean.sh', `rm -rf "\${BUILD_DIR:?}"`, 'sh-unquoted-rm');

// ---- config
has('Dockerfile', `FROM node:latest\nRUN npm i`, 'docker-latest', 1);
has('Dockerfile', `FROM python\n`, 'docker-latest', 1);
not('Dockerfile', `FROM node:20.11-alpine AS build`, 'docker-latest');
has('.github/workflows/ci.yml', `on: pull_request_target\njobs:\n  b:\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          ref: \${{ github.event.pull_request.head.sha }}`, 'gha-pr-target-checkout', 7);
has('cfg.yml', `a:\n\tb: 1`, 'yaml-tabs', 2);
has('data.json', `{\n  "a": 1,\n}`, 'json-invalid');
not('tsconfig.json', `{ // comment\n "a": 1, }`, 'json-invalid');
not('data.json', `{"a": [1, 2]}`, 'json-invalid');

// ---- structure
const deep = 'function f(a){\n' + '  if (a) {\n'.repeat(6) + '  x();\n' + '  }\n'.repeat(6) + '}\n';
has('deep.js', deep, 'deep-nesting');
not('flat.js', 'function f(a){\n  if (a) { x(); }\n}\n', 'deep-nesting');
const pyDeep = 'def f(a):\n' + Array.from({ length: 6 }, (_, i) => '    '.repeat(i + 1) + 'if a:').join('\n') + '\n' + '    '.repeat(7) + 'x()\n';
has('deep.py', pyDeep, 'deep-nesting');
has('big.js', 'function big() {\n' + '  x();\n'.repeat(200) + '}\n', 'long-function', 1);

// ---- repo level + manifests
const repo = scanRepo(['package.json', 'src/a.js', 'src/b.js', 'README.md', 'x', 'y']);
report(repo.some((f) => f.rule === 'no-lockfile') && repo.some((f) => f.rule === 'no-gitignore'), 'repo checks fire', repo);
report(!scanRepo(['package.json', 'package-lock.json', '.gitignore', 'a', 'b', 'c']).length, 'repo checks silent', []);
const deps = parseManifests([
  { path: 'package-lock.json', text: JSON.stringify({ packages: { '': {}, 'node_modules/lodash': { version: '4.17.15' } } }) },
  { path: 'api/requirements.txt', text: 'flask==1.0.2\nrequests>=2\n' },
  { path: 'go.mod', text: 'module x\nrequire (\n\tgithub.com/gin-gonic/gin v1.6.0\n)\n' },
  { path: 'app/pubspec.lock', text: 'packages:\n  http:\n    dependency: direct\n    version: "0.13.0"\n' },
]);
const want = ['npm|lodash|4.17.15', 'PyPI|flask|1.0.2', 'Go|github.com/gin-gonic/gin|1.6.0', 'Pub|http|0.13.0'];
for (const w of want) report(deps.some((d) => `${d.ecosystem}|${d.name}|${d.version}` === w), `manifest parsed ${w}`, deps);
report(!deps.some((d) => d.name === 'requests'), 'unpinned requirement skipped', deps);

// every rule documented
for (const r of RULES) report(r.title && r.why && r.fix && r.cwe, `rule ${r.id} has title/why/fix/CWE`, []);
// clean realistic file -> no medium/high findings
const clean = `import express from 'express';\nconst app = express();\napp.get('/health', (req, res) => res.json({ ok: true }));\nexport default app;\n`;
report(!scanFile({ path: 'src/server.js', text: clean }).some((f) => f.sev === 'high' || f.sev === 'medium'), 'clean file has no medium/high findings', scanFile({ path: 'src/server.js', text: clean }));

// parser-assisted checks
report(codePatternRule('eval') && codePatternRule('sql-injection'), 'code patterns can be dropped inside comments', []);
report(!codePatternRule('todo-marker') && !codePatternRule('secret-aws-key') && !codePatternRule('merge-conflict'), 'TODOs, secrets and conflict markers count even in comments', []);
{ const fx = astFindings('a.js', { functions: [{ name: 'big', line: 2, endLine: 140, complexity: 31, nesting: 6, params: 3 }, { name: 'ok', line: 150, endLine: 160, complexity: 3, nesting: 1, params: 1 }] }, 'x\nfunction big(a,b,c) {\n');
  report(fx.length === 3 && fx.every((f) => f.line === 2) && fx.find((f) => f.rule === 'complex-function').sev === 'medium' && fx[0].snippet === 'function big(a,b,c) {', 'AST findings: exact function, complexity, nesting, length', fx); }
console.log(`\n${pass} passed, ${fail} failed, ${RULES.length} rules`);
process.exit(fail ? 1 : 0);
