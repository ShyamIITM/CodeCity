// Run: node test/realworld.test.mjs
// False alarms (and noise) found by running CodeCity on real open-source projects. Each case is the real code
// shape, reduced; it must stay silent, while the matching dangerous version must still be reported.
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, dirname } from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { changeImpact } from '../src/core/insights.js';

const CLI = join(dirname(fileURLToPath(import.meta.url)), '..', 'cli', 'codecity.mjs');
let pass = 0, fail = 0;
const ok = (c, name, info) => { if (c) pass++; else { fail++; console.log('FAIL', name, info !== undefined ? String(info).slice(0, 1200) : ''); } };

// file -> content; each expectation: [file, rule, shouldBeReported, description]
const FILES = {
  // expressjs/express test/res.redirect.js: the attack string is data in a test, not a call
  'lib/redirect.js': `var xss = 'javascript:eval(document.body.innerHTML=\`<p>XSS</p>\`);';\nmodule.exports = xss;\n`,
  'lib/real-eval.js': `module.exports = (req) => eval(req.query.code);\n`,
  // expressjs/express examples/downloads: the { root } option makes send() refuse "../"
  'app/downloads.js': `app.get('/files/*file', function (req, res, next) {\n  res.download(req.params.file.join('/'), { root: FILES_DIR }, function (err) { next(err); });\n});\n`,
  'app/downloads-unsafe.js': `app.get('/files/:file', function (req, res) {\n  res.download(FILES_DIR + '/' + req.params.file);\n});\n`,
  // mocha-style test files: describe() callbacks are long by nature
  'test/router.test.js': `describe('Router', function () {\n${Array.from({ length: 120 }, (_, i) => `  it('case ${i}', function () { assert(true); });`).join('\n')}\n});\n`,
  'lib/long.js': `function build() {\n${Array.from({ length: 110 }, (_, i) => `  step${i}();`).join('\n')}\n}\nmodule.exports = build;\n`,
  // laravel/framework: method calls named exec/eval (PDO, Redis Lua) are not PHP's eval
  'src/Queue.php': `<?php\n$connection->exec("use db;");\n$next = $this->getConnection()->eval($script, 2, $key);\n$schedule->exec('cmd');\n`,
  // django/django: a method *called* eval is a definition, not a call
  'django/smartif.py': `class Op:\n    def eval(self, context):\n        return self.value\n`,
  // django: `except KeyError: pass` is the normal idiom; swallowing everything is not
  'django/cache.py': `def get(d, k):\n    try:\n        return d[k]\n    except KeyError:\n        pass\n\ndef run(f):\n    try:\n        f()\n    except Exception:\n        pass\n`,
  // django: pickle round trip of the program's own object
  'django/copyq.py': `import pickle\nq2 = pickle.loads(pickle.dumps(q, 2))\ndata = pickle.loads(request.body)\n`,
  // juice-shop: a package NAME containing "password" in a lockfile
  'frontend/package-lock.json': `{\n  "dependencies": {\n    "@inquirer/password": "^5.0.2"\n  }\n}\n`,
  // axios tests: disabling TLS checks in a test is not shipped code
  'tests/unit/http.test.js': `const agent = new https.Agent({ rejectUnauthorized: false });\n`,
  // digininja/DVWA open_redirect/low.php and csrf/low.php
  'dvwa/redirect.php': `<?php\nheader ("location: " . $_GET['redirect']);\nheader("Location: /index.php?id=" . $_GET['id']);\n`,
  'dvwa/csrf.php': `<?php\n$insert = "UPDATE users SET password = '$pass_new' WHERE user = '" . $current_user . "';";\n`,
  // OWASP/NodeGoat server.js and app/routes/profile.js
  'nodegoat/server.js': `swig.setDefaults({\n    // Autoescape disabled\n    autoescape: false\n});\n`,
  'nodegoat/profile.js': `// const regexPattern = /([0-9]+)\\#/;\nconst regexPattern = /([0-9]+)+\\#/;\nconst safe = /([0-9]+)\\#/;\n`,
  // gin-gonic/gin testdata: a certificate is public; only key files are secrets
  'testdata/certificate/cert.pem': `-----BEGIN CERTIFICATE-----\nMIIC\n-----END CERTIFICATE-----\n`,
  'testdata/certificate/key.pem': `-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\n`,
  // laravel tests: fake connection strings; a real-format token in a test still counts
  'tests/Support/ConfigurationUrlParserTest.php': `<?php\n$url = 'mysql://foo:bar@localhost/baz';\n$k = 'ghp_aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789';\n`,
  // google/gson: JsonReaderTest.java tests JsonReader.java
  'gson/src/main/java/com/google/gson/stream/JsonReader.java': `package com.google.gson.stream;\npublic class JsonReader {}\n`,
  'gson/src/test/java/com/google/gson/stream/JsonReaderTest.java': `package com.google.gson.stream;\nimport com.google.gson.stream.JsonReader;\nclass JsonReaderTest {}\n`,
  // a library's package.json without a lockfile is normal
  'package.json': `{ "name": "lib", "version": "1.0.0", "main": "lib/redirect.js" }\n`,
};
const EXPECT = [
  ['lib/redirect.js', 'eval', false, 'eval( inside a string literal is text'],
  ['lib/real-eval.js', 'taint-eval', true, 'a real eval of request data is still traced'],
  ['app/downloads.js', 'taint-path', false, 'res.download with { root } is safe'],
  ['app/downloads-unsafe.js', 'taint-path', true, 'res.download of a joined request path is still traced'],
  ['test/router.test.js', 'long-function', false, 'long describe() block in a test file is not reported'],
  ['lib/long.js', 'long-function', true, 'a long function in library code is still reported'],
  ['src/Queue.php', 'eval', false, 'PHP ->exec / ->eval method calls are not eval'],
  ['django/smartif.py', 'eval', false, 'def eval(...) is a definition'],
  ['django/cache.py', 'py-except-pass', true, 'except Exception: pass is still reported'],
  ['django/copyq.py', 'py-unsafe-deserialize', true, 'pickle.loads of request data is still reported'],
  ['frontend/package-lock.json', 'secret-hardcoded-password', false, 'package name in a lockfile is not a password'],
  ['dvwa/redirect.php', 'taint-redirect', true, 'PHP header("Location: " . $_GET[...]) is an open redirect'],
  ['dvwa/csrf.php', 'secret-hardcoded-password', false, "password = '$pass_new' is a variable, not a password"],
  ['nodegoat/server.js', 'template-autoescape-off', true, 'swig autoescape: false is reported'],
  ['nodegoat/profile.js', 'redos-nested-quantifier', true, 'nested quantifier ([0-9]+)+ is reported'],
  ['testdata/certificate/cert.pem', 'key-file-committed', false, 'a certificate .pem is not a key file'],
  ['testdata/certificate/key.pem', 'key-file-committed', true, 'key.pem is still a key file'],
];

const dir = mkdtempSync(join(tmpdir(), 'codecity-real-'));
try {
  for (const [p, text] of Object.entries(FILES)) { mkdirSync(dirname(join(dir, p)), { recursive: true }); writeFileSync(join(dir, p), text); }
  const r = spawnSync(process.execPath, [CLI, dir, '--no-history', '--json'], { encoding: 'utf8' });
  const rep = JSON.parse(r.stdout);
  const has = (file, rule) => rep.findings.some((x) => x.file === file && x.rule === rule);
  for (const [file, rule, want, name] of EXPECT) ok(has(file, rule) === want, name, JSON.stringify(rep.findings.filter((x) => x.file === file).map((x) => x.rule)));
  const at = (file, rule) => rep.findings.filter((x) => x.file === file && x.rule === rule);
  ok(at('django/cache.py', 'py-except-pass').length === 1 && at('django/cache.py', 'py-except-pass')[0].line >= 8, 'except KeyError: pass is not reported', JSON.stringify(at('django/cache.py', 'py-except-pass')));
  ok(at('django/copyq.py', 'py-unsafe-deserialize').length === 1, 'pickle round trip of own data is not reported', JSON.stringify(at('django/copyq.py', 'py-unsafe-deserialize')));
  const tls = at('tests/unit/http.test.js', 'tls-disabled')[0];
  ok(tls && tls.sev === 'info' && /test code/.test(tls.detail), 'findings in test code become informational', JSON.stringify(tls));
  ok(at('dvwa/redirect.php', 'taint-redirect').length === 1, 'a Location header to an own-site path is not a redirect finding', JSON.stringify(at('dvwa/redirect.php', 'taint-redirect').map((x) => x.line)));
  ok(at('nodegoat/profile.js', 'redos-nested-quantifier').map((x) => x.line).join() === '2', 'only the live nested-quantifier line, not the comment or the fixed regex', JSON.stringify(at('nodegoat/profile.js', 'redos-nested-quantifier')));
  const db = at('tests/Support/ConfigurationUrlParserTest.php', 'secret-db-url')[0], tok = at('tests/Support/ConfigurationUrlParserTest.php', 'secret-github-token')[0];
  ok(!db || db.sev === 'info', 'fake DB URL (foo:bar) in a test is silent or informational', JSON.stringify(db));
  ok(tok && tok.sev === 'high', 'a real-format token in a test keeps its severity', JSON.stringify(tok));
  const jr = rep.plan.find((p) => p.file === 'gson/src/main/java/com/google/gson/stream/JsonReader.java' && /Add tests/.test(p.title));
  ok(!jr, 'no "add tests" for a Java class with a CamelCase test (JsonReaderTest)', JSON.stringify(jr));
  const lock = rep.findings.find((x) => x.rule === 'no-lockfile');
  ok(!lock || lock.sev === 'info', 'missing lockfile is informational, not a bug', lock?.sev);
} finally { rmSync(dir, { recursive: true, force: true }); }

// expressjs/express PR 6091: History.md changes in nearly every commit, so "test/res.location.js changed together
// with History.md" said nothing about what the PR forgot. Docs are left out; real code partners stay.
{
  const files = ['History.md', 'lib/response.js', 'test/res.location.js', 'test/res.send.js'].map((path) => ({ path, authors: new Map() }));
  const a = { files, byPath: new Map(files.map((f) => [f.path, f])), coupling: [
    { a: 'History.md', b: 'test/res.location.js', n: 8, deg: 0.5 },
    { a: 'lib/response.js', b: 'test/res.send.js', n: 7, deg: 0.6 }] };
  const got = changeImpact(['History.md', 'lib/response.js'], a, '').impacted.map(([p, v]) => `${p}<${v.via}`);
  ok(got.join() === 'test/res.send.js<lib/response.js', 'a changelog is not a co-change partner; code partners stay', got.join());
}

console.log(`\n${pass} passed, ${fail} failed`);
if (fail) process.exit(1);
