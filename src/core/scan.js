// CodeCity evidence engine.
// Every finding points at an exact file + line, quotes the code, names the rule it breaks,
// cites a public standard (CWE / OWASP / vendor docs) and says how to fix it.
// Pure functions, no DOM: usable from the page, a Web Worker, and Node tests.

export const SEV = { high: 3, medium: 2, low: 1, info: 0 };

// ------------------------------------------------------------------ language detection
const EXT = {
  js: 'js', jsx: 'js', mjs: 'js', cjs: 'js', ts: 'js', tsx: 'js', vue: 'js', svelte: 'js',
  py: 'py', pyw: 'py',
  java: 'java', kt: 'java', kts: 'java', scala: 'java', groovy: 'java',
  go: 'go', rs: 'rust', c: 'c', h: 'c', cc: 'c', cpp: 'c', cxx: 'c', hpp: 'c', hh: 'c',
  cs: 'cs', php: 'php', rb: 'ruby', dart: 'dart', swift: 'swift', sh: 'sh', bash: 'sh', zsh: 'sh',
  json: 'json', jsonc: 'json', yml: 'yaml', yaml: 'yaml', toml: 'toml', xml: 'xml', gradle: 'java',
  sql: 'sql', md: 'md', html: 'html', htm: 'html', env: 'env',
};
export function langOf(path) {
  const b = path.split('/').pop().toLowerCase();
  if (b === 'dockerfile' || b.startsWith('dockerfile.') || b.endsWith('.dockerfile')) return 'docker';
  if (/^\.env(\..+)?$/.test(b)) return 'env';
  if (b === 'makefile') return 'make';
  const e = (b.match(/\.([a-z0-9]+)$/) || [])[1];
  return EXT[e] || 'other';
}
const CODE = new Set(['js', 'py', 'java', 'go', 'rust', 'c', 'cs', 'php', 'ruby', 'dart', 'swift', 'sh']);
const C_LIKE = new Set(['js', 'java', 'go', 'rust', 'c', 'cs', 'php', 'dart', 'swift']);
const LOCKFILE = /(^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|bun\.lock|composer\.lock|Cargo\.lock|poetry\.lock|Pipfile\.lock|Gemfile\.lock|go\.sum|pubspec\.lock)$/;
export const isTestPath = (p) => /(^|\/)(tests?|__tests__|spec|specs|e2e|fixtures?|__mocks__|testdata)(\/|$)|[._-](test|spec)\.[a-z]+$|_test\.(go|py)$|(^|\/)test_[^/]+\.py$/i.test(p);
const isDocPath = (p) => /\.(md|mdx|rst|txt|adoc)$/i.test(p) || /(^|\/)(docs?|examples?)\//i.test(p);
const isVendored = (p) => /(^|\/)(node_modules|vendor|third_party|bower_components|dist|build|\.next|out|coverage)\//i.test(p) || /\.min\.(js|css)$/i.test(p);

// ------------------------------------------------------------------ helpers
const commentLine = (lang, l) => {
  const t = l.trim();
  if (!t) return true;
  if (lang === 'py' || lang === 'sh' || lang === 'ruby' || lang === 'yaml' || lang === 'toml' || lang === 'docker' || lang === 'env' || lang === 'make') return t.startsWith('#');
  if (C_LIKE.has(lang)) return /^(\/\/|\/\*|\*|\*\/)/.test(t);
  if (lang === 'sql') return t.startsWith('--');
  return false;
};
/** Hide the middle of anything that looks like a secret so the report itself never leaks it. */
export function mask(s) {
  const hide = (v) => v.slice(0, 3) + '•'.repeat(Math.min(10, Math.max(3, v.length - 5))) + v.slice(-2);
  return s
    .replace(/(:\/\/[^:\s/'"]+:)([^@\s'"]+)(@)/g, (_, a, b, c) => a + '•'.repeat(6) + c)
    .replace(/\b(AKIA|ASIA|ghp_|gho_|ghs_|ghu_|ghr_|github_pat_|sk_live_|rk_live_|xox[baprs]-|AIza)[A-Za-z0-9_\-]+/g, (m, p) => p + '•'.repeat(10))
    .replace(/(['"`])([^'"`\s]{6,})\1/g, (m, q, v) => (v.includes('://') || v.includes('•') ? m : q + hide(v) + q))
    .replace(/^(\s*(export\s+)?[A-Za-z0-9_]*(KEY|SECRET|TOKEN|PASS|PASSWORD|PWD)[A-Za-z0-9_]*\s*[=:]\s*)([^\s'"`]{6,})\s*$/i, (m, pre, _e, _k, v) => (v.includes('://') || v.includes('•') ? m : pre + hide(v)));
}
const lineAt = (text, idx) => { let n = 1; for (let i = 0; i < idx && i < text.length; i++) if (text.charCodeAt(i) === 10) n++; return n; };
const PLACEHOLDER = /^(x+|\*+|\.+|changeme|change_me|password|passw(or)?d|secret|example|your[_-]?\w*|<[^>]*>|\$\{[^}]*\}|\{\{[^}]*\}\}|%\(?\w+\)?s?|test\w*|dummy\w*|placeholder|null|none|undefined|redacted|todo|fake\w*|sample\w*|xxx\w*|abc123|123456|password123|foo|bar|baz|qux|pass|pwd)$/i;

// ------------------------------------------------------------------ rule catalogue
// kind: 'line' (regex per line), 'text' (regex on whole file), 'file' (path/content check)
// langs: '*' = any text file, 'code' = any source language, or an array of language ids.
const SQL = '(SELECT\\s.+\\sFROM|INSERT\\s+INTO|UPDATE\\s+\\w+\\s+SET|DELETE\\s+FROM)', JOIN = '(\\+|%|\\.\\s*format\\(|\\.\\.|\\.\\s*\\$)\\s*\\w';
export const RULES = [
  // ---- secrets (any file, including comments)
  { id: 'secret-aws-key', sev: 'high', langs: '*', kind: 'line', re: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/,
    title: 'AWS access key committed', cwe: 798,
    why: 'Anyone who can read the repo (or its history) can use this key to access your AWS account. Bots scan GitHub for these within minutes.',
    fix: 'Revoke the key in AWS IAM now, then load it from an environment variable or secret manager. Deleting the line is not enough: it stays in git history.' },
  { id: 'secret-github-token', sev: 'high', langs: '*', kind: 'line', re: /\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b/,
    title: 'GitHub token committed', cwe: 798,
    why: 'A GitHub token gives access to repositories and actions as its owner.',
    fix: 'Revoke it at github.com/settings/tokens and use a repository secret / environment variable instead.' },
  { id: 'secret-google-key', sev: 'high', langs: '*', kind: 'line', re: /\bAIza[0-9A-Za-z\-_]{35}\b/,
    title: 'Google API key committed', cwe: 798,
    why: 'Google API keys can be abused to run up charges on your billing account.',
    fix: 'Restrict or rotate the key in Google Cloud Console and load it from configuration that is not committed.' },
  { id: 'secret-stripe-key', sev: 'high', langs: '*', kind: 'line', re: /\b(sk|rk)_live_[0-9a-zA-Z]{20,}\b/,
    title: 'Live Stripe secret key committed', cwe: 798,
    why: 'A live Stripe secret key can create charges and refunds on your account.',
    fix: 'Roll the key in the Stripe dashboard and store it as a server-side secret.' },
  { id: 'secret-slack-token', sev: 'high', langs: '*', kind: 'line', re: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/,
    title: 'Slack token committed', cwe: 798,
    why: 'Slack tokens can read and post messages in your workspace.', fix: 'Revoke it in the Slack app settings and use a secret store.' },
  { id: 'secret-private-key', sev: 'high', langs: '*', kind: 'line', re: /-----BEGIN (RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY( BLOCK)?-----/,
    title: 'Private key committed', cwe: 321,
    why: 'Private keys prove identity (SSH, TLS, signing). Once public, anyone can impersonate the owner.',
    fix: 'Generate a new key pair, revoke the old one, and keep keys out of the repo (add them to .gitignore).' },
  { id: 'secret-db-url', sev: 'high', langs: '*', kind: 'line', re: /\b(mongodb(\+srv)?|postgres(ql)?|mysql|mariadb|redis|rediss|amqps?|mssql):\/\/[^:\s/'"]+:([^@\s'"]+)@/i,
    test: (m) => !PLACEHOLDER.test(m[4]) && !/^\$|\{/.test(m[4]),
    title: 'Database password inside a connection string', cwe: 798,
    why: 'The username and password for your database are readable by anyone with access to the code.',
    fix: 'Move the whole connection string into an environment variable (e.g. process.env.DATABASE_URL / os.environ["DATABASE_URL"]) and change the password.' },
  { id: 'secret-hardcoded-password', sev: 'medium', langs: '*', kind: 'line',
    re: /\b(password|passwd|pwd|secret|secret_?key|api_?key|apikey|access_?token|auth_?token|client_?secret|jwt_?secret|private_?key)\b["']?\s*[:=]\s*["'`]([^"'`\s]{6,})["'`]/i,
    test: (m, line, f) => !PLACEHOLDER.test(m[2]) && !/process\.env|os\.environ|getenv|ENV\[|config\(|\$\{/.test(line) && !isTestPath(f.path) && !isDocPath(f.path)
      && !LOCKFILE.test(f.path) && !/^[\^~>=<]*\d+(\.\d+)+/.test(m[2]) && !/^(\$\{?\w|\{\$|#\{|%[sd(]|:\w)/.test(m[2]), // a variable, not a value
    title: 'Hard-coded password or secret', cwe: 798,
    why: 'Credentials written in source code are shared with everyone who can see the repo and cannot be rotated without a code change.',
    fix: 'Read the value from an environment variable or secret manager, and change the exposed value.' },

  // ---- repository hygiene
  { id: 'merge-conflict', sev: 'high', langs: '*', kind: 'line', re: /^(<{7}|>{7})( |$)/,
    title: 'Unresolved merge-conflict marker', cwe: 1164,
    why: 'Git conflict markers were committed; this file will not compile or behaves unpredictably.',
    fix: 'Resolve the conflict: keep the right version and delete the <<<<<<< / ======= / >>>>>>> lines.' },
  { id: 'todo-marker', sev: 'info', langs: 'code', kind: 'line', re: /\b(TODO|FIXME|HACK|XXX|BUG)\b[:\s]/, comments: true, cwe: 546,
    title: 'Unfinished work marker (TODO/FIXME)',
    why: 'The author flagged this spot as incomplete or known-broken.', fix: 'Turn it into a tracked issue or finish the work.' },

  // ---- universal code smells (C-like languages)
  { id: 'empty-catch', sev: 'medium', langs: ['js', 'java', 'cs', 'dart', 'php', 'swift', 'c'], kind: 'text',
    re: /\bcatch\s*(\([^)]*\))?\s*\{\s*\}/g, cwe: 390,
    title: 'Error silently swallowed (empty catch)',
    why: 'When this code fails, the error disappears: no log, no message, no retry. Bugs here are very hard to find.',
    fix: 'Log the error, rethrow it, or handle it explicitly. If ignoring it is intended, put a comment inside the braces saying why (CodeCity then treats it as deliberate).' },
  { id: 'eval', sev: 'high', langs: ['js', 'py', 'php', 'ruby'], kind: 'line', re: /(?<![\w.>:$]|\bdef\s+|\bfunction\s+)(eval|exec)\s*\(|new\s+Function\s*\(/, cwe: 95,
    test: (m, line, f) => !(f.lang === 'js' && /\bexec\s*\(/.test(m[0]) && !/eval|Function/.test(m[0])) && !/\.exec\(/.test(line),
    title: 'Dynamic code execution (eval / exec)',
    why: 'Running strings as code lets anyone who controls the string run arbitrary code on your machine or in the user’s browser.',
    fix: 'Parse data with JSON.parse / ast.literal_eval, or use a lookup table instead of building code.' },
  { id: 'sql-injection', sev: 'high', langs: 'code', kind: 'line', cwe: 89,
    re: new RegExp([
      `"\\s*${SQL}\\b[^"\\n]*"\\s*${JOIN}`, `'\\s*${SQL}\\b[^'\\n]*'\\s*${JOIN}`,      // "SELECT … WHERE x = '" + v
      `\`[^\`]*\\b${SQL}\\b[^\`]*\\$\\{`, `\\bf"[^"]*\\b${SQL}\\b[^"]*\\{`, `\\bf'[^']*\\b${SQL}\\b[^']*\\{`, // template / f-string
      `Sprintf\\(\\s*"[^"]*\\b(SELECT|INSERT|UPDATE|DELETE)\\b`].join('|'), 'i'),
    title: 'SQL query built by joining strings (SQL injection risk)',
    why: 'If any part of the joined value comes from a user, they can change the query and read or delete your data.',
    fix: 'Use parameterised queries / placeholders (?, $1, :name) and pass values separately.' },
  { id: 'command-injection', sev: 'high', langs: 'code', kind: 'line', cwe: 78,
    re: /\b(child_process\.)?(exec|execSync)\s*\(\s*(`[^`]*\$\{|["'][^"']*["']\s*\+)|\bos\.system\s*\(\s*(f["']|["'][^"']*["']\s*[+%]|\w+\s*\))|\bsubprocess\.\w+\([^)]*shell\s*=\s*True|Runtime\.getRuntime\(\)\.exec\s*\(\s*[^")]*\+|\bsystem\s*\(\s*["'][^"']*["']\s*\.|\bshell_exec\s*\(\s*\$|`[^`]*#\{/,
    title: 'Shell command built from variables (command injection risk)',
    why: 'If the variable contains user input, an attacker can append their own shell commands (e.g. "; rm -rf /").',
    fix: 'Call the program with an argument list (execFile / subprocess.run([...]) without shell=True) and validate input.' },
  { id: 'tls-disabled', sev: 'high', langs: 'code', kind: 'line', cwe: 295,
    re: /rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|verify\s*=\s*False|InsecureSkipVerify\s*:\s*true|CURLOPT_SSL_VERIFYPEER\s*,\s*(false|0)|ServerCertificateValidationCallback\s*=.*true|badCertificateCallback\s*=.*true/,
    title: 'HTTPS certificate checking turned off',
    why: 'Without certificate checks, anyone on the network can intercept and change the traffic (man-in-the-middle).',
    fix: 'Remove this override. For self-signed dev certificates, trust the specific CA instead of disabling verification.' },
  { id: 'weak-random-secret', sev: 'medium', langs: ['js', 'py', 'java', 'php', 'dart'], kind: 'line', cwe: 330,
    re: /(token|password|passwd|secret|otp|salt|session|nonce|reset|verification|code)\w*\s*[:=][^;\n]*\b(Math\.random\(|random\.(random|randint|choice)\(|new Random\(|rand\(|mt_rand\(|Random\(\)\.next)/i,
    title: 'Security value generated with a predictable random function',
    why: 'Math.random / random.random are not cryptographically secure; tokens or OTPs made with them can be guessed.',
    fix: 'Use crypto.randomBytes / crypto.randomUUID (Node), secrets.token_urlsafe (Python), SecureRandom (Java/Dart), random_bytes (PHP).' },
  { id: 'weak-hash-password', sev: 'medium', langs: 'code', kind: 'line', cwe: 328,
    re: /\b(md5|sha1)\b[^\n]*(password|passwd|pwd)|(password|passwd|pwd)[^\n]*\b(md5|sha1)\b/i,
    title: 'Password hashed with MD5/SHA-1',
    why: 'MD5 and SHA-1 are fast hashes; leaked password hashes made with them can be cracked in seconds.',
    fix: 'Use bcrypt, scrypt or Argon2 (e.g. bcrypt.hash in Node, passlib/argon2 in Python).' },

  // ---- JavaScript / TypeScript
  // found on OWASP NodeGoat: swig({ autoescape: false }) is its stored-XSS bug
  { id: 'template-autoescape-off', sev: 'medium', langs: ['js', 'py'], kind: 'line', cwe: 79,
    re: /\bautoescape\s*[:=]\s*(false|False)\b|\bnoEscape\s*:\s*true\b|\{%-?\s*autoescape\s+(false|off)\b/,
    title: 'HTML escaping turned off in templates',
    why: 'Every value written into a page is inserted as raw HTML, so any user text that reaches a template can run scripts (cross-site scripting).',
    fix: 'Keep autoescaping on; mark only trusted, pre-sanitised values as safe.' },
  // found on OWASP NodeGoat: /([0-9]+)+\#/ validates a bank routing number and hangs on long input
  { id: 'redos-nested-quantifier', sev: 'medium', langs: ['js', 'py'], kind: 'line', cwe: 1333,
    re: /\/[^/\n]*\((?:[^()/\n]|\\.)*[+*]\)(?:[+*]|\{\d+,\d*\})[^/\n]*\/[dgimsuy]*|\bre\.(?:compile|match|search|fullmatch|sub|split|findall)\(\s*r?["'][^"'\n]*\([^()"'\n]*[+*]\)(?:[+*]|\{\d+,\d*\})/,
    // (\.\d+)+ is safe: each repeat must start with the literal ".", so there is only one way to split the input
    // (alternatives with "|" are never exempt: (\s*a|\s*)+ is the classic hang)
    test: (m) => { const g = m[0].match(/\(((?:[^()\\]|\\.)*[+*])\)(?:[+*]|\{)/); if (!g) return true;
      const body = g[1].replace(/^\?(?::|<?[=!]|<\w+>)/, '');
      return /(^|[^\\])\|/.test(body) || !/^(\\[^dDwWsSbB]|[^\\[.(])[^+*?{]/.test(body); },
    title: 'Regular expression that can hang (ReDoS)',
    why: 'A repeated group that itself repeats, like ([0-9]+)+, makes the regex engine try exponentially many ways to match a long non-matching input, freezing the server for one request.',
    fix: 'Remove the outer repeat (([0-9]+)+ becomes [0-9]+), or limit the input length before matching.' },
  { id: 'js-xss-innerhtml', sev: 'low', langs: ['js'], kind: 'line', cwe: 79,
    re: /\.(innerHTML|outerHTML)\s*\+?=\s*(.+)$|dangerouslySetInnerHTML\s*=\s*\{\{?\s*__html\s*:\s*([^}]+)|document\.write\s*\((.+)\)/,
    test: (m) => {
      const rhs = (m[2] || m[3] || m[4] || '').trim().replace(/;\s*$/, '');
      if (!rhs || /^['"][^'"]*['"]$/.test(rhs) || /^`[^`$]*`$/.test(rhs) || rhs === '``' || rhs === "''" || rhs === '""') return false; // constant text
      if (/^`/.test(rhs)) { // template literal: unsafe only if some ${…} is not escaped
        const subs = [...rhs.matchAll(/\$\{([^}]*)\}/g)].map((x) => x[1].trim());
        if (!subs.length) return false; // multi-line template: can't prove anything from one line
        return subs.some((x) => !/^(esc|escape|escapeHtml|escapeHTML|sanitize|DOMPurify\.sanitize|encodeURIComponent|String\(Number|Number|Math\.|\d)/.test(x) && !/\.(length|toFixed\(|size)\b/.test(x) && !/^[\w.]+\s*\?\s*['"`]/.test(x) && !/\.map\(|\.join\(/.test(x));
      }
      return !/^(esc|escape|escapeHtml|sanitize|DOMPurify\.sanitize)\(/.test(rhs);
    },
    title: 'HTML inserted without escaping (XSS risk)',
    why: 'If the inserted value contains user text, a script inside it will run in your users\u2019 browsers.',
    fix: 'Use textContent / React children, or escape / sanitise (e.g. DOMPurify.sanitize) before inserting HTML.' },
  { id: 'js-debugger', sev: 'medium', langs: ['js'], kind: 'line', re: /^\s*debugger\s*;?\s*$/, cwe: 489,
    title: 'debugger statement left in code', why: 'Pauses execution whenever developer tools are open; it was meant to be temporary.', fix: 'Delete the line.' },
  { id: 'js-loose-equality', sev: 'low', langs: ['js'], kind: 'line', re: /[^=!<>]==[^=]|!=[^=]/, cwe: 597,
    test: (m, line) => !/[=!]=\s*null\b/.test(line) && !/^\s*(\/\/|\*)/.test(line) && !/['"`][^'"`]*[=!]=[^'"`]*['"`]/.test(line),
    title: 'Loose equality (== / !=)',
    why: 'JavaScript’s == converts types first, so 0 == "" and "1" == 1 are true. This is a classic source of subtle bugs.',
    fix: 'Use === and !== (ESLint rule "eqeqeq").' },
  { id: 'js-cors-any', sev: 'low', langs: ['js'], kind: 'line', cwe: 942,
    re: /\bcors\(\s*\)|origin\s*:\s*['"]\*['"]|Access-Control-Allow-Origin['"]?\s*,\s*['"]\*['"]/,
    title: 'API accepts requests from any website (CORS *)',
    why: 'Any site a user visits can call this API from their browser. Fine for public data, risky for anything behind login.',
    fix: 'List the allowed origins explicitly, e.g. cors({ origin: ["https://your-app.com"] }).' },
  { id: 'js-jwt-no-verify', sev: 'high', langs: ['js'], kind: 'line', cwe: 347,
    re: /jwt\.decode\s*\([^)]*\)\s*(;|$)|algorithms\s*:\s*\[\s*['"]none['"]/i,
    test: (m, line, f, text) => /algorithms/.test(m[0]) || !/jwt\.verify/.test(text),
    title: 'JWT read without verifying its signature',
    why: 'jwt.decode only reads the token; it does not check it was signed by you, so anyone can forge one.',
    fix: 'Use jwt.verify(token, SECRET) and never allow the "none" algorithm.' },
  { id: 'js-console-log', sev: 'info', langs: ['js'], kind: 'line', re: /\bconsole\.(log|debug)\s*\(/, cwe: 532,
    test: (m, line, f) => !isTestPath(f.path) && !/(^|\/)(scripts?|bin|tools|cli)\//i.test(f.path),
    title: 'console.log left in application code',
    why: 'Debug output can leak data into browser consoles or server logs and adds noise.', fix: 'Remove it or use a proper logger with log levels.' },

  // ---- Python
  { id: 'py-bare-except', sev: 'medium', langs: ['py'], kind: 'line', re: /^\s*except\s*:\s*(#.*)?$/, cwe: 396,
    title: 'Bare "except:" catches everything',
    why: 'It also catches KeyboardInterrupt, SystemExit and programming errors, hiding real bugs.',
    fix: 'Catch the specific exception (e.g. except ValueError:) or at least except Exception: and log it.' },
  { id: 'py-except-pass', sev: 'medium', langs: ['py'], kind: 'text', re: /^[ \t]*except(\s+\(?\s*(Base)?Exception\b[^\n:]*)?[ \t]*:[ \t]*(#[^\n]*)?\n[ \t]+pass\b/gm, cwe: 390,
    title: 'All exceptions silently ignored (except Exception: pass)',
    why: 'Failures here leave no trace, so bugs surface somewhere else much later.', fix: 'Log the exception (logging.exception) or handle it.' },
  { id: 'py-unsafe-deserialize', sev: 'high', langs: ['py'], kind: 'line', cwe: 502,
    re: /\bpickle\.loads?\s*\(|\byaml\.load\s*\((?![^)]*Loader\s*=\s*(yaml\.)?SafeLoader)|\bmarshal\.loads?\s*\(/,
    test: (m, line) => !/pickle\.loads?\(\s*pickle\.dumps\(/.test(line), // a round trip of the program's own object
    title: 'Unsafe deserialisation (pickle / yaml.load)',
    why: 'Loading untrusted pickle or YAML data can execute arbitrary code.', fix: 'Use json, or yaml.safe_load.' },
  { id: 'py-debug-true', sev: 'medium', langs: ['py'], kind: 'line', re: /\.run\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True\b/, cwe: 489,
    title: 'Debug mode enabled', why: 'Debug mode shows stack traces and, in Flask, an interactive console that allows code execution.',
    fix: 'Read DEBUG from an environment variable and keep it False in production.' },
  { id: 'py-assert-check', sev: 'low', langs: ['py'], kind: 'line', re: /^\s*assert\s+.*(user|auth|admin|permission|role|token)/i, cwe: 617,
    test: (m, line, f) => !isTestPath(f.path),
    title: 'Security check done with assert', why: 'assert statements are removed when Python runs with -O, so the check silently disappears.',
    fix: 'Use an if-statement that raises an exception.' },

  // ---- JVM / Go / C / PHP / Ruby / Dart / Rust / shell
  { id: 'java-print-stacktrace', sev: 'low', langs: ['java'], kind: 'line', re: /\.printStackTrace\s*\(\s*\)/, cwe: 209,
    title: 'Error only printed with printStackTrace()', why: 'The error is written to stderr and otherwise ignored; production logs usually miss it.', fix: 'Log it with a logger and handle or rethrow it.' },
  { id: 'go-ignored-error', sev: 'low', langs: ['go'], kind: 'text', re: /if\s+err\s*!=\s*nil\s*\{\s*\}|,\s*_\s*:?=\s*[\w.]+\([^)]*\)\s*\n/g, cwe: 391,
    title: 'Go error possibly ignored', why: 'A result of this call is thrown away with _ (or err is checked with an empty block). When it is an error, failures go unnoticed.', fix: 'Handle err: return it, wrap it, or log it.' },
  { id: 'c-unsafe-function', sev: 'medium', langs: ['c'], kind: 'line', re: /\b(gets|strcpy|strcat|sprintf|vsprintf)\s*\(/, cwe: 120,
    test: (m) => m[1] !== 'gets' || true,
    title: 'Unsafe C string function (buffer overflow risk)', why: 'These functions do not check the destination size; long input overwrites memory.',
    fix: 'Use fgets, strncpy/strlcpy, strncat/strlcat, snprintf.' },
  { id: 'php-superglobal-echo', sev: 'medium', langs: ['php'], kind: 'line', re: /\b(echo|print)\b[^;]*\$_(GET|POST|REQUEST|COOKIE)\[/, cwe: 79,
    title: 'Request data echoed without escaping (XSS)', why: 'User-supplied values are printed straight into the page.', fix: 'Wrap with htmlspecialchars($value, ENT_QUOTES).' },
  { id: 'ruby-html-safe', sev: 'medium', langs: ['ruby'], kind: 'line', re: /\.html_safe\b|\braw\s*\(/, cwe: 79,
    title: 'Escaping disabled with html_safe / raw', why: 'Marks the string as safe HTML; user content inside it will execute as script.', fix: 'Remove html_safe/raw or sanitize the content first.' },
  { id: 'rust-unwrap', sev: 'low', langs: ['rust'], kind: 'line', re: /\.unwrap\(\)|\.expect\(/, cwe: 248,
    test: (m, line, f) => !isTestPath(f.path),
    title: 'unwrap()/expect() can crash the program', why: 'If the value is an error/None, the program panics instead of handling it.', fix: 'Use ? or match to handle the error.' },
  { id: 'sh-curl-pipe', sev: 'high', langs: ['sh', 'docker', 'make', 'yaml'], kind: 'line', re: /\b(curl|wget)\b[^|\n]*\|\s*(sudo\s+)?(ba|z)?sh\b/, cwe: 494,
    title: 'Downloads a script and runs it directly (curl | sh)', why: 'Whatever the server returns is executed with no integrity check.', fix: 'Download, verify a checksum or signature, then run.' },
  { id: 'sh-unquoted-rm', sev: 'medium', langs: ['sh', 'make'], kind: 'line', re: /\brm\s+-[a-z]*r[a-z]*f?\s+["']?\$\{?\w+\}?\/?["']?(\s|$)/, cwe: 73,
    test: (m) => !/["']\$/.test(m[0]),
    title: 'rm -rf on an unquoted variable', why: 'If the variable is empty or has spaces, this can delete far more than intended (even /).', fix: 'Quote it and guard it: rm -rf -- "${DIR:?}"' },

  // ---- config files
  { id: 'docker-latest', sev: 'medium', langs: ['docker'], kind: 'line', re: /^\s*FROM\s+(--platform=\S+\s+)?([^\s:@]+)(:latest)?(\s+AS\s+\w+)?\s*$/i, cwe: 1104,
    test: (m) => m[2].toLowerCase() !== 'scratch' && !/\$/.test(m[2]),
    title: 'Docker base image not pinned to a version', why: 'Using :latest (or no tag) means builds silently change when the image is updated, breaking reproducibility.',
    fix: 'Pin a version, e.g. FROM node:20.11-alpine (or a digest).' },
  { id: 'gha-pr-target-checkout', sev: 'high', langs: ['yaml'], kind: 'file', cwe: 829,
    check: (f) => /\.github\/workflows\//.test(f.path) && /pull_request_target/.test(f.text) && /actions\/checkout/.test(f.text) && /ref:\s*\$\{\{\s*github\.event\.pull_request\.head/.test(f.text)
      ? [{ line: lineAt(f.text, f.text.search(/ref:\s*\$\{\{\s*github\.event\.pull_request\.head/)) }] : [],
    title: 'Workflow runs untrusted pull-request code with secrets', why: 'pull_request_target has access to secrets; checking out the PR’s code lets any fork run code with them ("pwn request").',
    fix: 'Use the pull_request trigger, or do not check out the PR head in pull_request_target jobs.' },
  { id: 'yaml-tabs', sev: 'high', langs: ['yaml'], kind: 'line', re: /^\t+\S/, cwe: 1164,
    title: 'YAML indented with tabs', why: 'The YAML spec forbids tabs for indentation; most parsers reject this file.', fix: 'Replace the tabs with spaces.' },
  { id: 'json-invalid', sev: 'high', langs: ['json'], kind: 'file', cwe: 1164,
    check: (f) => {
      if (/(^|\/)(tsconfig[^/]*|jsconfig[^/]*|\.eslintrc[^/]*|devcontainer|settings|launch|tasks|extensions)\.json$|\.jsonc$|\.vscode\//i.test(f.path)) return [];
      try { JSON.parse(f.text); return []; } catch (e) {
        const pos = +((e.message.match(/position (\d+)/) || [])[1] ?? -1);
        const lm = e.message.match(/line (\d+)/);
        return [{ line: lm ? +lm[1] : pos >= 0 ? lineAt(f.text, pos) : 1, detail: e.message.replace(/^.*?JSON[^:]*:\s*/, '') }];
      }
    },
    title: 'JSON file does not parse', why: 'Tools that read this file will crash or ignore it.', fix: 'Fix the syntax error (often a trailing comma or missing quote).' },
  { id: 'env-committed', sev: 'high', langs: '*', kind: 'file', cwe: 538,
    check: (f) => /(^|\/)\.env(\.(local|dev|development|prod|production|staging))?$/i.test(f.path) && /=\s*\S/.test(f.text) ? [{ line: 1 }] : [],
    title: '.env file with settings committed', why: '.env files normally hold passwords and API keys and are meant to stay on each machine.',
    fix: 'Remove it from git (git rm --cached .env), add .env to .gitignore, rotate any secrets inside, and commit a .env.example without values.' },
  { id: 'key-file-committed', sev: 'high', langs: '*', kind: 'path', cwe: 321,
    pathRe: /(^|\/)(id_rsa|id_dsa|id_ecdsa|id_ed25519)$|\.(pem|key|p12|pfx|keystore|jks)$/i,
    title: 'Key or certificate file committed', why: 'Key files in a repo are effectively public.', fix: 'Remove the file, rotate the key, and add the pattern to .gitignore.' },
  { id: 'deps-committed', sev: 'medium', langs: '*', kind: 'path', cwe: 1104, pathRe: /(^|\/)node_modules\//,
    title: 'node_modules committed', why: 'Installed packages bloat the repo and drift from package.json.', fix: 'git rm -r --cached node_modules and add it to .gitignore.' },
];

const LIKELY = new Set(['sql-injection', 'command-injection', 'weak-random-secret', 'weak-hash-password', 'secret-hardcoded-password', 'js-jwt-no-verify', 'js-cors-any', 'php-superglobal-echo', 'ruby-html-safe']), CHECK = new Set(['js-xss-innerhtml', 'py-assert-check', 'sh-unquoted-rm']);
export const RULE_BY_ID = Object.fromEntries(RULES.map((r) => [r.id, r]));
/** certain = the matched text is itself the problem; likely = known-dangerous pattern; check = worth a human look */
export const confidenceOf = (id) => (CHECK.has(id) ? 'check' : LIKELY.has(id) ? 'likely' : 'certain');
export const ruleInfo = (id) => RULE_BY_ID[id];
const applies = (r, lang) => r.langs === '*' || (r.langs === 'code' ? CODE.has(lang) : r.langs.includes(lang));

// ------------------------------------------------------------------ structural checks (any language)
function structure(f, lines) {
  const out = [];
  if (!CODE.has(f.lang)) return out;
  // deepest nesting (braces for C-like, indentation for Python/Ruby/shell)
  let depth = 0, maxD = 0, maxLine = 0;
  if (C_LIKE.has(f.lang)) {
    lines.forEach((l, i) => {
      const s = l.replace(/(["'`])(?:\\.|(?!\1).)*\1/g, '').replace(/\/\/.*$/, '');
      for (const ch of s) { if (ch === '{') { depth++; if (depth > maxD) { maxD = depth; maxLine = i + 1; } } else if (ch === '}') depth = Math.max(0, depth - 1); }
    });
    maxD -= 1; // the function/class body itself
  } else if (f.lang === 'py') {
    const unit = lines.map((l) => (l.match(/^( +)\S/) || [])[1]?.length).filter(Boolean).reduce((a, b) => Math.min(a, b), 8) || 4;
    lines.forEach((l, i) => { const m = l.match(/^( *)\S/); if (m && !commentLine('py', l)) { const d = Math.floor(m[1].length / unit); if (d > maxD) { maxD = d; maxLine = i + 1; } } });
    maxD -= 1;
  }
  if (maxD >= 5) out.push({ rule: 'deep-nesting', line: maxLine, detail: `${maxD} levels deep` });
  // longest block between top-level declarations
  let start = 0, longest = 0, longestAt = 1;
  const decl = f.lang === 'py' ? /^(async\s+)?def\s|^class\s|^\s{4}(async\s+)?def\s/ : /^\s*(export\s+)?(async\s+)?(function\b|def\b|func\b|fn\b|(public|private|protected|static|override|internal)\b.*\(|[\w<>[\], ]+\s+\w+\s*\([^;]*\)\s*\{\s*$|const\s+\w+\s*=\s*(async\s*)?\(.*\)\s*=>)/;
  lines.forEach((l, i) => { if (decl.test(l)) { if (i - start > longest) { longest = i - start; longestAt = start + 1; } start = i; } });
  if (lines.length - start > longest) { longest = lines.length - start; longestAt = start + 1; }
  if (longest >= 120 && lines.length > 150) out.push({ rule: 'long-function', line: longestAt, detail: `~${longest} lines` });
  return out;
}
RULES.push(
  { id: 'deep-nesting', sev: 'low', langs: 'code', kind: 'struct', cwe: 1124, title: 'Very deeply nested code',
    why: 'Code nested 5+ levels (if inside loop inside if…) is hard to read and test; bugs hide in rarely-taken branches.',
    fix: 'Return early, extract helper functions, or replace nested ifs with a lookup.' },
  { id: 'long-function', sev: 'low', langs: 'code', kind: 'struct', cwe: 1080, title: 'Very long function',
    why: 'Functions over ~100 lines usually do several jobs at once, which makes them hard to understand and test.',
    fix: 'Split it into smaller functions with descriptive names.' },
);
RULE_BY_ID['deep-nesting'] = RULES.at(-2); RULE_BY_ID['long-function'] = RULES.at(-1);
RULES.push({ id: 'complex-function', sev: 'low', langs: 'code', kind: 'ast', cwe: 1121, title: 'Function with very high complexity',
  why: 'Cyclomatic complexity counts the independent paths through a function (each if, loop, case, catch, && or ||). Above ~15, functions are hard to test fully, and studies link them to more bugs.',
  fix: 'Split it into smaller functions, return early instead of nesting, or replace long if/else chains with a lookup table.' });
RULE_BY_ID['complex-function'] = RULES.at(-1);

/**
 * Structural findings from a real parse (Tree-sitter): exact function names and ranges.
 * Replaces the text-based deep-nesting / long-function guesses for files the parser understands.
 */
export function astFindings(path, ast, text) {
  const lines = text.split('\n'), out = [], snip = (n) => (lines[n - 1] || '').trim().slice(0, 160);
  // In tests, long or nested callbacks (describe/it blocks) are the normal shape, not a maintenance problem.
  const test = isTestPath(path);
  for (const fn of ast.functions) {
    const len = fn.endLine - fn.line + 1, name = fn.name === '(anonymous)' ? 'an anonymous function' : `${fn.name}()`;
    if (fn.complexity >= 15) out.push({ rule: 'complex-function', sev: fn.complexity >= 30 ? 'medium' : 'low', conf: 'certain', file: path, line: fn.line, snippet: snip(fn.line),
      detail: `${name} has complexity ${fn.complexity} (${fn.complexity} paths to test), lines ${fn.line}–${fn.endLine}` });
    if (fn.nesting >= 5 && !test) out.push({ rule: 'deep-nesting', sev: 'low', conf: 'certain', file: path, line: fn.line, snippet: snip(fn.line),
      detail: `${name} nests control flow ${fn.nesting} levels deep` });
    if (len >= 100 && !test) out.push({ rule: 'long-function', sev: 'low', conf: 'certain', file: path, line: fn.line, snippet: snip(fn.line),
      detail: `${name} is ${len} lines long (lines ${fn.line}–${fn.endLine})` });
  }
  return out;
}
// ------------------------------------------------------------------ taint tracking (taint.js, on the Tree-sitter parse)
const TAINT = [
  ['taint-sql', 89, 'User input reaches a SQL query', 'Input from a request is built into SQL text, so a visitor can change the query (read or delete other users\' data).', 'Use placeholders (?, $1, %s with a parameters tuple) instead of joining strings into SQL.'],
  ['taint-command', 78, 'User input reaches a shell command', 'Input from a request is run as part of a shell command, so a visitor can run their own commands on the server.', 'Pass arguments as a list without a shell (execFile, subprocess.run([...]), exec.Command("ls", x)) and validate them.'],
  ['taint-eval', 95, 'User input is executed as code', 'Input from a request is passed to eval or a code compiler: whoever sends it can run any code in the app.', 'Never evaluate user input. Parse it as data (JSON.parse, int(), a lookup table) instead.'],
  ['taint-path', 22, 'User input chooses a file path', 'A request decides which file is read or written; "../" in it can reach files outside the intended folder (path traversal).', 'Resolve the path and check it stays inside the allowed folder, or map ids to files with a lookup.'],
  ['taint-xss', 79, 'User input is written into a page as HTML', 'Input from the URL or a request ends up in HTML, so a crafted link can run scripts in the victim\'s browser (cross-site scripting).', 'Insert text with textContent / a template that escapes, or sanitise with DOMPurify / htmlspecialchars.'],
  ['taint-ssrf', 918, 'User input decides which URL the server fetches', 'The server fetches a URL that a request controls, so it can be made to reach internal services (server-side request forgery).', 'Allow only known hosts, and block private / metadata addresses.'],
  ['taint-redirect', 601, 'User input decides where to redirect', 'A link to your site can send visitors anywhere (open redirect), which phishing uses to look trustworthy.', 'Redirect only to relative paths or an allow-list of URLs.'],
];
for (const [id, cwe, title, why, fix] of TAINT) {
  RULES.push({ id, sev: id === 'taint-path' || id === 'taint-redirect' || id === 'taint-ssrf' ? 'medium' : 'high', langs: 'code', kind: 'ast', cwe, title, why, fix, flow: true });
  RULE_BY_ID[id] = RULES.at(-1);
}
/** Pattern findings that a traced flow on the same line makes redundant (the traced one carries the evidence). */
export const TAINT_SUPERSEDES = { 'taint-sql': ['sql-injection'], 'taint-command': ['command-injection'], 'taint-eval': ['eval'], 'taint-xss': ['js-xss-innerhtml', 'php-superglobal-echo'] };
/** Taint results from the parser worker -> findings with their source-to-sink path. */
export function taintFindings(path, taint) {
  return (taint || []).map((t) => ({ rule: t.rule, sev: RULE_BY_ID[t.rule].sev, conf: 'likely', file: path, line: t.line, snippet: t.snippet, flow: t.flow,
    detail: `Traced: ${t.flow[0].note} → line ${t.line} (${t.flow.length} step${t.flow.length === 1 ? '' : 's'})` }));
}
/** Rules whose matches inside comments are not real problems (code patterns). Secrets, TODOs and conflict markers count anywhere. */
const COMMENT_OK = new Set(['todo-marker']); // these are meant to be found in comments
export const codePatternRule = (id) => { const r = RULE_BY_ID[id]; return !!r && r.kind === 'line' && r.langs !== '*' && !COMMENT_OK.has(id); };

// ------------------------------------------------------------------ scan one file
/** @param f {{path:string, text:string}} @returns findings */
export function scanFile(file) {
  const f = { ...file, lang: langOf(file.path) };
  const out = [];
  const add = (r, line, detail) => {
    const src = f.lines[line - 1] ?? '';
    const secretish = r.id.startsWith('secret') || r.id === 'env-committed';
    out.push({ rule: r.id, sev: r.sev, conf: confidenceOf(r.id), file: f.path, line, snippet: (secretish ? mask(src.trim()) : src.trim()).slice(0, 220), detail });
  };
  // path-only rules work even for binary files
  for (const r of RULES) if (r.kind === 'path' && r.pathRe.test(f.path)) out.push({ rule: r.id, sev: r.sev, file: f.path, line: 0, snippet: '' });
  if (isVendored(f.path)) return out;
  if (f.text == null || /\u0000/.test(f.text.slice(0, 4000))) return out;
  f.lines = f.text.split('\n');
  if (f.lines.length > 20000) return out;
  const minified = f.lines.some((l) => l.length > 2000);
  for (const r of RULES) {
    if (r.kind === 'path' || r.kind === 'struct' || r.kind === 'ast' || !applies(r, f.lang)) continue;
    if (minified && r.id !== 'secret-aws-key' && r.kind !== 'file') continue;
    if (r.kind === 'line') {
      let hits = 0;
      for (let i = 0; i < f.lines.length && hits < 25; i++) {
        const l = f.lines[i];
        if (l.length > 2000) continue;
        if (!r.comments && !r.id.startsWith('secret') && r.id !== 'merge-conflict' && r.id !== 'yaml-tabs' && commentLine(f.lang, l)) continue;
        const m = l.match(r.re);
        if (m && (!r.test || r.test(m, l, f, f.text))) { add(r, i + 1); hits++; }
      }
    } else if (r.kind === 'text') {
      r.re.lastIndex = 0; let m, hits = 0;
      while ((m = r.re.exec(f.text)) && hits < 25) { add(r, lineAt(f.text, m.index)); hits++; if (!r.re.global) break; }
    } else if (r.kind === 'file') {
      for (const h of r.check(f)) add(r, h.line, h.detail);
    }
  }
  for (const s of structure(f, f.lines)) add(RULE_BY_ID[s.rule], s.line, s.detail);
  return out;
}

// ------------------------------------------------------------------ repo-level checks
export function scanRepo(paths) {
  const out = [], set = new Set(paths);
  const dirs = new Set(paths.map((p) => p.split('/').slice(0, -1).join('/')));
  for (const d of dirs) {
    const pre = d ? d + '/' : '';
    if (set.has(pre + 'package.json') && !/node_modules/.test(d) && !['package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'bun.lockb', 'bun.lock', 'npm-shrinkwrap.json'].some((l) => set.has(pre + l)))
      out.push({ rule: 'no-lockfile', sev: 'info', file: pre + 'package.json', line: 1, snippet: '' });
  }
  const hasIgnore = paths.some((p) => p === '.gitignore');
  if (!hasIgnore && paths.length > 5) out.push({ rule: 'no-gitignore', sev: 'low', file: '(repository root)', line: 0, snippet: '' });
  return out;
}
RULES.push(
  { id: 'no-lockfile', sev: 'info', langs: '*', kind: 'repo', cwe: 1104, title: 'No dependency lockfile',
    why: 'Without package-lock.json / yarn.lock, every install of an app can pull different versions, so "works on my machine" bugs appear. Published libraries often leave it out on purpose; apps should commit one.',
    fix: 'Run npm install and commit the generated package-lock.json.' },
  { id: 'no-gitignore', sev: 'low', langs: '*', kind: 'repo', cwe: 538, title: 'No .gitignore file',
    why: 'Without .gitignore, secrets (.env), build output and dependencies are easily committed by accident.',
    fix: 'Add a .gitignore (github.com/github/gitignore has templates for every language).' },
);
RULE_BY_ID['no-lockfile'] = RULES.at(-2); RULE_BY_ID['no-gitignore'] = RULES.at(-1);

// ------------------------------------------------------------------ which files are worth fetching
export function scanPriority(path, size) {
  if (isVendored(path) || size > 400000) return -1;
  const lang = langOf(path), b = path.split('/').pop().toLowerCase();
  if (/(^|\/)\.env/.test(path) || /\.(pem|key)$/.test(b)) return 100;
  if (/^(package(-lock)?\.json|requirements[^/]*\.txt|pyproject\.toml|go\.mod|pom\.xml|gemfile\.lock|composer\.(json|lock)|pubspec\.(yaml|lock)|cargo\.(toml|lock)|build\.gradle(\.kts)?)$/.test(b)) return 95;
  if (lang === 'docker' || /\.github\/workflows\//.test(path)) return 90;
  if (CODE.has(lang)) return isTestPath(path) ? 40 : 80;
  if (['json', 'yaml', 'toml', 'env', 'xml', 'sql', 'make'].includes(lang)) return 60;
  if (/\.(png|jpe?g|gif|ico|svg|webp|woff2?|ttf|eot|mp[34]|zip|gz|pdf|lock|bin|exe|dll|so|class|jar)$/i.test(b)) return -1;
  return 10;
}

// ------------------------------------------------------------------ dependency manifests -> OSV queries
export function parseManifests(files) {
  const q = new Map(); // key -> {name, ecosystem, version, file, line}
  const put = (ecosystem, name, version, file, line) => {
    version = String(version || '').trim().replace(/^[v=^~]+/, '');
    if (!name || !/^\d+(\.\d+)*([-.+][\w.]+)?$/.test(version)) return;
    const k = `${ecosystem}|${name}|${version}`; if (!q.has(k)) q.set(k, { name, ecosystem, version, file, line });
  };
  const find = (text, needle) => { const i = text.indexOf(needle); return i < 0 ? 1 : lineAt(text, i); };
  const locked = new Set(files.filter((f) => /package-lock\.json$/.test(f.path)).map((f) => f.path.replace(/package-lock\.json$/, '')));
  for (const f of files) {
    const b = f.path.split('/').pop(), t = f.text || '';
    try {
      if (b === 'package-lock.json') {
        const j = JSON.parse(t);
        for (const [k, v] of Object.entries(j.packages || {})) if (k && v.version && !v.link) { const name = k.split('node_modules/').pop(); put('npm', name, v.version, f.path, find(t, `"${k}"`)); }
        for (const [name, v] of Object.entries(j.dependencies || {})) if (v.version) put('npm', name, v.version, f.path, find(t, `"${name}"`));
      } else if (b === 'package.json' && !locked.has(f.path.replace(/package\.json$/, ''))) {
        const j = JSON.parse(t);
        for (const [name, v] of Object.entries({ ...j.dependencies, ...j.devDependencies })) {
          const m = String(v).match(/(\d+\.\d+\.\d+[\w.-]*)/); if (m) put('npm', name, m[1], f.path, find(t, `"${name}"`));
        }
      } else if (/^requirements[^/]*\.txt$/.test(b)) {
        t.split('\n').forEach((l, i) => { const m = l.match(/^\s*([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*==\s*([\w.\-]+)/); if (m) put('PyPI', m[1], m[3], f.path, i + 1); });
      } else if (b === 'go.mod') {
        t.split('\n').forEach((l, i) => { const m = l.match(/^\s*(?:require\s+)?([\w.\-]+\.[\w.\-/]+)\s+v([\w.\-+]+)/); if (m) put('Go', m[1], m[2], f.path, i + 1); });
      } else if (b === 'pubspec.lock') {
        const re = /^  ([\w-]+):\n(?:    .*\n)*?    version: "([^"]+)"/gm; let m; while ((m = re.exec(t))) put('Pub', m[1], m[2], f.path, lineAt(t, m.index));
      } else if (b === 'Gemfile.lock') {
        t.split('\n').forEach((l, i) => { const m = l.match(/^    ([\w.\-]+) \(([\d.]+)\)/); if (m) put('RubyGems', m[1], m[2], f.path, i + 1); });
      } else if (b === 'composer.lock') {
        const j = JSON.parse(t); for (const p of [...(j.packages || []), ...(j['packages-dev'] || [])]) put('Packagist', p.name, p.version, f.path, find(t, `"${p.name}"`));
      } else if (b === 'Cargo.lock') {
        const re = /\[\[package\]\]\s*\nname = "([^"]+)"\s*\nversion = "([^"]+)"/g; let m; while ((m = re.exec(t))) put('crates.io', m[1], m[2], f.path, lineAt(t, m.index));
      } else if (b === 'pom.xml') {
        const re = /<dependency>\s*<groupId>([^<]+)<\/groupId>\s*<artifactId>([^<]+)<\/artifactId>\s*<version>([\d.]+[^<$]*)<\/version>/g; let m;
        while ((m = re.exec(t))) put('Maven', `${m[1]}:${m[2]}`, m[3], f.path, lineAt(t, m.index));
      }
    } catch { /* malformed manifest: json-invalid rule reports it */ }
  }
  return [...q.values()];
}

/** Query OSV.dev (free, Google-run vulnerability database). Returns findings with advisory IDs, or throws. */
export async function checkVulnerabilities(deps, fetchImpl = fetch) {
  if (!deps.length) return [];
  const out = [];
  for (let i = 0; i < deps.length; i += 500) {
    const chunk = deps.slice(i, i + 500);
    const r = await fetchImpl('https://api.osv.dev/v1/querybatch', { method: 'POST', headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ queries: chunk.map((d) => ({ package: { name: d.name, ecosystem: d.ecosystem }, version: d.version })) }) });
    if (!r.ok) throw new Error(`OSV.dev returned ${r.status}`);
    const j = await r.json();
    (j.results || []).forEach((res, k) => { for (const v of res.vulns || []) out.push({ dep: chunk[k], id: v.id }); });
  }
  const details = new Map();
  await Promise.all([...new Set(out.map((o) => o.id))].slice(0, 150).map(async (id) => {
    try { const r = await fetchImpl(`https://api.osv.dev/v1/vulns/${encodeURIComponent(id)}`); if (r.ok) details.set(id, await r.json()); } catch { /* details are optional: the advisory ID is still reported */ }
  }));
  return out.map(({ dep, id }) => {
    const d = details.get(id) || {};
    const aff = (d.affected || []).find((a) => a.package?.name === dep.name) || {};
    const fixed = (aff.ranges || []).flatMap((rg) => rg.events || []).map((e) => e.fixed).filter(Boolean).pop();
    const sevText = d.database_specific?.severity || '';
    const sev = /CRITICAL|HIGH/i.test(sevText) ? 'high' : /MODERATE|MEDIUM/i.test(sevText) ? 'medium' : sevText ? 'low' : 'medium';
    const alias = (d.aliases || []).find((a) => a.startsWith('CVE-'));
    return { rule: 'vulnerable-dependency', sev, file: dep.file, line: dep.line, snippet: `${dep.name}@${dep.version}`,
      detail: `${alias || id}${alias ? ` (${id})` : ''}: ${d.summary || 'known vulnerability'}${fixed ? ` — fixed in ${fixed}` : ''}`, advisory: id, cve: alias, fixed, pkg: dep.name, version: dep.version, ecosystem: dep.ecosystem };
  });
}
RULES.push({ id: 'vulnerable-dependency', sev: 'high', langs: '*', kind: 'deps', cwe: 1395, title: 'Dependency with a published vulnerability',
  why: 'This exact package version has a publicly documented security vulnerability (see the advisory ID). Attackers use these lists.',
  fix: 'Upgrade to the fixed version shown (npm update / pip install -U / etc.) and re-run your tests.' });
RULE_BY_ID['vulnerable-dependency'] = RULES.at(-1);

export const cweUrl = (n) => `https://cwe.mitre.org/data/definitions/${n}.html`;
