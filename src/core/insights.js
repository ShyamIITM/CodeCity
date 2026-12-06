// Practical, human-readable insights built on top of the forensics data.
// Everything here answers a question a real developer (or a newcomer) actually asks.

const DAY = 86400000;
export const isTest = (p) => /(^|\/)(tests?|__tests__|spec|specs|testing)(\/|$)|[._-](test|spec)\.[a-z]+$|_test\.(go|py|c|rs)$|(^|\/)test_[^/]+\.py$/i.test(p);
export const isDoc = (p) => /\.(md|mdx|rst|txt|adoc)$/i.test(p) || /(^|\/)docs?\//i.test(p);
export const isCode = (p) => /\.(js|jsx|ts|tsx|mjs|cjs|py|go|rs|c|h|cc|cpp|hpp|java|kt|rb|php|cs|swift|scala|vue|svelte|lua|sh)$/i.test(p);
const base = (p) => p.split('/').pop();
const stem = (p) => base(p).replace(/\.(test|spec)(?=\.)/i, '').replace(/^test_|_test(?=\.)/i, '').replace(/\.[^.]+$/, '').toLowerCase();

// ------------------------------------------------------------------ glossary
export const GLOSSARY = {
  'Module clarity': 'How clearly the code splits into separate parts, from 0 to 1 (technically: Newman modularity Q). It measures how much more of the wiring stays inside each group than chance would give. Above ~0.3 means clear modules. If the groups CodeCity finds score much higher than the folders, the folders don\'t reflect how the code really depends on itself.',
  'Churn': 'How many commits touched the file. Files that change a lot are where the action, and the bugs, usually are.',
  'Est. LOC': 'Estimated lines of code (file size ÷ 40 bytes). Building height by default.',
  'Hotspot': 'Changes often × large. Big files that keep changing are the most expensive code to maintain; improving them pays off most.',
  'Predicted bug risk': 'The chance this file needs a bug fix soon, from a model trained on the history of 80+ public projects and checked on projects it never saw.',
  'Ranking accuracy': 'How often the model ranks a file that later needed a bug fix above one that didn\'t, on history it never saw (technically: ROC AUC). 0.5 = coin flip, 0.7+ = useful, 1.0 = perfect.',
  'Hits in top 10': 'Of the 10 files the model ranked riskiest, how many really needed a bug fix afterwards (technically: precision at 10).',
  'Bus factor': 'Fewest people who together made more than half the changes to a file. 1 means one person leaving takes the knowledge with them.',
  'Coupling': 'Two files that are repeatedly changed in the same commit. Often a hidden dependency: change one, remember the other.',
  'Blast radius': 'Files likely to be affected when you change a file: the files that usually change with it and the files that import it.',
  'Bug-fix commit': 'A commit whose message mentions fix, bug, crash, error, regression, leak, etc. (typo, docs and lint fixes are not counted).',
  'Age': 'Time since the file last changed. Old + untouched is usually stable (or abandoned); recent means active.',
  'Cyclomatic complexity': 'Roughly: 1 + the number of decisions (if, for, while, case, &&, ||, ?). Above ~15 per function is hard to test fully.',
  'Traced flow': 'A path CodeCity followed through the code: untrusted input (a web request, the URL) is copied step by step until it reaches a dangerous call (a SQL query, a shell command, HTML). This is called taint tracking.',
};

// ------------------------------------------------------------------ per-file advice
export function advice(f, a) {
  const out = [], p = f.path;
  const partners = a.coupling.filter((c) => c.a === p || c.b === p);
  if (f.hotspot > 0.6) out.push(['high', `Hotspot: large and changes often. Consider splitting it into smaller modules; this is where refactoring pays off most.`]);
  for (const x of (f.issues?.list || []).filter((x) => x.sev === 'high').slice(0, 2)) out.push(['high', `Proven: ${x.detail || 'see Issues'} (line ${x.line}).`.replace('Proven: see Issues', 'Proven issue')]);
  if (f.risk > 0.7) out.push(['high', `High predicted bug risk. Get a careful review on any change here and add tests before refactoring.`]);
  if (f.fixes >= 3) out.push(['med', `${f.fixes} bug-fix commits touched this file. Recurring fixes usually mean missing tests or a confusing design.`]);
  if (f.churn >= 4 && f.bus === 1) out.push(['med', `Only ${f.top[0]?.[0] ?? 'one person'} really knows this file (bus factor 1). Pair on changes or write down how it works.`]);
  if (isCode(p) && !isTest(p) && f.churn >= 3) {
    const t = a.files.find((g) => isTest(g.path) && stem(g.path) === stem(p));
    if (!t) out.push(['med', `No test file with a matching name was found (e.g. ${stem(p)}.test / test_${stem(p)}). Changes here may be unprotected.`]);
  }
  for (const c of partners.slice(0, 3)) {
    const other = c.a === p ? c.b : c.a;
    if (other.split('/')[0] !== p.split('/')[0] && !isTest(other))
      out.push(['low', `Changes together with ${other} (${c.n}×) even though it lives in another part of the tree — a hidden dependency.`]);
  }
  if (f.loc > 1500 && isCode(p)) out.push(['low', `Very large file (~${f.loc} lines). Hard for newcomers to read; consider extracting pieces.`]);
  if (!f.churn && f.last === 0) out.push(['info', 'Not touched in the analysed history: probably stable. Safe to read, low priority to change.']);
  if (!out.length) out.push(['ok', 'Nothing alarming: moderate size, churn and ownership.']);
  return out;
}

// ------------------------------------------------------------------ onboarding / "start here"
const PURPOSE = [
  [/^(src|lib|source|app|core|internal|pkg)$/i, 'Main source code'],
  [/^(tests?|__tests__|spec|specs|e2e|testing)$/i, 'Automated tests'],
  [/^(docs?|documentation|website|site)$/i, 'Documentation'],
  [/^(scripts?|tools?|bin|build|ci)$/i, 'Build & developer scripts'],
  [/^(examples?|samples?|demo|fixtures)$/i, 'Examples / sample data'],
  [/^packages$/i, 'Monorepo: each sub-folder is a separate package'],
  [/^\.github$/i, 'GitHub config: CI workflows, issue templates'],
  [/^(include)$/i, 'Public C/C++ headers'],
  [/^(vendor|third_party|external|deps)$/i, 'Bundled third-party code (usually ignore)'],
  [/^(assets|public|static|images|img)$/i, 'Static assets'],
  [/^(cmd)$/i, 'Go command entry points'],
  [/^(api|server|backend)$/i, 'Server / API code'],
  [/^(components|ui|web|frontend|client)$/i, 'User-interface code'],
  [/^(config|conf|settings)$/i, 'Configuration'],
  [/^(benchmarks?|bench|perf)$/i, 'Performance benchmarks'],
];
const ENTRY = [
  [/^readme(\.[a-z]+)?$/i, 'Project overview — read first'],
  [/^contributing(\.[a-z]+)?$/i, 'How to contribute: setup, style, PR rules'],
  [/^package\.json$/i, 'Node project manifest: scripts (npm run …) and dependencies'],
  [/^(pyproject\.toml|setup\.py|requirements\.txt)$/i, 'Python project manifest / dependencies'],
  [/^cargo\.toml$/i, 'Rust crate manifest'],
  [/^go\.mod$/i, 'Go module definition'],
  [/^(makefile|cmakelists\.txt|kconfig)$/i, 'Build configuration'],
  [/^(dockerfile|docker-compose\.ya?ml)$/i, 'Container setup'],
  [/^(index|main|app|server|cli|__main__|lib)\.(js|ts|tsx|jsx|mjs|py|go|rs|c)$/i, 'Likely entry point of the program'],
];

export function onboarding(data, a) {
  const pre = data.prefix;
  const rel = (f) => f.path.slice(pre.length);
  const entries = [];
  for (const f of a.files) {
    const r = rel(f), depth = r.split('/').length;
    for (const [re, why] of ENTRY) if (re.test(base(r)) && depth <= (why.startsWith('Likely') ? 3 : 2)) { entries.push({ path: f.path, why }); break; }
  }
  entries.sort((x, y) => x.path.split('/').length - y.path.split('/').length || /readme/i.test(y.path) - /readme/i.test(x.path));

  const groups = new Map();
  for (const f of a.files) {
    const top = rel(f).includes('/') ? rel(f).split('/')[0] : '(root files)';
    const g = groups.get(top) || { name: top, files: 0, loc: 0, churn: 0, recent: 0, risk: 0 };
    g.files++; g.loc += f.loc; g.churn += f.churn; g.risk = Math.max(g.risk, f.risk ?? 0);
    if (f.last && Date.now() - f.last < 30 * DAY) g.recent++;
    groups.set(top, g);
  }
  const totalLoc = a.files.reduce((s, f) => s + f.loc, 0) || 1;
  const districts = [...groups.values()].sort((x, y) => y.loc - x.loc).map((g) => ({
    ...g, share: g.loc / totalLoc,
    purpose: PURPOSE.find(([re]) => re.test(g.name))?.[1] || (g.name === '(root files)' ? 'Config & top-level files' : 'Module / feature area'),
  }));

  // Good first files: small-to-medium code, not tests, low risk, touched at least once (so it is alive).
  const firsts = a.files.filter((f) => isCode(f.path) && !isTest(f.path) && f.loc >= 15 && f.loc <= 400 && f.churn >= 1)
    .map((f) => ({ f, score: (1 - (f.risk ?? 0.5)) * 0.45 + (f.issues?.high || f.issues?.medium ? -0.5 : 0.15) + (1 - Math.min(1, f.loc / 400)) * 0.25 + Math.min(1, f.owners / 3) * 0.15 }))
    .sort((x, y) => y.score - x.score).slice(0, 8).map((x) => x.f);

  const recentCommits = [...data.commits].sort((x, y) => y.date - x.date);
  const active = [...groups.values()].filter((g) => g.recent).sort((x, y) => y.recent - x.recent).slice(0, 3);
  const langs = new Map();
  for (const f of a.files) { const ext = (f.path.match(/\.([a-z0-9]+)$/i) || [])[1]?.toLowerCase(); if (ext) langs.set(ext, (langs.get(ext) || 0) + f.loc); }
  const languages = [...langs.entries()].sort((x, y) => y[1] - x[1]).slice(0, 5).map(([e, l]) => [e, l / totalLoc]);
  const testShare = a.files.filter((f) => isTest(f.path)).reduce((s, f) => s + f.loc, 0) / totalLoc;
  return { entries: entries.slice(0, 8), districts, firsts, active, languages, testShare, lastCommit: recentCommits[0] };
}

// ------------------------------------------------------------------ people & knowledge loss
export function people(data, a) {
  const by = new Map();
  for (const c of data.commits) {
    const p = by.get(c.author) || { name: c.author, commits: 0, fixes: 0, first: c.date, last: c.date, owns: [] };
    p.commits++; p.first = Math.min(p.first, c.date); p.last = Math.max(p.last, c.date);
    by.set(c.author, p);
  }
  for (const f of a.files) if (f.churn && f.top[0]) by.get(f.top[0][0])?.owns.push(f);
  return [...by.values()].sort((x, y) => y.commits - x.commits);
}

/** If `author` left: files where they made >50% of the changes and nobody else made ≥25%. */
export function knowledgeLoss(author, a) {
  const lost = a.files.filter((f) => {
    if (!f.churn) return false;
    const mine = f.authors.get(author) || 0;
    if (mine * 2 <= f.churn) return false;
    const second = [...f.authors.entries()].filter(([n]) => n !== author).reduce((m, [, c]) => Math.max(m, c), 0);
    return second * 4 < f.churn;
  });
  const active = a.files.filter((f) => f.churn);
  const loc = (xs) => xs.reduce((s, f) => s + f.loc, 0);
  return { files: lost, share: loc(lost) / (loc(active) || 1) };
}

// ------------------------------------------------------------------ change / PR impact
const DOC = /\.(md|markdown|rst|txt|adoc)$|(^|\/)(changelog|changes|history|news|authors)(\.\w+)?$/i;
export function changeImpact(paths, a, prAuthor) {
  const set = new Set(paths);
  const known = paths.filter((p) => a.byPath.has(p));
  const impacted = new Map(); // path -> {n, via}
  for (const c of a.coupling) {
    // docs and changelogs change with almost everything, so they say nothing about what a change forgot
    if (DOC.test(c.a) || DOC.test(c.b)) continue;
    for (const [x, y] of [[c.a, c.b], [c.b, c.a]]) if (set.has(x) && !set.has(y)) {
      const cur = impacted.get(y); if (!cur || cur.n < c.n) impacted.set(y, { n: c.n, via: x, deg: c.deg });
    }
  }
  const reviewers = new Map();
  for (const p of known) for (const [n, k] of a.byPath.get(p).authors) if (n !== prAuthor) reviewers.set(n, (reviewers.get(n) || 0) + k);
  const files = known.map((p) => a.byPath.get(p));
  const missingTests = known.filter((p) => isCode(p) && !isTest(p)).filter((p) => {
    const s = stem(p);
    const hasInPr = paths.some((q) => isTest(q) && stem(q) === s);
    const exists = a.files.some((g) => isTest(g.path) && stem(g.path) === s);
    return exists && !hasInPr;
  });
  const maxRisk = Math.max(0, ...files.map((f) => f.risk ?? 0));
  const avgRisk = files.length ? files.reduce((s, f) => s + (f.risk ?? 0), 0) / files.length : 0;
  const proven = files.flatMap((f) => (f.issues?.list || []).filter((x) => x.sev === 'high' || x.sev === 'medium'));
  const level = proven.some((x) => x.sev === 'high') || maxRisk > 0.75 || impacted.size > 8 ? 'High' : proven.length || maxRisk > 0.45 || impacted.size > 3 ? 'Medium' : 'Low';
  return {
    known, unknown: paths.filter((p) => !a.byPath.has(p)), level, maxRisk, avgRisk,
    impacted: [...impacted.entries()].sort((x, y) => y[1].n - x[1].n).slice(0, 15),
    reviewers: [...reviewers.entries()].sort((x, y) => y[1] - x[1]).slice(0, 4),
    missingTests, hotspots: files.filter((f) => f.hotspot > 0.5).map((f) => f.path), proven,
  };
}

// ------------------------------------------------------------------ lightweight code analysis (any language)
const BRANCH = /\b(if|for|while|case|catch|elif|except|when|foreach|guard)\b|&&|\|\||\?\s*[^:?.]/g;
const FUNC = [
  /\bfunction\b\s*\*?\s*\w*\s*\(/g, /=>\s*[{(]?/g, /^\s*(async\s+)?def\s+\w+/gm, /^\s*func\s+/gm, /^\s*(pub\s+)?(async\s+)?fn\s+\w+/gm,
  // Java/C#/C-style method. Kept linear: no nested whitespace repetition (the old form backtracked catastrophically).
  /^[ \t]*(?:(?:public|private|protected|internal|static|final|abstract|synchronized|override|virtual|async)[ \t]+)*[\w<>[\],.?]+[ \t]+\w+[ \t]*\([^;{}\n]*\)[ \t]*(?:throws[ \t]+[\w., \t]+)?\{/gm,
];
export function analyseSource(path, text) {
  const lines = text.split('\n');
  const ext = (path.match(/\.([a-z0-9]+)$/i) || [])[1]?.toLowerCase() || '';
  const lineCmt = /^(py|sh|rb|yml|yaml|toml)$/.test(ext) ? /^\s*#/ : /^\s*(\/\/|\*|\/\*)/;
  let blank = 0, comment = 0;
  for (const l of lines) { if (!l.trim()) blank++; else if (lineCmt.test(l)) comment++; }
  const code = text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1').replace(/^\s*#(?!include|define|if).*$/gm, '')
    .replace(/(["'`])(?:\\.|(?!\1)[^\\\n])*\1/g, '""');
  const branches = (code.match(BRANCH) || []).length;
  let funcs = 0; for (const re of FUNC) funcs += (code.match(re) || []).length;
  funcs = Math.max(funcs, 1);
  const todos = []; lines.forEach((l, i) => { const m = l.match(/\b(TODO|FIXME|HACK|XXX|BUG)\b[:\s]*(.*)/); if (m) todos.push({ line: i + 1, tag: m[1], text: m[2].slice(0, 90) }); });
  // longest function-ish block by indentation (rough but language-agnostic)
  let longest = 0, run = 0; for (const l of lines) { if (/^\S/.test(l) && l.trim()) { longest = Math.max(longest, run); run = 0; } else run++; } longest = Math.max(longest, run);
  const imports = [];
  for (const m of text.matchAll(/(?:import\s[^'"]*?from\s*|import\s*\(?\s*|require\(\s*|export\s[^'"]*?from\s*)['"]([^'"]+)['"]/g)) imports.push(m[1]);
  for (const m of text.matchAll(/^\s*from\s+([.\w]+)\s+import|^\s*import\s+([\w.]+)/gm)) if (/^(py)$/.test(ext)) imports.push(m[1] || m[2]);
  for (const m of text.matchAll(/#include\s+"([^"]+)"/g)) imports.push(m[1]);
  // Java / Kotlin / Scala: import [static] com.acme.pkg.Type[.member]
  if (/^(java|kt|kts|scala)$/.test(ext)) for (const m of text.matchAll(/^\s*import\s+(?:static\s+)?([\w.]+)/gm)) imports.push(m[1]);
  // PHP: use Vendor\Pkg\Type; (PSR-4: the namespace mirrors the folders) -> written with dots like the JVM case
  if (ext === 'php') for (const m of text.matchAll(/^\s*use\s+(?:function\s+|const\s+)?\\?([A-Z][\w\\]+)\s*(?:as\s+\w+\s*)?;/gm)) imports.push(m[1].split('\\').join('.'));
  return {
    lines: lines.length, blank, comment, codeLines: lines.length - blank - comment, funcs, branches,
    complexity: 1 + branches, perFunc: (1 + branches) / funcs, todos, longest, imports: [...new Set(imports)],
    commentRatio: comment / Math.max(1, lines.length - blank),
  };
}

/** Resolve an import specifier from `from` to a file path in the repo (relative JS/TS, Python dotted, C includes). */
export function resolveImport(spec, from, byPath) {
  const dir = from.split('/').slice(0, -1);
  const tryAll = (p) => {
    for (const c of [p, ...['.ts', '.tsx', '.js', '.jsx', '.mjs', '.py', '.h', '.vue'].map((e) => p + e), ...['index.ts', 'index.js', 'index.tsx', '__init__.py'].map((e) => p + '/' + e)])
      if (byPath.has(c)) return c;
    return null;
  };
  const norm = (parts) => { const o = []; for (const s of parts) { if (s === '..') o.pop(); else if (s && s !== '.') o.push(s); } return o.join('/'); };
  if (spec.startsWith('.')) {
    if (/^\.+\w/.test(spec) && !spec.includes('/')) { // python relative: ..pkg.mod
      const ups = spec.match(/^\.+/)[0].length; return tryAll(norm([...dir.slice(0, dir.length - ups + 1), ...spec.slice(ups).split('.')]));
    }
    return tryAll(norm([...dir, ...spec.split('/')]));
  }
  if (/^[\w.]+$/.test(spec) && spec.includes('.') && !/\.(h|js|ts)$/.test(spec)) { // python absolute
    const p = spec.split('.').join('/'); for (const k of byPath.keys()) if (k.endsWith(p + '.py') || k.endsWith(p + '/__init__.py')) return k;
  }
  if (/\.(h|hpp)$/.test(spec)) { const r = tryAll(norm([...dir, spec])); if (r) return r; for (const k of byPath.keys()) if (k.endsWith('/' + spec)) return k; }
  return null;
}

// ------------------------------------------------------------------ markdown health report
export function reportMarkdown(data, a, ob, ppl) {
  const pct = (v) => (v == null || isNaN(v) ? '–' : (v * 100).toFixed(0) + '%');
  const m = a.model;
  const L = [];
  L.push(`# Code health report: ${data.name}${data.prefix ? '/' + data.prefix : ''}`, '');
  L.push(`Generated by CodeCity on ${new Date().toISOString().slice(0, 10)} from ${data.commits.length} commits on \`${data.branch}\`.`, '');
  L.push('## Summary', '', `| Metric | Value |`, `|---|---|`,
    `| Files | ${a.files.length} |`, `| Estimated LOC | ${a.files.reduce((s, f) => s + f.loc, 0).toLocaleString()} |`,
    `| Authors | ${a.authors.size} |`, `| Bug-fix commits | ${m.fixCount} |`, `| Test code share | ${pct(ob.testShare)} |`,
    `| Files with bus factor 1 (≥4 commits) | ${a.files.filter((f) => f.churn >= 4 && f.bus === 1).length} |`, '');
  if (m.eval) L.push('## Bug-risk model', '', `Forward-test AUC **${m.eval.auc.toFixed(2)}** (churn-only baseline ${m.eval.baseAuc.toFixed(2)}); precision@10 ${pct(m.eval.p10)} vs random ${pct(m.eval.prevalence)}.`, '');
  L.push('## Top 10 refactoring targets (hotspots)', '', '| File | Commits | ~LOC | Fixes | Risk |', '|---|---|---|---|---|');
  for (const f of [...a.files].sort((x, y) => y.hotspot - x.hotspot).slice(0, 10)) L.push(`| \`${f.path}\` | ${f.churn} | ${f.loc} | ${f.fixes} | ${pct(f.risk)} |`);
  if (m.ok) {
    L.push('', '## Highest predicted bug risk', '');
    for (const f of [...a.files].sort((x, y) => (y.risk ?? 0) - (x.risk ?? 0)).slice(0, 10)) L.push(`- \`${f.path}\` — ${pct(f.risk)}: ${advice(f, a)[0][1]}`);
  } else L.push('', '## Predicted bug risk', '', m.reason);
  L.push('', '## Knowledge risk (who would be missed)', '', '| Author | Commits | Files mainly owned | Code at risk if they leave |', '|---|---|---|---|');
  for (const p of ppl.slice(0, 8)) L.push(`| ${p.name} | ${p.commits} | ${p.owns.length} | ${pct(knowledgeLoss(p.name, a).share)} |`);
  L.push('', '## Hidden dependencies (files that change together)', '');
  for (const c of a.coupling.slice(0, 10)) L.push(`- \`${c.a}\` ↔ \`${c.b}\` — ${c.n} shared commits (${pct(c.deg)} of the time)`);
  L.push('', '## For newcomers: start here', '');
  for (const e of ob.entries) L.push(`- \`${e.path}\` — ${e.why}`);
  L.push('', 'Good first files to read:', ''); for (const f of ob.firsts) L.push(`- \`${f.path}\` (~${f.loc} lines)`);
  return L.join('\n');
}
