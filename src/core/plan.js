// Action plan: one ranked to-do list that answers "what should we fix first?".
// It merges everything CodeCity measured (security findings, risky untested files, import cycles,
// single-owner critical files, very complex functions) and orders the items by
//     score = severity x confidence x blast radius
// where blast radius grows with how many files depend on the file (fan-in) and its predicted bug risk.
// Pure function: runs the same in the browser and in the CLI.
import { ruleInfo, isTestPath } from './scan.js';

const SEVW = { high: 10, medium: 5, low: 2, info: 1 };
// "check" = a pattern match that tracing could not confirm (e.g. SQL text inside a query builder)
const CONFW = { certain: 1, likely: 0.85, check: 0.3 };
export const SECURITY = /^(taint-|secret-|sql-injection|command-injection|eval$|vulnerable-dependency|key-file|env-committed|js-xss|js-jwt|js-cors|php-superglobal|ruby-html-safe|weak-|tls-|py-unsafe-deserialize|py-debug-true|gha-pr-target|sh-curl-pipe|c-unsafe-function)/;

/** True for security rules (as opposed to bug-prone patterns and style). */
export const isSecurityRule = (id) => SECURITY.test(id);

/** Blast radius: 1 for a leaf file, up to ~3 for a file many others import or that is very likely to break. */
export const blast = (fanIn = 0, risk = null) => +(1 + Math.min(1.5, Math.log2(1 + fanIn) / 3) + (risk == null ? 0 : Math.max(0, risk - 0.3))).toFixed(2);

/**
 * @param input {
 *   findings:  [{rule, sev, conf, file, line, title?, detail?, flow?}]          scan results
 *   files:     [{path, risk?, fanIn?, hasTest?, tested?, bus?, churn?, top?: [[author, n]], code?}]
 *              (tested = reached by a test through imports, see testReach)
 *   arch:      {cycles: [{files, loop}]}                                         optional
 *   functions: [{file, name, line, complexity}]                                  optional
 *   fixFor:    (finding) => fix or null                                          optional (suggested fixes)
 * }
 * @returns [{id, kind, sev, title, why, action, effort: 'S'|'M'|'L', file, line?, score, evidence}]
 */
export function actionPlan({ findings = [], files = [], arch = null, functions = [], fixFor = null, limit = 25 } = {}) {
  const byPath = new Map(files.map((f) => [f.path, f]));
  const radius = (p) => { const f = byPath.get(p); return blast(f?.fanIn, f?.risk); };
  const items = [];

  // 1. security and correctness findings; several hits of one rule in one file become one item
  const groups = new Map();
  // a key file whose content was also found as a private key is one problem, not two
  const keyContent = new Set(findings.filter((x) => x.rule === 'secret-private-key').map((x) => x.file));
  for (const x of findings) {
    if (x.rule === 'key-file-committed' && keyContent.has(x.file)) continue;
    if (x.sev === 'info' || x.rule === 'todo-marker') continue;
    const k = `${x.rule}|${x.file}${x.rule === 'complex-function' ? '|' + x.line : ''}`, g = groups.get(k);
    if (g) { g.extra.push(x); continue; }
    groups.set(k, { x, extra: [] });
  }
  for (const { x, extra } of groups.values()) {
    const sec = SECURITY.test(x.rule), n = 1 + extra.length, r = ruleInfo(x.rule) || {};
    // test code and fixtures rarely ship: leaked secrets still matter there, the rest much less
    const inTest = isTestPath(x.file), secret = /^(secret-(aws-key|github-token|google-key|stripe-key|slack-token)|env-committed)$/.test(x.rule); // a leaked API token matters even in a test; test keys, certs and fake DB URLs are throwaway
    const fix = fixFor ? fixFor(x) : null;
    const traced = x.rule.startsWith('taint-');
    const score = SEVW[x.sev] * (CONFW[x.conf] ?? 0.7) * radius(x.file) * (sec ? 1.5 : 1) * (1 + Math.log2(n) / 4) * (inTest ? (secret ? 0.5 : 0.2) : 1);
    items.push({
      id: `f:${x.rule}|${x.file}`, kind: sec ? 'security' : 'bug', sev: x.sev, review: x.conf === 'check',
      title: `${x.title || r.title || x.rule}${n > 1 ? ` (${n}×)` : ''}${inTest ? ' in test code' : ''}`,
      why: traced ? `Untrusted input reaches a dangerous call. ${x.detail || ''}`.trim() : [x.detail, r.why].filter(Boolean).map((t) => t.replace(/[.\s]*$/, '.')).join(' ') || 'Found by the scanner.',
      action: fix ? fix.title : r.fix || 'Review and fix the flagged line.',
      effort: x.rule === 'vulnerable-dependency' ? 'S' : fix && n === 1 ? 'S' : n > 3 ? 'L' : 'M',
      file: x.file, line: x.line, score, evidence: { finding: x, more: extra.length, fix },
    });
  }

  // 2. risky files with no tests: the model expects bugs and nothing would catch them
  for (const f of files) {
    if (f.risk == null || f.hasTest || f.tested || f.code === false || f.risk < 0.5 || isTestPath(f.path)) continue;
    const score = 6 * f.risk * radius(f.path);
    items.push({ id: `t:${f.path}`, kind: 'tests', sev: f.risk >= 0.7 ? 'high' : 'medium',
      title: `Add tests for ${base(f.path)}`,
      why: `Predicted bug risk ${Math.round(f.risk * 100)}%${f.fanIn ? `, imported by ${f.fanIn} file${f.fanIn === 1 ? '' : 's'}` : ''}, and no test file imports it, even indirectly.`,
      action: `Write tests for the main paths through ${base(f.path)} before changing it again.`,
      effort: (f.loc || 0) > 400 ? 'L' : 'M', file: f.path, score, evidence: { risk: f.risk, fanIn: f.fanIn || 0 } });
  }

  // 3. import cycles: modules that can't be changed, loaded or tested separately
  // at most 3 cycles here (the biggest first); the Architecture view lists all of them
  for (const c of [...(arch?.cycles || [])].sort((x, y) => y.files.length - x.files.length).slice(0, 3)) {
    const loop = c.loop || c.files;
    // design debt, not an emergency: a 134-file cycle in a mature framework must not outrank a traced injection.
    // In Java/Kotlin/C#/PHP, classes that reference each other load lazily: coupling, not a load-order hazard.
    const typed = c.files.every((f) => /\.(java|kt|scala|cs|php)$/.test(f)) ? 0.6 : 1;
    const score = typed * 3 * (1 + Math.min(3, Math.log2(c.files.length) / 2)) * Math.max(...c.files.map(radius));
    items.push({ id: `c:${c.files.join(',')}`, kind: 'design', sev: 'medium',
      title: `Break the import cycle between ${c.files.length} files`,
      why: `${loop.map(base).join(' → ')}: these files depend on each other in a loop, so none can be changed, tested or reused on its own.`,
      action: 'Move the shared part into a new module both sides import, or invert one dependency.',
      effort: c.files.length > 4 ? 'L' : 'M', file: loop[0], score, evidence: { cycle: c } });
  }

  // 4. single-owner critical files: knowledge lives in one head
  for (const f of files) {
    if (f.bus !== 1 || !(f.churn >= 5) || f.code === false || isTestPath(f.path) || !(f.fanIn >= 3 || (f.risk ?? 0) >= 0.6)) continue;
    const who = f.top?.[0]?.[0] || 'one person', share = f.top?.[0] && f.churn ? Math.round(f.top[0][1] / f.churn * 100) : null;
    items.push({ id: `o:${f.path}`, kind: 'knowledge', sev: 'medium',
      title: `Share knowledge of ${base(f.path)}`,
      why: `${who} made ${share != null ? share + '% of' : 'most'} the changes to a file ${f.fanIn ? `${f.fanIn} other file${f.fanIn === 1 ? '' : 's'} depend${f.fanIn === 1 ? 's' : ''} on` : 'with high bug risk'}.`,
      action: `Have someone else review or pair on the next change to ${base(f.path)}, and write down how it works.`,
      effort: 'S', file: f.path, score: 3 * radius(f.path), evidence: { owner: who, share } });
  }

  // 5. very complex functions (cyclomatic complexity), only the worst ones
  const reported = new Set(findings.filter((x) => x.rule === 'complex-function').map((x) => `${x.file}:${x.line}`));
  for (const fn of functions) {
    if (!(fn.complexity >= 20) || reported.has(`${fn.file}:${fn.line}`)) continue;
    items.push({ id: `x:${fn.file}:${fn.line}`, kind: 'complexity', sev: fn.complexity >= 40 ? 'medium' : 'low',
      title: `Split ${fn.name || 'a function'}() (complexity ${fn.complexity})`,
      why: `${fn.complexity - 1} decision points in one function; each needs its own test and they are easy to get wrong.`,
      action: 'Extract the independent branches into small named functions and cover them with tests.',
      effort: fn.complexity >= 40 ? 'L' : 'M', file: fn.file, line: fn.line,
      score: (fn.complexity >= 40 ? 3 : 2) * (fn.complexity / 20) * radius(fn.file) * 0.6, evidence: { function: fn } });
  }

  items.sort((a, b) => b.score - a.score || SEVW[b.sev] - SEVW[a.sev] || a.file.localeCompare(b.file) || (a.line || 0) - (b.line || 0));
  for (const it of items) it.score = +it.score.toFixed(2);
  return items.slice(0, limit);
}

const base = (p) => p.split('/').pop();

/**
 * Files reached by tests: every file a test imports, directly or through other files.
 * @param deps Map path -> [imported paths]
 * @returns Set of paths
 */
export function testReach(deps) {
  const seen = new Set(), stack = [...deps.keys()].filter((p) => isTestPath(p));
  while (stack.length) for (const d of deps.get(stack.pop()) || []) if (!seen.has(d)) { seen.add(d); stack.push(d); }
  return seen;
}

/** Markdown checklist to paste into a GitHub issue. */
export function planChecklist(items, repo = '') {
  const lines = [`## CodeCity action plan${repo ? ` for ${repo}` : ''}`, '', 'Ordered by severity × confidence × how many files depend on it. Effort: S < 1 h, M ≈ half a day, L ≥ 1 day.', ''];
  for (const it of items) lines.push(`- [ ] **${it.title}** — \`${it.file}${it.line ? ':' + it.line : ''}\` (${it.sev}${it.review ? ', needs review' : ''}, effort ${it.effort})  \n  ${it.why} ${it.action}`);
  return lines.join('\n') + '\n';
}
