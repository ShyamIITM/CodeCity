#!/usr/bin/env node
// CodeCity command line: scan a local folder with the same analysis the web app runs.
// The code never leaves the machine (only --deps sends package names and versions to OSV.dev).
//
//   node cli/codecity.mjs [folder] [--json | --sarif | --md] [--out FILE] [--fail-on high|medium|low]
//                         [--deps] [--no-history] [--top N] [--quiet]
//
// Exit codes: 0 = ok, 1 = findings at or above --fail-on, 2 = usage or runtime error.
import { readFileSync, writeFileSync, readdirSync, statSync, existsSync } from 'node:fs';
import { join, relative, resolve, sep } from 'node:path';
import { execFileSync } from 'node:child_process';
import { CodeCityAST, CodeCityTaint, parse, ROOT } from '../src/node/runtime.mjs';
import { scanFile, scanPriority, parseManifests, checkVulnerabilities, isTestPath, ruleInfo, SEV } from '../src/core/scan.js';
import { MANIFEST, mergeFile, pathFindings, parseIgnore, fileIgnored, findingIgnored } from '../src/core/pipeline.js';
import { fileMetrics, linkMetrics, isCode } from '../src/core/codestats.js';
import { predictRisk } from '../src/core/risk.js';
import { architecture } from '../src/core/arch.js';
import { suggestFix } from '../src/core/fixes.js';
import { actionPlan, planChecklist, testReach } from '../src/core/plan.js';
import { toSarif } from '../src/core/sarif.js';

const VERSION = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8')).version;
const TAINT_LANGS = new Set(['javascript', 'typescript', 'tsx', 'python', 'php', 'java', 'go']);
const SKIP_DIR = /^(\.git|node_modules|vendor|dist|build|out|target|coverage|\.next|\.venv|venv|__pycache__|\.tox|\.idea|\.vscode)$/;
const HELP = `CodeCity ${VERSION}: scan a local repository for proven issues, traced security flows and bug risk.

Usage: npm run scan -- [folder] [options]        (or: node cli/codecity.mjs [folder] [options])

Output (default: readable text)
  --json             full results as JSON
  --sarif            SARIF 2.1.0, for GitHub code scanning and IDE viewers
  --md               Markdown report with the action plan as a checklist
  --out FILE         write the output to FILE instead of the terminal

Checks
  --fail-on LEVEL    exit with code 1 if any finding is LEVEL or worse (high, medium, low)
  --deps             also look up dependency versions on OSV.dev (sends package names + versions)
  --no-history       skip git history (no bug-risk prediction, bus factor or co-change)
  --top N            how many action-plan items to show (default 10)
  --quiet            no progress messages
  --help             this text
`;

// ------------------------------------------------------------------ arguments
export function parseArgs(argv) {
  const o = { dir: '.', format: 'text', out: null, failOn: null, deps: false, history: true, top: 10, quiet: false, help: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i], next = () => { if (i + 1 >= argv.length) throw new Error(`${a} needs a value`); return argv[++i]; };
    if (a === '--json' || a === '--sarif' || a === '--md') o.format = a.slice(2);
    else if (a === '--out' || a === '-o') o.out = next();
    else if (a === '--fail-on') { o.failOn = next(); if (!(o.failOn in SEV) || o.failOn === 'info') throw new Error('--fail-on takes high, medium or low'); }
    else if (a === '--deps') o.deps = true;
    else if (a === '--no-history') o.history = false;
    else if (a === '--top') { o.top = +next(); if (!(o.top > 0)) throw new Error('--top takes a positive number'); }
    else if (a === '--quiet' || a === '-q') o.quiet = true;
    else if (a === '--help' || a === '-h') o.help = true;
    else if (a.startsWith('-')) throw new Error(`Unknown option ${a} (see --help)`);
    else o.dir = a;
  }
  return o;
}

// ------------------------------------------------------------------ reading the folder
const git = (dir, ...a) => execFileSync('git', ['-C', dir, ...a], { encoding: 'utf8', maxBuffer: 1 << 30, stdio: ['ignore', 'pipe', 'ignore'] });
function isGitRepo(dir) { try { return git(dir, 'rev-parse', '--is-inside-work-tree').trim() === 'true'; } catch { return false; } }

/** Files to analyse: git's tracked + untracked-but-not-ignored files when it's a repository, else a walk. */
export function listFiles(dir) {
  let paths;
  if (isGitRepo(dir)) paths = git(dir, 'ls-files', '-z', '--cached', '--others', '--exclude-standard').split('\0').filter(Boolean);
  else {
    paths = [];
    const walk = (d) => { for (const e of readdirSync(d, { withFileTypes: true })) {
      if (e.isDirectory()) { if (!SKIP_DIR.test(e.name)) walk(join(d, e.name)); }
      else if (e.isFile()) paths.push(relative(dir, join(d, e.name)).split(sep).join('/'));
    } };
    walk(dir);
  }
  const out = [];
  for (const p of paths) { try { const s = statSync(join(dir, p)); if (s.isFile()) out.push({ path: p, size: s.size }); } catch { /* deleted but still in the index */ } }
  return out;
}

/** Commits from git log, newest first: [{sha, date, author, msg, files: [{path, ch}]}] (same shape the web app builds). */
export function readHistory(dir, max = 2000) {
  if (!isGitRepo(dir)) return [];
  let raw; try { raw = git(dir, 'log', '--no-merges', '-n', String(max), '--numstat', '--format=@@%H\x1f%at\x1f%aN\x1f%s', '--', '.'); } catch { return []; }
  const prefix = git(dir, 'rev-parse', '--show-prefix').trim(); // when scanning a subfolder, paths are relative to it
  const cs = [];
  for (const block of raw.split('@@').slice(1)) {
    const [head, ...rest] = block.split('\n'); const [sha, at, author, msg] = head.split('\x1f');
    const files = rest.filter(Boolean).map((l) => { const [a, d, p] = l.split('\t'); return { path: p, ch: (+a || 0) + (+d || 0) }; })
      .filter((f) => f.path && !f.path.includes('=>') && f.path.startsWith(prefix)).map((f) => ({ ...f, path: f.path.slice(prefix.length) }));
    if (files.length) cs.push({ sha: sha.slice(0, 7), date: +at * 1000, author, msg, files });
  }
  return cs;
}

/** Per-file history stats used by the action plan: churn, bus factor, top authors, co-change pairs. */
function historyStats(commits) {
  const by = new Map(), pairs = new Map();
  for (const c of commits) {
    for (const f of c.files) {
      const m = by.get(f.path) || { churn: 0, authors: new Map() };
      m.churn++; m.authors.set(c.author, (m.authors.get(c.author) || 0) + 1); by.set(f.path, m);
    }
    const t = c.files.map((f) => f.path);
    if (t.length > 1 && t.length <= 25) for (let i = 0; i < t.length; i++) for (let j = i + 1; j < t.length; j++) {
      const k = [t[i], t[j]].sort().join('\0'); pairs.set(k, (pairs.get(k) || 0) + 1);
    }
  }
  for (const m of by.values()) {
    const counts = [...m.authors.values()].sort((a, b) => b - a); let acc = 0; m.bus = 0;
    for (const n of counts) { acc += n; m.bus++; if (acc * 2 > m.churn) break; }
    m.top = [...m.authors.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3);
  }
  return { by, pairs: [...pairs].filter(([, n]) => n >= 2).map(([k, n]) => { const [a, b] = k.split('\0'); return { a, b, n }; }) };
}

// ------------------------------------------------------------------ the scan
/**
 * Analyse a folder. Returns everything the reports need.
 * @param opts { deps, history, log: (msg) => void }
 */
export async function scan(dir, { deps = false, history = true, log = () => {} } = {}) {
  dir = resolve(dir);
  if (!existsSync(dir) || !statSync(dir).isDirectory()) throw new Error(`Not a folder: ${dir}`);
  const all = listFiles(dir), paths = all.map((f) => f.path);
  const ignore = existsSync(join(dir, '.codecityignore')) ? parseIgnore(readFileSync(join(dir, '.codecityignore'), 'utf8')) : [];
  const todo = all.filter((f) => scanPriority(f.path, f.size) >= 0 && !fileIgnored(ignore, f.path));
  log(`Reading ${todo.length} of ${all.length} files…`);
  const findings = pathFindings(paths).filter((x) => !findingIgnored(ignore, x)), metrics = new Map(), functions = [], manifests = [];
  let parsed = 0, traced = 0, commentDropped = 0, parseFailed = 0, suppressed = 0;
  for (const [i, f] of todo.entries()) {
    let text; try { text = readFileSync(join(dir, f.path), 'utf8'); } catch { continue; }
    if (text.includes('\0')) continue; // binary
    if (MANIFEST.test(f.path)) manifests.push({ path: f.path, text });
    const found = scanFile({ path: f.path, text });
    const m = fileMetrics(f.path, text, found); if (m) metrics.set(f.path, m);
    let ast = null;
    const lang = CodeCityAST.langOf(f.path);
    if (lang && text.length <= 400000) {
      let tree = null;
      try {
        tree = await parse(lang, text);
        ast = { lang, ...CodeCityAST.analyse(tree), taint: [] };
        if (TAINT_LANGS.has(lang) && !isTestPath(f.path)) { try { ast.taint = CodeCityTaint.analyse(tree, text); } catch { /* keep structure results */ } }
        parsed++;
        for (const fn of ast.functions) functions.push({ file: f.path, ...fn });
      } catch { parseFailed++; ast = null; } finally { try { tree?.delete(); } catch { /* already gone */ } }
    }
    const r = mergeFile(f.path, text, found, ast);
    const kept = r.findings.filter((x) => !findingIgnored(ignore, x)); suppressed += r.findings.length - kept.length;
    findings.push(...kept); traced += r.traced; commentDropped += r.commentDropped; suppressed += r.suppressed;
    if ((i + 1) % 250 === 0) log(`  ${i + 1}/${todo.length}`);
  }
  const code = linkMetrics(metrics, paths);

  // dependencies (opt-in: the only network call)
  const depList = parseManifests(manifests);
  let depStatus = { checked: false, count: depList.length };
  if (deps && depList.length) {
    log(`Checking ${depList.length} dependencies on OSV.dev…`);
    try { const v = await checkVulnerabilities(depList); findings.push(...v.map((x) => ({ ...x, conf: 'certain' }))); depStatus = { checked: true, count: depList.length, vulns: v.length }; }
    catch (e) { depStatus = { checked: false, count: depList.length, error: e.message }; }
  }

  // history: bug-risk model, ownership, co-change
  const commits = history ? readHistory(dir) : [];
  if (history) log(commits.length ? `Read ${commits.length} commits of history.` : 'No git history found: skipping bug-risk prediction.');
  const H = historyStats(commits);
  let model = null;
  try { model = JSON.parse(readFileSync(join(ROOT, 'model.json'), 'utf8')); } catch { /* fall back to a per-repo model */ }
  const risk = commits.length ? predictRisk(all, commits, model, code) : { ok: false, reason: 'No git history.' };

  const deps2 = new Map(); for (const [p, c] of code) if (c.deps) deps2.set(p, c.deps);
  const arch = architecture({ paths, deps: deps2, pairs: H.pairs, include: (p) => isCode(p) && !isTestPath(p) });

  const reached = testReach(deps2);
  const files = all.map((f) => {
    const c = code.get(f.path) || {}, h = H.by.get(f.path);
    return { path: f.path, size: f.size, loc: c.loc, code: c.code, fanIn: c.fanIn || 0, hasTest: c.hasTest, tested: reached.has(f.path), risk: risk.ok ? risk.risk.get(f.path) ?? null : null,
      churn: h?.churn || 0, bus: h?.bus || 0, top: h?.top || [] };
  });
  findings.sort((a, b) => SEV[b.sev] - SEV[a.sev] || a.file.localeCompare(b.file) || a.line - b.line);
  const plan = actionPlan({ findings, files, arch, functions, fixFor: suggestFix, limit: 50 });
  return { dir, files, findings, plan, arch, risk, commits: commits.length, functions: functions.length,
    stats: { files: all.length, read: todo.length, ignoredFiles: all.filter((f) => fileIgnored(ignore, f.path)).length, ignoreRules: ignore.length, parsed, parseFailed, traced, commentDropped, suppressed, deps: depStatus } };
}

// ------------------------------------------------------------------ reports
const C = process.stdout.isTTY && !process.env.NO_COLOR
  ? { r: (s) => `\x1b[31m${s}\x1b[0m`, y: (s) => `\x1b[33m${s}\x1b[0m`, g: (s) => `\x1b[32m${s}\x1b[0m`, d: (s) => `\x1b[2m${s}\x1b[0m`, b: (s) => `\x1b[1m${s}\x1b[0m` }
  : { r: String, y: String, g: String, d: String, b: String };
const sevC = (s) => (s === 'high' ? C.r : s === 'medium' ? C.y : C.d)(s.toUpperCase().padEnd(6));
const titleOf = (x) => ruleInfo(x.rule)?.title || x.rule;
const count = (xs) => { const c = { high: 0, medium: 0, low: 0, info: 0 }; for (const x of xs) c[x.sev]++; return c; };

export function textReport(R, { top = 10 } = {}) {
  const c = count(R.findings), L = [];
  L.push(C.b(`CodeCity ${VERSION}: ${R.dir}`));
  L.push(`${R.stats.files} files, ${R.stats.read} read, ${R.stats.parsed} parsed${R.commits ? `, ${R.commits} commits` : ''}.  ` +
    `Findings: ${C.r(c.high + ' high')}, ${C.y(c.medium + ' medium')}, ${c.low} low${R.stats.traced ? `  (${R.stats.traced} traced source→sink)` : ''}`);
  if (R.stats.suppressed) L.push(C.d(`${R.stats.suppressed} finding${R.stats.suppressed === 1 ? '' : 's'} hidden by codecity-ignore comments or .codecityignore.`));
  if (R.stats.ignoredFiles) L.push(C.d(`${R.stats.ignoredFiles} file${R.stats.ignoredFiles === 1 ? '' : 's'} skipped by .codecityignore.`));
  if (R.arch.cycles.length) L.push(`Import cycles: ${R.arch.cycles.length}.  Modules found: ${R.arch.modules.length}.`);
  if (!R.risk.ok) L.push(C.d(`Bug-risk prediction: off (${R.risk.reason})`));
  const dp = R.stats.deps;
  if (dp.error) L.push(C.y(`Dependency check failed (${dp.error}): ${dp.count} packages not checked.`));
  else if (dp.checked) L.push(`Dependencies: ${dp.count} checked on OSV.dev, ${dp.vulns} known vulnerabilit${dp.vulns === 1 ? 'y' : 'ies'}.`);
  else if (dp.count) L.push(C.d(`${dp.count} dependencies found; add --deps to check them for known vulnerabilities.`));
  L.push('', C.b(`What to fix first (top ${Math.min(top, R.plan.length)} of ${R.plan.length})`));
  if (!R.plan.length) L.push(C.g('  Nothing to do. No issues found.'));
  R.plan.slice(0, top).forEach((p, i) => {
    L.push(`${String(i + 1).padStart(3)}. ${sevC(p.sev)} ${C.b(p.title)}  ${C.d(`[${p.kind}${p.review ? ', needs review' : ''}, effort ${p.effort}]`)}`);
    L.push(`       ${p.file}${p.line ? ':' + p.line : ''}`);
    L.push(`       ${p.why}`);
    L.push(`       → ${p.action}`);
    const fix = p.evidence?.fix;
    if (fix) for (const l of fix.after) L.push(C.g(`         + ${l}`));
  });
  const shown = R.findings.filter((x) => x.sev !== 'info');
  if (shown.length) {
    L.push('', C.b(`All findings (${shown.length})`));
    for (const x of shown.slice(0, 200)) L.push(`  ${sevC(x.sev)} ${x.file}${x.line ? ':' + x.line : ''}  ${titleOf(x)}${x.detail ? C.d(' · ' + x.detail) : ''}`);
    if (shown.length > 200) L.push(C.d(`  … and ${shown.length - 200} more (use --json for all)`));
  }
  const risky = R.files.filter((f) => f.risk != null && f.code).sort((a, b) => b.risk - a.risk).slice(0, 5);
  if (risky.length) {
    L.push('', C.b('Most likely to need a bug fix next'));
    for (const f of risky) L.push(`  ${String(Math.round(f.risk * 100)).padStart(3)}%  ${f.path}${f.hasTest || f.tested ? '' : C.d('  (no test reaches it)')}`);
  }
  return L.join('\n') + '\n';
}

export function jsonReport(R) {
  return JSON.stringify({
    tool: 'CodeCity', version: VERSION, folder: R.dir, stats: R.stats, commits: R.commits, summary: count(R.findings),
    findings: R.findings.map((x) => ({ ...x, title: titleOf(x), fix: suggestFix(x) || undefined })),
    plan: R.plan.map(({ evidence, ...p }) => p),
    risk: R.risk.ok ? R.files.filter((f) => f.risk != null).sort((a, b) => b.risk - a.risk).slice(0, 50).map((f) => ({ path: f.path, risk: +f.risk.toFixed(3), hasTest: !!f.hasTest, fanIn: f.fanIn })) : null,
    riskReason: R.risk.ok ? undefined : R.risk.reason,
    architecture: { cycles: R.arch.cycles, modules: R.arch.modules.map((m) => ({ name: m.name, files: m.files, cohesion: +m.cohesion.toFixed(2) })), misplaced: R.arch.misplaced, moduleClarity: +R.arch.q.toFixed(3), folderClarity: +R.arch.folderQ.toFixed(3) },
  }, null, 2) + '\n';
}

export function mdReport(R, { top = 25 } = {}) {
  const c = count(R.findings), name = R.dir.split(/[\\/]/).pop();
  let md = `# CodeCity report: ${name}\n\n${R.stats.files} files · ${c.high} high · ${c.medium} medium · ${c.low} low${R.commits ? ` · ${R.commits} commits of history` : ''}\n\n`;
  md += planChecklist(R.plan.slice(0, top), name).replace(/^## /, '## ') + '\n';
  const sec = R.findings.filter((x) => x.sev === 'high' || x.sev === 'medium');
  if (sec.length) {
    md += `## High and medium findings\n\n| Severity | Where | What |\n|---|---|---|\n`;
    for (const x of sec.slice(0, 100)) md += `| ${x.sev} | \`${x.file}${x.line ? ':' + x.line : ''}\` | ${titleOf(x)}${x.detail ? ' — ' + x.detail.replace(/\|/g, '\\|') : ''} |\n`;
  }
  return md;
}

/** Findings that fail the build: at or above `level`. In test code only leaked secrets count (fixtures often hold dangerous strings on purpose). */
export const failing = (findings, level) => (level ? findings.filter((x) => SEV[x.sev] >= SEV[level] && (!isTestPath(x.file) || /^(secret-|key-file|env-committed)/.test(x.rule))) : []);

// ------------------------------------------------------------------ main
export async function main(argv) {
  let o; try { o = parseArgs(argv); } catch (e) { process.stderr.write(`codecity: ${e.message}\n`); return 2; }
  if (o.help) { process.stdout.write(HELP); return 0; }
  const log = o.quiet ? () => {} : (m) => process.stderr.write(C.d(m) + '\n');
  let R; try { R = await scan(o.dir, { deps: o.deps, history: o.history, log }); } catch (e) { process.stderr.write(`codecity: ${e.message}\n`); return 2; }
  const out = o.format === 'json' ? jsonReport(R) : o.format === 'sarif' ? JSON.stringify(toSarif(R.findings, { version: VERSION, fixFor: suggestFix }), null, 2) + '\n'
    : o.format === 'md' ? mdReport(R, { top: Math.max(o.top, 25) }) : textReport(R, { top: o.top });
  if (o.out) { writeFileSync(o.out, out); log(`Wrote ${o.out}`); } else process.stdout.write(out);
  const bad = failing(R.findings, o.failOn);
  if (bad.length) { process.stderr.write(`codecity: ${bad.length} finding${bad.length === 1 ? '' : 's'} at ${o.failOn} or above\n`); return 1; }
  return 0;
}

if (resolve(process.argv[1] || '') === resolve(new URL(import.meta.url).pathname)) main(process.argv.slice(2)).then((code) => { process.exitCode = code; });
