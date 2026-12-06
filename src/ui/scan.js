// Evidence scan: reads files, runs the rule scanner and the Tree-sitter worker, merges findings, recomputes risk.
import { architecture } from '../core/arch.js';
import { isCode, linkMetrics } from '../core/codestats.js';
import { predictRisk } from '../core/risk.js';
import { SEV, checkVulnerabilities, isTestPath, parseManifests, scanPriority } from '../core/scan.js';
import { demoText } from '../data/demo.js';
import { pool } from '../data/github.js';
import { getToken } from '../data/token.js';
import { MANIFEST, mergeFile, pathFindings, parseIgnore, fileIgnored, findingIgnored } from '../core/pipeline.js';
import { emit } from './bus.js';
import { restyle } from './city.js';
import { status } from './dom.js';
import { ctx, VERSION } from './state.js';

export let PRETRAINED = null;
export const pretrainedReady = fetch('model.json').then((r) => (r.ok ? r.json() : null)).then((j) => (PRETRAINED = j && Array.isArray(j.w) ? j : null)).catch(() => null);
export let astWorker = null, astSeq = 0;
export const astCalls = new Map();
/** Parse a file with Tree-sitter in a worker. Resolves to {lang, functions, calls, commentOnly} or null (unsupported language). */
export function astInWorker(path, text) {
  if (!astWorker) {
    astWorker = new Worker(new URL(`../workers/ast.worker.js?v=${VERSION}`, import.meta.url));
    const reset = () => { astWorker?.terminate(); astWorker = null; for (const cb of astCalls.values()) cb(null); astCalls.clear(); };
    astWorker.onmessage = (e) => { const cb = astCalls.get(e.data.id); astCalls.delete(e.data.id); cb?.(e.data.result); if (e.data.fatal) reset(); };
    astWorker.onerror = reset;
  }
  const id = ++astSeq;
  return new Promise((res) => { astCalls.set(id, res); astWorker.postMessage({ id, path, text }); setTimeout(() => { if (astCalls.delete(id)) res(null); }, 15000); });
}
export let scanWorker = null, scanSeq = 0;
export const workerCalls = new Map();
export function scanInWorker(path, text) {
  if (!scanWorker) {
    scanWorker = new Worker(new URL(`../workers/scan.worker.js?v=${VERSION}`, import.meta.url), { type: 'module' });
    scanWorker.onmessage = (e) => { const cb = workerCalls.get(e.data.id); workerCalls.delete(e.data.id); cb?.(e.data); };
  }
  const id = ++scanSeq;
  return new Promise((res) => { workerCalls.set(id, res); scanWorker.postMessage({ id, path, text }); });
}
export const textCache = new Map();
export async function fetchText(path, size) {
  const k = ctx.state.data.name + '@' + ctx.state.data.branch + ':' + path;
  if (textCache.has(k)) return textCache.get(k);
  let text;
  if (ctx.state.data.name.startsWith('demo/')) text = demoText(path);
  else {
    const token = getToken(), enc = path.split('/').map(encodeURIComponent).join('/');
    // Public repos: raw.githubusercontent.com does not count against the API rate limit.
    const r = ctx.state.data.private
      ? await fetch(`https://api.github.com/repos/${ctx.state.data.name}/contents/${enc}?ref=${encodeURIComponent(ctx.state.data.branch)}`, { headers: { Accept: 'application/vnd.github.raw', ...(token ? { Authorization: `Bearer ${token}` } : {}) } })
      : await fetch(`https://raw.githubusercontent.com/${ctx.state.data.name}/${encodeURIComponent(ctx.state.data.branch)}/${enc}`);
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    text = await r.text();
  }
  if (textCache.size > 400) textCache.delete(textCache.keys().next().value);
  textCache.set(k, text);
  return text;
}
export async function startScan() {
  const run = ++ctx.scanRun, data = ctx.state.data;
  // .codecityignore (same format as for the command line): skip paths, or hide some rules there
  let ignore = [];
  const ig = data.files.find((f) => f.path === (data.prefix ? data.prefix.replace(/\/?$/, '/') : '') + '.codecityignore');
  if (ig) { try { ignore = parseIgnore(await fetchText(ig.path, ig.size)); } catch { /* unreadable: scan everything */ } }
  if (run !== ctx.scanRun) return;
  const cands = data.files.map((f) => ({ f, p: scanPriority(f.path, f.size) })).filter((x) => x.p >= 0 && !fileIgnored(ignore, x.f.path)).sort((x, y) => y.p - x.p);
  const limit = data.private && !getToken() ? 0 : 2500;
  const todo = cands.slice(0, limit);
  const sc = ctx.state.scan = { run, total: todo.length, done: false, scanned: 0, failed: 0, skipped: cands.length - todo.length, findings: [], metrics: new Map(), ast: new Map(), commentDropped: 0, traced: 0, suppressed: 0, ignoredFiles: data.files.filter((f) => fileIgnored(ignore, f.path)).length, deps: { status: 'pending' } };
  sc.findings.push(...pathFindings(data.allPaths || data.files.map((x) => x.path)).filter((x) => !findingIgnored(ignore, x))); // path-only and repo-level checks
  updateScanUI();
  const manifests = [];
  let lastUi = 0;
  await pool(todo, 8, async ({ f }) => {
    if (run !== ctx.scanRun) return;
    try {
      const text = await fetchText(f.path, f.size);
      if (run !== ctx.scanRun) return;
      if (MANIFEST.test(f.path)) manifests.push({ path: f.path, text });
      const [res, ast] = await Promise.all([scanInWorker(f.path, text), astInWorker(f.path, text)]);
      if (res.metrics) sc.metrics.set(f.path, res.metrics);
      if (ast) sc.ast.set(f.path, { lang: ast.lang, functions: ast.functions, calls: ast.calls });
      const m = mergeFile(f.path, text, res.findings, ast);
      const kept = m.findings.filter((x) => !findingIgnored(ignore, x));
      sc.commentDropped += m.commentDropped; sc.traced += m.traced; sc.suppressed += m.suppressed + m.findings.length - kept.length;
      sc.findings.push(...kept);
    } catch { sc.failed++; }
    sc.scanned++;
    if (performance.now() - lastUi > 400) { lastUi = performance.now(); applyFindings(); updateScanUI(); }
  });
  if (run !== ctx.scanRun) return;
  buildCallIndex(sc);
  recomputeRisk(sc);
  // dependency vulnerabilities (OSV.dev)
  const deps = parseManifests(manifests);
  sc.deps = { status: deps.length ? 'checking' : 'none', count: deps.length };
  updateScanUI();
  if (deps.length && !data.name.startsWith('demo/')) {
    try { const v = await checkVulnerabilities(deps); sc.findings.push(...v.map((x) => ({ ...x, conf: 'certain' }))); sc.deps = { status: 'ok', count: deps.length, vulns: v.length }; }
    catch (e) { sc.deps = { status: 'error', count: deps.length, error: e.message }; }
  } else if (deps.length) sc.deps = { status: 'demo', count: deps.length };
  if (run !== ctx.scanRun) return;
  sc.done = true;
  applyFindings(); emit('scan:done');
  status(`Scan complete: ${countBy(visibleFindings()).total} proven issue${countBy(visibleFindings()).total === 1 ? '' : 's'} in ${sc.scanned} files`, false, true);
}
/** Name-based call graph across every parsed file: name -> {calls, files}. */
export function buildCallIndex(sc) {
  const idx = new Map();
  for (const [path, a] of sc.ast) for (const [name, n] of Object.entries(a.calls)) {
    const e = idx.get(name) || { calls: 0, files: new Set() }; e.calls += n; e.files.add(path); idx.set(name, e);
  }
  sc.callIndex = idx;
}
/** Re-score bug risk once the code has been read: adds code signals (size in LOC, complexity, fan-in, tests…). */
export function recomputeRisk(sc) {
  const data = ctx.state.data, a = ctx.state.analysis;
  const code = linkMetrics(sc.metrics, data.files.map((f) => f.path));
  sc.code = code;
  const model = predictRisk(data.files, data.commits, PRETRAINED, code);
  model.codeRead = sc.metrics.size; model.codeTotal = [...code.values()].filter((c) => c.code).length;
  a.model = model;
  for (const f of a.files) f.risk = model.ok ? model.risk.get(f.path) ?? null : null;
  const deps = new Map(); for (const [p, c] of code) if (c.deps) deps.set(p, c.deps);
  a.arch = architecture({ paths: data.files.map((f) => f.path), deps, pairs: a.pairs, include: (p) => isCode(p) && !isTestPath(p) });
  restyle(); emit('risk');
  if (ctx.selected >= 0) emit('select', ctx.selected, false);
}
export const dismissKey = () => 'cc:dismiss:' + ctx.state.data.name;
export const dismissed = () => new Set(JSON.parse(localStorage.getItem(dismissKey()) || '[]'));
export const fid = (x) => `${x.rule}|${x.file}|${x.line}|${x.advisory || ''}`;
export function visibleFindings() {
  const d = dismissed();
  return (ctx.state.scan?.findings || []).filter((x) => !d.has(fid(x)));
}
export const countBy = (xs) => { const c = { high: 0, medium: 0, low: 0, info: 0, total: xs.length }; for (const x of xs) c[x.sev]++; return c; };
/** attach per-file issue counts to buildings */
export function applyFindings() {
  const a = ctx.state.analysis, sc = ctx.state.scan; if (!sc) return;
  for (const f of a.files) f.issues = null;
  for (const x of visibleFindings()) {
    const f = a.byPath.get(x.file); if (!f) continue;
    f.issues ||= { high: 0, medium: 0, low: 0, info: 0, list: [], max: null };
    f.issues[x.sev]++; f.issues.list.push(x);
    if (!f.issues.max || SEV[x.sev] > SEV[f.issues.max]) f.issues.max = x.sev;
  }
  // mark scanned files without findings as clean
  if (sc.done) for (const f of a.files) if (!f.issues && scanPriority(f.path, f.size) >= 0) f.issues = { high: 0, medium: 0, low: 0, info: 0, list: [], max: 'none' };
  restyle();
  emit('findings');
}
export function updateScanUI() { emit('scan:progress'); }
