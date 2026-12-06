// Trains CodeCity's bug-risk model on real public repositories.
//
//   node train/train.mjs [repos.txt]          train + write model.json
//   env: CC_WORK=<clone dir>  GITHUB_TOKEN=<token, enables confirmed-bug labels>
//
// Training mirrors how the app is used: the app sees a window of recent commits and must say
// which files will need a bug fix NEXT. From each repo we cut several snapshots:
//     window of W commits (W = 300 with a token, 100 ~ anonymous)  ->  label: file touched by a
//     bug-fix commit in the following 100 commits (a future the model never sees).
// Signals come from ../risk.js and ../codestats.js — the exact code the browser runs.
// Labels: "clean" keyword fixes (risk.js isFix: no typo/lint/docs-only commits), plus — when the
// repo uses GitHub bug labels — commits that reference a bug-labelled issue/PR ("confirmed").
// Validation: grouped 10-fold by repository — every repo is scored by a model that never saw it.
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { FEATURE_DEFS, fileStats, vector, zscore, predict, auc, precisionAt, isFix, isKeywordFix } from '../src/core/risk.js';
import { fileMetrics, linkMetrics } from '../src/core/codestats.js';
import { scanFile } from '../src/core/scan.js';
import { bugNumbers, isConfirmedFix } from './issues.mjs';

const here = dirname(fileURLToPath(import.meta.url));
export const WORK = process.env.CC_WORK || join(here, '.repos');
const H = 100, WINDOWS = [300, 100], STEP = 200, MAXSNAP = 6, DEPTH = 1600, MAXFILES = 6000;
const CODE_KEYS = new Set(['loc', 'branches', 'perFunc', 'longest', 'commentRatio', 'fanOut', 'issues']);
const SKIP = /(^|\/)(node_modules|vendor|dist|build|third_party)\/|\.(min\.js|map|lock|png|jpe?g|gif|svg|ico|pdf|zip|woff2?|ttf)$|(^|\/)(package-lock\.json|yarn\.lock)$/i;
const git = (d, ...a) => execFileSync('git', ['-C', d, ...a], { encoding: 'utf8', maxBuffer: 1 << 30 });

/** Read many blobs at once: returns Map path -> text. */
function readBlobs(dir, sha, paths) {
  if (!paths.length) return new Map();
  const buf = execFileSync('git', ['-C', dir, 'cat-file', '--batch'], { input: paths.map((p) => `${sha}:${p}`).join('\n') + '\n', maxBuffer: 2 ** 31 });
  const out = new Map(); let pos = 0;
  for (const p of paths) {
    const nl = buf.indexOf(10, pos), head = buf.toString('utf8', pos, nl); pos = nl + 1;
    const m = head.match(/^\S+ blob (\d+)$/); if (!m) continue;
    const n = +m[1], body = buf.subarray(pos, pos + n); pos += n + 1;
    if (!body.includes(0)) out.set(p, body.toString('utf8'));
  }
  return out;
}

/** Extract (and cache) one repo: commits + snapshots with code metrics. */
export function extract(repo) {
  const dir = join(WORK, repo.replace('/', '__') + '.git'), cacheF = dir + '.v3.json';
  if (existsSync(cacheF)) return JSON.parse(readFileSync(cacheF, 'utf8'));
  if (!existsSync(dir)) execFileSync('git', ['clone', '--bare', '-q', '--depth', String(DEPTH), `https://github.com/${repo}.git`, dir], { stdio: 'inherit' });
  const raw = git(dir, 'log', '--no-merges', '-n', String(DEPTH), '--numstat', '--format=@@%H\x1f%at\x1f%aN\x1f%s');
  const cs = []; // newest first
  for (const block of raw.split('@@').slice(1)) {
    const [head, ...rest] = block.split('\n'); const [sha, at, author, msg] = head.split('\x1f');
    const files = rest.filter(Boolean).map((l) => { const [a, d, p] = l.split('\t'); return { path: p, ch: (+a || 0) + (+d || 0) }; }).filter((f) => f.path && !f.path.includes('=>') && !SKIP.test(f.path));
    if (files.length) cs.push({ sha, date: +at * 1000, author, msg, files });
  }
  const snaps = [];
  for (let o = 0; o + H + Math.min(...WINDOWS) <= cs.length && snaps.length < MAXSNAP; o += STEP) {
    const sha = cs[o + H].sha;
    let tree; try { tree = git(dir, 'ls-tree', '-r', '-l', sha); } catch { break; }
    const files = tree.split('\n').filter(Boolean).map((l) => { const [m, p] = l.split('\t'); return [p, +m.trim().split(/\s+/)[3] || 0]; }).filter(([p]) => !SKIP.test(p));
    if (files.length < 15 || files.length > MAXFILES) continue;
    const metrics = new Map(), texts = readBlobs(dir, sha, files.filter(([p, s]) => s < 300000).map(([p]) => p));
    for (const [p, t] of texts) { const m = fileMetrics(p, t, scanFile({ path: p, text: t })); if (m) metrics.set(p, m); }
    const linked = linkMetrics(metrics, files.map(([p]) => p));
    const code = {}; for (const [p, m] of linked) { const { imports, ...rest } = m; code[p] = rest; }
    snaps.push({ o, sha, files, code });
  }
  const out = { repo, commits: cs, snaps };
  writeFileSync(cacheF, JSON.stringify(out));
  return out;
}

/** Build snapshot datasets (stats + all label variants) for one repo. */
export function datasets(ex, bugSet) {
  const cs = ex.commits, res = { repo: ex.repo, commits: cs.length, confirmed: !!bugSet, 300: [], 100: [] };
  for (const sn of ex.snaps) {
    const future = cs.slice(sn.o, sn.o + H);
    const lab = (fn) => { const s = new Set(); for (const c of future) if (fn(c)) for (const f of c.files) s.add(f.path); return sn.files.map(([p]) => (s.has(p) ? 1 : 0)); };
    const y = { kw: lab(isKeywordFix), clean: lab(isFix), conf: bugSet ? lab((c) => isConfirmedFix(c, bugSet)) : null };
    y.train = y.conf ? y.clean.map((v, i) => v | y.conf[i]) : y.clean;
    const code = new Map(Object.entries(sn.code));
    for (const W of WINDOWS) {
      const win = cs.slice(sn.o + H, sn.o + H + W); if (win.length < W) continue;
      const S = fileStats(sn.files.map(([p]) => p), new Map(sn.files), win, win[0].date, code);
      res[W].push({ S, y });
    }
  }
  return res;
}

function trainLR(X, y, { epochs = 300, lr = 0.5, l2 = 0.05 } = {}) { // full-batch GD with momentum, class-balanced
  const n = X.length, d = X[0].length, F = new Float64Array(n * d); X.forEach((x, i) => x.forEach((v, j) => (F[i * d + j] = v)));
  const pos = y.reduce((a, v) => a + v, 0), wp = n / (2 * pos), wn = n / (2 * (n - pos));
  const w = new Float64Array(d), m = new Float64Array(d + 1); let b = 0;
  for (let e = 0; e < epochs; e++) {
    const g = new Float64Array(d); let gb = 0;
    for (let i = 0; i < n; i++) { let z = b; const o = i * d; for (let j = 0; j < d; j++) z += F[o + j] * w[j];
      const err = (1 / (1 + Math.exp(-z)) - y[i]) * (y[i] ? wp : wn); for (let j = 0; j < d; j++) g[j] += err * F[o + j]; gb += err; }
    for (let j = 0; j < d; j++) { m[j] = 0.9 * m[j] + g[j] / n + l2 * w[j]; w[j] -= lr * m[j]; }
    m[d] = 0.9 * m[d] + gb / n; b -= lr * m[d];
  }
  return { w: [...w], b };
}
let seed = 7; const rnd = () => ((seed = (seed * 1664525 + 1013904223) >>> 0) / 4294967296);

/** Training rows: code hidden for 20% of files (the app may not read every file), negatives subsampled. */
function design(snaps, names, target) {
  const hide = names.map((k) => CODE_KEYS.has(k)), X = [], y = [];
  for (const s of snaps) {
    const lab = s.y[target]; if (!lab) continue;
    const raw = s.S.map((st) => { const v = vector(st, names); if (rnd() < 0.2) hide.forEach((h, j) => h && (v[j] = NaN)); return v; });
    zscore(raw).forEach((x, i) => { if (lab[i] || rnd() < 0.15) { X.push(x); y.push(lab[i]); } });
  }
  return { X, y };
}
const mean = (v) => (v.length ? v.reduce((x, z) => x + z, 0) / v.length : NaN);

/** Grouped 10-fold CV. Scores each held-out repo against each gold label set. */
export function crossValidate(data, names, { target = 'train', golds = ['clean', 'conf', 'kw'] } = {}) {
  const K = 10, res = [];
  for (let k = 0; k < K; k++) {
    const test = data.filter((_, i) => i % K === k), tr = data.filter((_, i) => i % K !== k);
    const { X, y } = design(tr.flatMap((d) => [...d[300], ...d[100]]), names, target);
    const m = trainLR(X, y);
    for (const d of test) {
      const r = { repo: d.repo, commits: d.commits };
      for (const W of WINDOWS) for (const g of golds) {
        const a = [], b = [], p = [], bp = [];
        for (const s of d[W]) {
          const lab = s.y[g]; if (!lab) continue;
          const pos = lab.reduce((x, v) => x + v, 0); if (pos < 3 || pos > lab.length * 0.6) continue;
          const sc = zscore(s.S.map((st) => vector(st, names))).map((z) => predict(m, z)), base = s.S.map((st) => st.churn + st.lines / 1e6);
          a.push(auc(sc, lab)); b.push(auc(base, lab)); p.push(precisionAt(sc, lab, 10)); bp.push(precisionAt(base, lab, 10));
        }
        if (a.length) r[`${g}${W}`] = { auc: mean(a), base: mean(b), p10: mean(p), bp10: mean(bp), snaps: a.length };
      }
      res.push(r);
    }
  }
  const summary = (key) => { const rs = res.filter((r) => r[key]), M = (k) => mean(rs.map((r) => r[key][k]));
    return rs.length ? { repos: rs.length, auc: M('auc'), baseAuc: M('base'), p10: M('p10'), baseP10: M('bp10'), beatsBaseline: rs.filter((r) => r[key].auc > r[key].base).length } : null; };
  const out = { res };
  for (const W of WINDOWS) for (const g of golds) out[`${g}${W}`] = summary(`${g}${W}`);
  return out;
}

export async function loadAll(list) {
  const data = [];
  for (const repo of readFileSync(list, 'utf8').split('\n').map((s) => s.trim()).filter((s) => s && !s.startsWith('#'))) {
    try {
      const t = Date.now(), ex = extract(repo), bugs = await bugNumbers(repo, join(here, 'issues-cache.json'));
      const d = datasets(ex, bugs);
      if (d[300].length || d[100].length) data.push(d);
      console.log(`${repo}: ${d.commits} commits, ${d[300].length}+${d[100].length} snapshots${bugs ? `, ${bugs.size} bug-labelled issues` : ''} (${((Date.now() - t) / 1000).toFixed(0)}s)`);
    } catch (e) { console.log(`fail ${repo}: ${e.message.split('\n')[0]}`); }
  }
  return data;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const list = process.argv[2] || join(here, 'repos.txt');
  const names = JSON.parse(readFileSync(join(here, 'features.json'), 'utf8'));
  const data = await loadAll(list);
  const cv = crossValidate(data, names);
  const r3 = (v) => (typeof v === 'number' && !Number.isInteger(v) ? Math.round(v * 1000) / 1000 : v);
  const R = (o) => (o ? Object.fromEntries(Object.entries(o).map(([k, v]) => [k, r3(v)])) : null);
  const { X, y } = design(data.flatMap((d) => [...d[300], ...d[100]]), names, 'train');
  const final = trainLR(X, y);
  const main = cv.clean300;
  const model = {
    version: 3, date: new Date().toISOString().slice(0, 10), features: names, w: final.w.map(r3), b: r3(final.b),
    repos: data.length, snapshots: data.reduce((a, d) => a + d[300].length + d[100].length, 0),
    files: data.reduce((a, d) => a + d[300].reduce((b, s) => b + s.y.clean.length, 0), 0),
    commits: data.reduce((a, d) => a + d.commits, 0),
    labels: { confirmedRepos: data.filter((d) => d.confirmed).length, rule: 'Bug-fix commit = message says fix/bug/crash/… and is not cosmetic (typo, lint, format, docs-only, tests-only); plus commits referencing a GitHub issue/PR labelled as a bug.' },
    eval: Object.fromEntries(Object.entries(cv).filter(([k]) => k !== 'res').map(([k, v]) => [k, R(v)])),
    loro: { ...R(main), perRepo: cv.res.map((r) => { const x = r.clean300 || r.clean100; return x && { repo: r.repo, auc: r3(x.auc), baseAuc: r3(x.base) }; }).filter(Boolean) },
    method: `Logistic regression (L2, class-balanced) on ${names.length} signals from git history and the code itself, z-scored per snapshot. Each snapshot: the last 300 (or 100) commits -> which files got a bug-fix commit in the NEXT 100 commits. Grouped 10-fold cross-validation by repository: each repo is scored by a model that never saw it.`,
  };
  writeFileSync(join(here, '..', 'model.json'), JSON.stringify(model, null, 1) + '\n');
  console.log(`\n${data.length} repos (${model.labels.confirmedRepos} with confirmed bug labels), ${model.snapshots} snapshots`);
  for (const [k, v] of Object.entries(model.eval)) if (v) console.log(`${k.padEnd(9)} AUC ${v.auc} vs churn ${v.baseAuc} | top-10 ${v.p10} vs ${v.baseP10} | beats baseline ${v.beatsBaseline}/${v.repos}`);
}
