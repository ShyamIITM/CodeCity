// Trains CodeCity's bug-risk model on real public repositories.
//
//   node train/train.mjs [repos.txt]
//   env: CC_WORK=<clone dir>  CC_FEATURES=churn,size,...  (default: the selected set below)
//
// Training mirrors how the app is used. The app sees a window of recent commits and must
// say which files will need a bug fix NEXT. So from each repo we cut several snapshots:
//     window of W commits (W = 300 with a token, 100 ~ anonymous)  ->  label: file touched by a
//     bug-fix commit in the following 100 commits (the "future" the model never sees).
// Features come from ../risk.js (the exact code the browser runs) and are z-scored per snapshot.
// Validation: grouped 10-fold by repository — every repo is scored by a model that never saw it.
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { FEATURE_DEFS, fileStats, vector, zscore, predict, auc, precisionAt, isFix } from '../risk.js';

const here = dirname(fileURLToPath(import.meta.url));
const list = process.argv[2] || join(here, 'repos.txt');
const work = process.env.CC_WORK || join(here, '.repos');
const NAMES = (process.env.CC_FEATURES || 'SELECTED').split(',');
const H = 100, WINDOWS = [300, 100], STEP = 200, MAXSNAP = 6, DEPTH = 1600, MAXFILES = 6000;
mkdirSync(work, { recursive: true });

const git = (d, ...a) => execFileSync('git', ['-C', d, ...a], { encoding: 'utf8', maxBuffer: 1 << 30 });
const SKIP = /(^|\/)(node_modules|vendor|dist|build|third_party)\/|\.(min\.js|map|lock|png|jpe?g|gif|svg|ico|pdf|zip|woff2?|ttf)$|(^|\/)(package-lock\.json|yarn\.lock)$/i;

function snapshots(repo) {
  const dir = join(work, repo.replace('/', '__') + '.git');
  if (!existsSync(dir)) execFileSync('git', ['clone', '--bare', '-q', '--depth', String(DEPTH), `https://github.com/${repo}.git`, dir], { stdio: 'inherit' });
  const raw = git(dir, 'log', '--no-merges', '-n', String(DEPTH), '--numstat', '--format=@@%H\x1f%at\x1f%aN\x1f%s');
  const cs = []; // newest first
  for (const block of raw.split('@@').slice(1)) {
    const [head, ...rest] = block.split('\n'); const [sha, at, author, msg] = head.split('\x1f');
    const files = rest.filter(Boolean).map((l) => { const [a, d, p] = l.split('\t'); return { path: p, ch: (+a || 0) + (+d || 0) }; }).filter((f) => f.path && !f.path.includes('=>') && !SKIP.test(f.path));
    if (files.length) cs.push({ sha, date: +at * 1000, author, msg, files });
  }
  const out = { 300: [], 100: [] };
  for (const W of WINDOWS) for (let o = 0; o + H + W <= cs.length && out[W].length < MAXSNAP; o += STEP) {
    const future = cs.slice(o, o + H), win = cs.slice(o + H, o + H + W);
    let tree; try { tree = git(dir, 'ls-tree', '-r', '-l', win[0].sha); } catch { break; } // shallow edge
    const files = tree.split('\n').filter(Boolean).map((l) => { const [m, p] = l.split('\t'); return [p, +m.trim().split(/\s+/)[3] || 0]; }).filter(([p]) => !SKIP.test(p));
    if (files.length < 15 || files.length > MAXFILES) continue;
    const fixed = new Set(); for (const c of future) if (isFix(c)) for (const f of c.files) fixed.add(f.path);
    const y = files.map(([p]) => (fixed.has(p) ? 1 : 0)), pos = y.reduce((a, b) => a + b, 0);
    if (pos < 3 || pos > files.length * 0.6) continue;
    const S = fileStats(files.map(([p]) => p), new Map(files), win, win[0].date);
    out[W].push({ S, y });
  }
  return { repo, commits: cs.length, ...out };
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
const design = (snaps, names, sample) => { const X = [], y = []; for (const s of snaps) zscore(s.S.map((st) => vector(st, names))).forEach((x, i) => { if (!sample || s.y[i] || rnd() < 0.15) { X.push(x); y.push(s.y[i]); } }); return { X, y }; };

export function run(data, names) {
  const K = 10, res = [];
  for (let k = 0; k < K; k++) {
    const test = data.filter((_, i) => i % K === k), tr = data.filter((_, i) => i % K !== k);
    const { X, y } = design(tr.flatMap((d) => [...d[300], ...d[100]]), names, true);
    const m = trainLR(X, y);
    for (const d of test) {
      const r = { repo: d.repo, commits: d.commits };
      for (const W of WINDOWS) {
        const a = [], b = [], p = [], bp = [];
        for (const s of d[W]) {
          const Z = zscore(s.S.map((st) => vector(st, names))), sc = Z.map((z) => predict(m, z)), base = s.S.map((st) => st.churn + st.lines / 1e6);
          a.push(auc(sc, s.y)); b.push(auc(base, s.y)); p.push(precisionAt(sc, s.y, 10)); bp.push(precisionAt(base, s.y, 10));
        }
        const mean = (v) => (v.length ? v.reduce((x, z) => x + z, 0) / v.length : NaN);
        r['w' + W] = { auc: mean(a), base: mean(b), p10: mean(p), bp10: mean(bp), snaps: d[W].length };
      }
      res.push(r);
    }
  }
  const summary = (W) => { const rs = res.filter((r) => r['w' + W].snaps), M = (k) => rs.reduce((x, r) => x + r['w' + W][k], 0) / rs.length;
    return { repos: rs.length, auc: M('auc'), baseAuc: M('base'), p10: M('p10'), baseP10: M('bp10'), beatsBaseline: rs.filter((r) => r['w' + W].auc > r['w' + W].base).length }; };
  return { res, w300: summary(300), w100: summary(100) };
}

const isMain = process.argv[1] === fileURLToPath(import.meta.url);
if (isMain) {
  const SELECTED = JSON.parse(readFileSync(join(here, 'features.json'), 'utf8'));
  const names = NAMES[0] === 'SELECTED' ? SELECTED : NAMES;
  const data = [];
  for (const repo of readFileSync(list, 'utf8').split('\n').map((s) => s.trim()).filter((s) => s && !s.startsWith('#'))) {
    try { const d = snapshots(repo); if (d[300].length || d[100].length) data.push(d); console.log(`${repo}: ${d.commits} commits, ${d[300].length}+${d[100].length} snapshots`); }
    catch (e) { console.log(`fail ${repo}: ${e.message.split('\n')[0]}`); }
  }
  const { res, w300, w100 } = run(data, names);
  const r3 = (v) => Math.round(v * 1000) / 1000, R = (o) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, typeof v === 'number' && !Number.isInteger(v) ? r3(v) : v]));
  const { X, y } = design(data.flatMap((d) => [...d[300], ...d[100]]), names, true);
  const final = trainLR(X, y);
  const model = {
    version: 2, date: new Date().toISOString().slice(0, 10), features: names, w: final.w.map(r3), b: r3(final.b),
    repos: data.length, snapshots: data.reduce((a, d) => a + d[300].length + d[100].length, 0),
    files: data.reduce((a, d) => a + [...d[300], ...d[100]].reduce((b, s) => b + s.y.length, 0), 0),
    commits: data.reduce((a, d) => a + d.commits, 0),
    loro: { ...R(w300), w100: R(w100), perRepo: res.map((r) => { const x = r.w300.snaps ? r.w300 : r.w100; return { repo: r.repo, auc: r3(x.auc), baseAuc: r3(x.base) }; }).filter((r) => !isNaN(r.auc)) },
    method: `Logistic regression (L2, class-balanced) on ${names.length} git-history signals, z-scored per snapshot. Each snapshot: the last 300 (or 100) commits -> which files got a bug-fix commit in the NEXT 100 commits. Validated with grouped 10-fold cross-validation by repository (each repo scored by a model that never saw it).`,
  };
  writeFileSync(join(here, '..', 'model.json'), JSON.stringify(model, null, 1) + '\n');
  console.log(`\n${data.length} repos, ${model.snapshots} snapshots, ${model.files.toLocaleString()} file-snapshots`);
  console.log(`300-commit window: AUC ${r3(w300.auc)} vs churn baseline ${r3(w300.baseAuc)}; top-10 hit rate ${r3(w300.p10)} vs ${r3(w300.baseP10)}; beats baseline on ${w300.beatsBaseline}/${w300.repos}`);
  console.log(`100-commit window: AUC ${r3(w100.auc)} vs ${r3(w100.baseAuc)}; beats baseline on ${w100.beatsBaseline}/${w100.repos}`);
}
