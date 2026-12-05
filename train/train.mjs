// Trains CodeCity's bug-risk model on real public repositories.
//
//   node train/train.mjs [repos.txt] [--commits 1500]
//
// For every repo we use the SAME feature code the browser uses (../risk.js):
//   features from the oldest 75% of commits  ->  label: did the file get a bug-fix commit in the newest 25%?
// Features are z-scored within each repo, so one model can serve any repo.
// Validation is leave-one-repo-out: each repo is scored by a model that never saw it.
// Output: model.json (weights + model card).
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { FEATURES, fileStats, vector, labels, zscore, trainLR, predict, auc, precisionAt, periods, isFix } from '../risk.js';

const here = dirname(fileURLToPath(import.meta.url));
const args = process.argv.slice(2);
const list = args.find((a) => !a.startsWith('--')) || join(here, 'repos.txt');
const maxCommits = +(args[args.indexOf('--commits') + 1] || 0) || 1500;
const work = process.env.CC_WORK || join(here, '.repos');
mkdirSync(work, { recursive: true });

const git = (dir, ...a) => execFileSync('git', ['-C', dir, ...a], { encoding: 'utf8', maxBuffer: 1 << 30 });
const SKIP = /(^|\/)(node_modules|vendor|dist|build|third_party)\/|\.(min\.js|map|lock|png|jpe?g|gif|svg|ico|pdf|zip)$|(^|\/)(package-lock\.json|yarn\.lock)$/i;

function load(repo) {
  const dir = join(work, repo.replace('/', '__') + '.git');
  if (!existsSync(dir)) execFileSync('git', ['clone', '--bare', '-q', `https://github.com/${repo}.git`, dir], { stdio: 'inherit' });
  const files = git(dir, 'ls-tree', '-r', '-l', 'HEAD').split('\n').filter(Boolean).map((l) => {
    const [meta, path] = l.split('\t'); const size = +meta.trim().split(/\s+/)[3] || 0;
    return { path, size };
  }).filter((f) => !SKIP.test(f.path));
  const raw = git(dir, 'log', '--no-merges', '-n', String(maxCommits), '--numstat', '--format=@@%H\x1f%at\x1f%aN\x1f%s');
  const commits = [];
  for (const block of raw.split('@@').slice(1)) {
    const [head, ...rest] = block.split('\n');
    const [sha, at, author, msg] = head.split('\x1f');
    const fs = rest.filter(Boolean).map((l) => { const [a, d, p] = l.split('\t'); return { path: p, ch: (+a || 0) + (+d || 0) }; }).filter((f) => f.path && !f.path.includes('=>'));
    if (fs.length) commits.push({ sha, date: +at * 1000, author, msg, files: fs });
  }
  return { files, commits };
}

const data = [];
for (const repo of readFileSync(list, 'utf8').split('\n').map((s) => s.trim()).filter((s) => s && !s.startsWith('#'))) {
  try {
    const { files, commits } = load(repo);
    const P = periods(commits), paths = files.map((f) => f.path), sizes = new Map(files.map((f) => [f.path, f.size]));
    const S = fileStats(paths, sizes, P.AB, P.c75), y = labels(paths, P.C);
    const pos = y.reduce((a, v) => a + v, 0);
    if (commits.length < 100 || pos < 5 || pos === y.length) { console.log(`skip ${repo}: ${commits.length} commits, ${pos} positives`); continue; }
    data.push({ repo, X: zscore(S.map(vector)), y, churn: S.map((s) => s.churn), commits: commits.length, fixes: commits.filter(isFix).length, files: paths.length });
    console.log(`ok   ${repo}: ${commits.length} commits, ${paths.length} files, ${pos} files fixed in test window`);
  } catch (e) { console.log(`fail ${repo}: ${e.message.split('\n')[0]}`); }
}
if (data.length < 3) { console.error('Need at least 3 usable repos.'); process.exit(1); }

const r3 = (v) => Math.round(v * 1000) / 1000;
const perRepo = data.map((held) => {
  const rest = data.filter((d) => d !== held);
  const m = trainLR(rest.flatMap((d) => d.X), rest.flatMap((d) => d.y));
  const p = held.X.map((z) => predict(m, z));
  return { repo: held.repo, commits: held.commits, files: held.files, auc: r3(auc(p, held.y)), baseAuc: r3(auc(held.churn, held.y)),
    p10: r3(precisionAt(p, held.y, 10)), baseP10: r3(precisionAt(held.churn, held.y, 10)) };
});
const mean = (k) => r3(perRepo.reduce((a, r) => a + r[k], 0) / perRepo.length);
const final = trainLR(data.flatMap((d) => d.X), data.flatMap((d) => d.y));
const model = {
  version: 1, date: new Date().toISOString().slice(0, 10), features: FEATURES.map(([k]) => k),
  w: final.w.map(r3), b: r3(final.b),
  repos: data.length, commits: data.reduce((a, d) => a + d.commits, 0), files: data.reduce((a, d) => a + d.files, 0),
  loro: { auc: mean('auc'), baseAuc: mean('baseAuc'), p10: mean('p10'), baseP10: mean('baseP10'),
    beatsBaseline: perRepo.filter((r) => r.auc > r.baseAuc).length, perRepo },
  method: 'Logistic regression (L2, class-balanced) on 8 git-history features, z-scored per repo. Label: file touched by a bug-fix commit in the newest 25% of history; features from the older 75%. Validated leave-one-repo-out.',
};
writeFileSync(join(here, '..', 'model.json'), JSON.stringify(model, null, 1) + '\n');
console.log(`\nLeave-one-repo-out over ${data.length} repos: AUC ${model.loro.auc} (churn-only baseline ${model.loro.baseAuc}), precision@10 ${model.loro.p10} (baseline ${model.loro.baseP10}); beats baseline on ${model.loro.beatsBaseline}/${data.length}`);
console.log('weights:', FEATURES.map(([k], j) => `${k} ${model.w[j]}`).join(', '));
