// Explainable bug-risk model built from git history.
//
// Features are measured per file, then z-scored WITHIN the repo (so "7 commits" means
// "much busier than the other files here"), which lets one model work across repos.
//
// Two modes:
//   pretrained  - weights learned offline on many public repos (train/train.mjs, model.json),
//                 validated leave-one-repo-out. Applied to any repo with >= MIN_COMMITS commits.
//   repo        - if no model.json is available: fitted on this repo's own history.
// In both modes, when the repo has enough history we ALSO run an honest forward test:
// features from older commits -> did those files get bug fixes in the newest 25%?

export const FIX_RE = /\b(fix(e[sd]|ing)?|bug(s|fix)?|crash(es|ed)?|error|regress(ion)?|hotfix|patch(ed)?|fault|defect|leak|broken|issue #?\d+)\b/i;
export const isFix = (c) => FIX_RE.test(c.msg) && !/^(merge|revert)\b/i.test(c.msg);
export const MIN_COMMITS = 10;            // below this we refuse to predict
export const MIN_EVAL = { commits: 30, fixes: 6 }; // below this we cannot validate on this repo

export const FEATURES = [
  ['churn', 'commits touching the file'],
  ['size', 'file size'],
  ['lines', 'lines added + removed'],
  ['authors', 'different authors'],
  ['minor', 'share of edits by non-main authors'],
  ['partners', 'files it changes together with'],
  ['fixes', 'past bug-fix commits'],
  ['recency', 'how recently it changed'],
];

/** Raw per-file statistics + the evidence behind them. */
export function fileStats(paths, sizes, commits, ref) {
  const st = new Map(paths.map((p) => [p, { churn: 0, lines: 0, authors: new Map(), partners: new Set(), fixes: [], last: 0 }]));
  for (const c of commits) {
    const fx = isFix(c);
    const touched = c.files.filter((f) => st.has(f.path));
    for (const f of touched) {
      const s = st.get(f.path);
      s.churn++; s.lines += f.ch || 0; s.last = Math.max(s.last, c.date);
      s.authors.set(c.author, (s.authors.get(c.author) || 0) + 1);
      if (fx) s.fixes.push(c);
      if (touched.length <= 25) for (const g of touched) if (g.path !== f.path) s.partners.add(g.path);
    }
  }
  const first = Math.min(...commits.map((c) => c.date), ref);
  const span = Math.max(1, ref - first);
  return paths.map((p) => {
    const s = st.get(p), top = Math.max(0, ...s.authors.values());
    return { path: p, churn: s.churn, size: sizes.get(p) || 0, lines: s.lines, authors: s.authors.size,
      minor: s.churn ? 1 - top / s.churn : 0, partners: s.partners.size, fixes: s.fixes, last: s.last,
      recency: s.last ? 1 - (ref - s.last) / span : 0 };
  });
}
export const vector = (s) => [Math.log1p(s.churn), Math.log1p(s.size / 40), Math.log1p(s.lines), s.authors, s.minor, Math.log1p(s.partners), Math.log1p(s.fixes.length), s.recency];

export function labels(paths, commits) {
  const hit = new Set();
  for (const c of commits) if (isFix(c)) for (const f of c.files) hit.add(f.path);
  return paths.map((p) => (hit.has(p) ? 1 : 0));
}

/** z-score each column within this repo. */
export function zscore(X) {
  const d = X[0]?.length || 0, n = X.length || 1, mu = Array(d).fill(0), sd = Array(d).fill(0);
  for (const x of X) x.forEach((v, j) => (mu[j] += v / n));
  for (const x of X) x.forEach((v, j) => (sd[j] += (v - mu[j]) ** 2 / n));
  for (let j = 0; j < d; j++) sd[j] = Math.sqrt(sd[j]) || 1;
  return X.map((x) => x.map((v, j) => (v - mu[j]) / sd[j]));
}

export const sigmoid = (z) => 1 / (1 + Math.exp(-z));

/** L2-regularised, class-balanced logistic regression (batch gradient descent). */
export function trainLR(X, y, { lr = 0.3, epochs = 600, l2 = 0.05 } = {}) {
  const d = X[0].length, w = Array(d).fill(0); let b = 0;
  const pos = y.reduce((a, v) => a + v, 0), neg = y.length - pos;
  const wp = pos ? y.length / (2 * pos) : 1, wn = neg ? y.length / (2 * neg) : 1;
  for (let e = 0; e < epochs; e++) {
    const g = Array(d).fill(0); let gb = 0;
    for (let i = 0; i < X.length; i++) {
      const p = sigmoid(X[i].reduce((s, v, j) => s + v * w[j], b));
      const err = (p - y[i]) * (y[i] ? wp : wn);
      for (let j = 0; j < d; j++) g[j] += err * X[i][j];
      gb += err;
    }
    for (let j = 0; j < d; j++) w[j] -= lr * (g[j] / X.length + l2 * w[j]);
    b -= lr * (gb / X.length);
  }
  return { w, b };
}
export const predict = (m, z) => sigmoid(z.reduce((s, v, j) => s + v * m.w[j], m.b));

/** ROC-AUC via Mann-Whitney U (ties count half). */
export function auc(scores, y) {
  const idx = scores.map((s, i) => [s, y[i]]).sort((a, b) => a[0] - b[0]);
  let sumPos = 0, pos = 0;
  for (let i = 0; i < idx.length;) {
    let j = i; while (j < idx.length && idx[j][0] === idx[i][0]) j++;
    const r = (i + 1 + j) / 2;
    for (let k = i; k < j; k++) if (idx[k][1]) { sumPos += r; pos++; }
    i = j;
  }
  const neg = idx.length - pos;
  return pos && neg ? (sumPos - (pos * (pos + 1)) / 2) / (pos * neg) : NaN;
}
export const precisionAt = (scores, y, k) => {
  const top = scores.map((s, i) => [s, y[i]]).sort((a, b) => b[0] - a[0]).slice(0, k);
  return top.length ? top.reduce((a, t) => a + t[1], 0) / top.length : NaN;
};

/** Split commits into time periods by quantile. */
export function periods(commits) {
  const cs = [...commits].sort((a, b) => a.date - b.date);
  const cut = (q) => cs[Math.floor(cs.length * q)]?.date ?? 0;
  return { cs, c50: cut(0.5), c75: cut(0.75),
    A: cs.filter((c) => c.date < cut(0.5)), B: cs.filter((c) => c.date >= cut(0.5) && c.date < cut(0.75)),
    AB: cs.filter((c) => c.date < cut(0.75)), C: cs.filter((c) => c.date >= cut(0.75)) };
}

/**
 * @param files [{path,size}]  @param commits [{date,author,msg,files:[{path,ch}]}]
 * @param pretrained optional model.json contents {w,b,...}
 */
export function predictRisk(files, commits, pretrained) {
  const paths = files.map((f) => f.path), sizes = new Map(files.map((f) => [f.path, f.size]));
  const P = periods(commits), cs = P.cs, fixCount = cs.filter(isFix).length;
  const out = { fixCount, commits: cs.length, ok: false, reason: '', source: null };

  if (cs.length < MIN_COMMITS) {
    out.reason = `Only ${cs.length} commit${cs.length === 1 ? '' : 's'} of history — too little to predict anything. CodeCity shows only proven issues for this repo.`;
    return out;
  }
  const canEval = cs.length >= MIN_EVAL.commits && fixCount >= MIN_EVAL.fixes;
  let model = pretrained && Array.isArray(pretrained.w) && pretrained.w.length === FEATURES.length ? { w: pretrained.w, b: pretrained.b } : null;
  out.source = model ? 'pretrained' : 'repo';

  if (canEval) {
    const Ste = fileStats(paths, sizes, P.AB, P.c75), Zte = zscore(Ste.map(vector)), yte = labels(paths, P.C);
    if (!model) { // fit on A -> B, test on AB -> C
      const Str = fileStats(paths, sizes, P.A, P.c50), ytr = labels(paths, P.B);
      if (ytr.some(Boolean)) {
        const m = trainLR(zscore(Str.map(vector)), ytr);
        out.eval = evalOn(m, Zte, yte, Ste);
        model = trainLR(Zte, yte); // final: use the most recent labelled window
      }
    } else out.eval = evalOn(model, Zte, yte, Ste);
    if (out.eval) Object.assign(out.eval, { trainCommits: P.A.length, labelCommits: P.B.length, testCommits: P.C.length });
  }
  if (!model) {
    out.reason = `Not enough bug-fix history to learn from (${fixCount} bug-fix commit${fixCount === 1 ? '' : 's'} in ${cs.length}). Add a trained model.json or analyse more history.`;
    return out;
  }
  const S = fileStats(paths, sizes, cs, Date.now()), Z = zscore(S.map(vector));
  out.risk = new Map(); out.stats = new Map(); out.contrib = new Map();
  S.forEach((s, i) => {
    out.risk.set(s.path, predict(model, Z[i]));
    out.stats.set(s.path, s);
    out.contrib.set(s.path, FEATURES.map(([k, label], j) => ({ key: k, label, z: Z[i][j], c: Z[i][j] * model.w[j] })).sort((a, b) => Math.abs(b.c) - Math.abs(a.c)));
  });
  out.weights = FEATURES.map(([k, label], j) => [label, model.w[j]]).sort((a, b) => Math.abs(b[1]) - Math.abs(a[1]));
  out.ok = true;
  return out;
}

function evalOn(m, Z, y, S) {
  const p = Z.map((z) => predict(m, z)), base = S.map((s) => s.churn);
  return { auc: auc(p, y), baseAuc: auc(base, y), p10: precisionAt(p, y, 10), baseP10: precisionAt(base, y, 10),
    prevalence: y.reduce((a, v) => a + v, 0) / (y.length || 1), positives: y.reduce((a, v) => a + v, 0) };
}

/** Plain-English text for one feature of one file. */
export function describe(key, s) {
  const pl = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
  switch (key) {
    case 'churn': return pl(s.churn, 'commit');
    case 'size': return `${(s.size / 1024).toFixed(1)} KB`;
    case 'lines': return `${s.lines.toLocaleString()} lines changed`;
    case 'authors': return pl(s.authors, 'author');
    case 'minor': return `${Math.round(s.minor * 100)}% of edits by non-main authors`;
    case 'partners': return `changes with ${pl(s.partners, 'other file')}`;
    case 'fixes': return pl(s.fixes.length, 'bug-fix commit');
    case 'recency': return s.last ? `last changed ${Math.max(0, Math.round((Date.now() - s.last) / 86400000))} days ago` : 'not changed in analysed history';
  }
}
