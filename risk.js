// Defect prediction from git history, validated on time-split data.
//
// Method (in the spirit of Nagappan & Ball / Moser et al. process-metric models):
//   1. Label bug-fix commits with a keyword heuristic.
//   2. Sort commits by time and cut them into periods A | B | C.
//   3. TRAIN: features measured over A  ->  label = "file is touched by a fix in B".
//   4. TEST : features measured over A+B -> label = "file is touched by a fix in C".
//      (the model never sees C while training, so this is an honest forward test)
//   5. Report ROC-AUC + precision@10 and compare against a churn-only baseline.
//   6. Final risk = model applied to features over the full history.

export const FIX_RE = /\b(fix(e[sd])?|bug(s|fix)?|crash(es)?|error|regress(ion)?|hotfix|patch(ed)?|fault|defect|leak|broken)\b/i;
export const isFix = (c) => FIX_RE.test(c.msg);

export const FEATURES = ['log churn', 'log size', 'log lines changed', 'authors', 'minor-author share', 'co-change degree', 'past fixes', 'recency'];

/** Per-file feature vectors from a slice of commits observed up to time `ref`. */
function features(paths, sizes, commits, ref) {
  const st = new Map(paths.map((p) => [p, { churn: 0, lines: 0, authors: new Map(), partners: new Set(), fixes: 0, last: 0 }]));
  for (const c of commits) {
    const fx = isFix(c);
    const touched = c.files.filter((f) => st.has(f.path));
    for (const f of touched) {
      const s = st.get(f.path);
      s.churn++; s.lines += f.ch; s.last = Math.max(s.last, c.date);
      s.authors.set(c.author, (s.authors.get(c.author) || 0) + 1);
      if (fx) s.fixes++;
      if (touched.length <= 25) for (const g of touched) if (g.path !== f.path) s.partners.add(g.path);
    }
  }
  const span = Math.max(1, ref - Math.min(...commits.map((c) => c.date), ref));
  return paths.map((p) => {
    const s = st.get(p);
    const top = Math.max(0, ...s.authors.values());
    return [
      Math.log1p(s.churn),
      Math.log1p(sizes.get(p) / 40),
      Math.log1p(s.lines),
      s.authors.size,
      s.churn ? 1 - top / s.churn : 0, // share of edits by non-primary authors
      Math.log1p(s.partners.size),
      Math.log1p(s.fixes),
      s.last ? 1 - (ref - s.last) / span : 0, // 1 = changed just now
    ];
  });
}

function labels(paths, commits) {
  const hit = new Set();
  for (const c of commits) if (isFix(c)) for (const f of c.files) hit.add(f.path);
  return paths.map((p) => (hit.has(p) ? 1 : 0));
}

function standardize(X) {
  const d = X[0].length, mu = Array(d).fill(0), sd = Array(d).fill(0);
  for (const x of X) x.forEach((v, j) => (mu[j] += v / X.length));
  for (const x of X) x.forEach((v, j) => (sd[j] += (v - mu[j]) ** 2 / X.length));
  for (let j = 0; j < d; j++) sd[j] = Math.sqrt(sd[j]) || 1;
  return { mu, sd, apply: (x) => x.map((v, j) => (v - mu[j]) / sd[j]) };
}

const sigmoid = (z) => 1 / (1 + Math.exp(-z));

/** L2-regularised logistic regression, class-balanced, batch gradient descent. */
function trainLR(X, y, { lr = 0.3, epochs = 600, l2 = 0.05 } = {}) {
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
  return { w, b, predict: (x) => sigmoid(x.reduce((s, v, j) => s + v * w[j], b)) };
}

/** ROC-AUC via the Mann-Whitney U statistic (ties count half). */
export function auc(scores, y) {
  const idx = scores.map((s, i) => [s, y[i]]).sort((a, b) => a[0] - b[0]);
  let rank = 0, sumPos = 0, pos = 0;
  for (let i = 0; i < idx.length;) {
    let j = i; while (j < idx.length && idx[j][0] === idx[i][0]) j++;
    const r = (i + 1 + j) / 2; // average rank of the tie block
    for (let k = i; k < j; k++) if (idx[k][1]) { sumPos += r; pos++; }
    rank = j; i = j;
  }
  const neg = idx.length - pos;
  return pos && neg ? (sumPos - (pos * (pos + 1)) / 2) / (pos * neg) : NaN;
}

const precisionAt = (scores, y, k) => {
  const top = scores.map((s, i) => [s, y[i]]).sort((a, b) => b[0] - a[0]).slice(0, k);
  return top.length ? top.reduce((a, t) => a + t[1], 0) / top.length : NaN;
};

export function predictRisk(files, commits) {
  const cs = [...commits].sort((a, b) => a.date - b.date);
  const paths = files.map((f) => f.path), sizes = new Map(files.map((f) => [f.path, f.size]));
  const fixCount = cs.filter(isFix).length;
  const out = { fixCount, commits: cs.length, ok: false, reason: '' };

  // Final model always trained on the newest window so we can score every file.
  const cut = (q) => cs[Math.floor(cs.length * q)]?.date ?? 0;
  const A = cs.filter((c) => c.date < cut(0.5)), B = cs.filter((c) => c.date >= cut(0.5) && c.date < cut(0.75));
  const AB = cs.filter((c) => c.date < cut(0.75)), C = cs.filter((c) => c.date >= cut(0.75));

  if (cs.length < 30 || fixCount < 6) {
    out.reason = `Need ≥30 commits and ≥6 bug-fix commits (have ${cs.length} / ${fixCount}). Add a token to analyse more history.`;
    // Fall back to a transparent heuristic so the colour mode still works.
    const X = features(paths, sizes, cs, Date.now());
    const s = X.map((x) => 0.5 * x[0] + 0.3 * x[6] + 0.2 * x[5]);
    const mx = Math.max(1e-9, ...s); out.risk = new Map(paths.map((p, i) => [p, s[i] / mx]));
    return out;
  }

  // --- honest forward evaluation
  const Xtr = features(paths, sizes, A, cut(0.5)), ytr = labels(paths, B);
  const Xte = features(paths, sizes, AB, cut(0.75)), yte = labels(paths, C);
  if (!ytr.some(Boolean) || !yte.some(Boolean)) {
    out.reason = 'Bug fixes are not spread across history enough to split train/test periods.';
  }
  const scTr = standardize(Xtr);
  const m = trainLR(Xtr.map(scTr.apply), ytr);
  const pTe = Xte.map((x) => m.predict(scTr.apply(x)));
  const baseline = Xte.map((x) => x[0]); // churn only
  out.eval = {
    auc: auc(pTe, yte), baseAuc: auc(baseline, yte),
    p10: precisionAt(pTe, yte, 10), baseP10: precisionAt(baseline, yte, 10),
    prevalence: yte.reduce((a, v) => a + v, 0) / yte.length,
    trainCommits: A.length, labelCommits: B.length, testCommits: C.length,
  };

  // --- final model: features over A+B -> fixes in C, applied to all history
  const scF = standardize(Xte);
  const mf = trainLR(Xte.map(scF.apply), yte);
  const Xall = features(paths, sizes, cs, Date.now());
  const raw = Xall.map((x) => mf.predict(scF.apply(x)));
  out.risk = new Map(paths.map((p, i) => [p, raw[i]]));
  out.weights = FEATURES.map((n, j) => [n, mf.w[j]]).sort((a, b) => Math.abs(b[1]) - Math.abs(a[1]));
  out.ok = true;
  return out;
}
