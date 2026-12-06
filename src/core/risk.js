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
/** v1: keyword only (kept for comparison). */
export const isKeywordFix = (c) => FIX_RE.test(c.msg) && !/^(merge|revert)\b/i.test(c.msg);
// "fix typo", "fix lint", "bump deps" ... are not bugs, unless the message also names a real failure.
const ALWAYS_COSMETIC = /\b(typos?|spelling|grammar|lint(ing|er)?|eslint|flake8|clippy|prettier|gofmt|black formatting|whitespace|indent(ation)?)\b/i;
const COSMETIC = /^(docs?|ci|chore|build|style)(\(.*?\))?!?:|\b(code ?style|docs?|documentation|readme|comments?|changelog|bump(ed)?|deps|dependenc(y|ies))\b/i;
const SERIOUS = /\b(crash(es|ed)?|errors?|exceptions?|regression|leak|null|nil|undefined|panic|segfault|deadlock|race|overflow|incorrect|wrong)\b/i;
/** v2: keyword fix that is not cosmetic and touches at least one real source file. */
export const isFix = (c) => isKeywordFix(c) && !ALWAYS_COSMETIC.test(c.msg) && !(COSMETIC.test(c.msg) && !SERIOUS.test(c.msg))
  && !(c.files?.length && c.files.every((f) => NONCODE(f.path)));
const NONCODE = (p) => TEST_RE.test(p) || DOC_RE.test(p) || CFG_RE.test(p);
export const MIN_COMMITS = 10;            // below this we refuse to predict
export const MIN_EVAL = { commits: 30, fixes: 6 }; // below this we cannot validate on this repo

const TEST_RE = /(^|\/)(tests?|__tests__|spec|specs)\/|[._-](test|spec)\.[a-z]+$|_test\.(go|py)$|(^|\/)test_[^/]*$/i;
const DOC_RE = /\.(md|rst|txt|adoc)$|(^|\/)(docs?|documentation)\//i;
const CFG_RE = /\.(json|ya?ml|toml|ini|cfg|xml|gradle|lock)$|(^|\/)(\.github\/|Dockerfile|Makefile)/i;
const L = Math.log1p;

/** Every signal the model may use: [key, label, value(stats)]. model.json names the subset it was trained on. */
export const FEATURE_DEFS = {
  churn: ['commits touching the file', (s) => L(s.churn)],
  size: ['file size', (s) => L(s.size / 40)],
  lines: ['lines added + removed', (s) => L(s.lines)],
  authors: ['different authors', (s) => s.authors],
  minor: ['share of edits by non-main authors', (s) => s.minor],
  partners: ['files it changes together with', (s) => L(s.partners)],
  fixes: ['past bug-fix commits', (s) => L(s.fixes.length)],
  recency: ['how recently it changed', (s) => s.recency],
  rchurn: ['commits in the latest quarter of history', (s) => L(s.rchurn)],
  rfix: ['bug fixes in the latest quarter of history', (s) => L(s.rfix)],
  age: ['how long it has existed in the history', (s) => s.age],
  pfix: ['bug fixes in files it changes together with', (s) => L(s.pfix)],
  test: ['is a test file', (s) => s.test],
  doc: ['is documentation', (s) => s.doc],
  cfg: ['is a config file', (s) => s.cfg],
  depth: ['folder depth', (s) => s.depth],
  avgch: ['lines changed per commit', (s) => L(s.churn ? s.lines / s.churn : 0)],
  fixratio: ['share of its commits that were bug fixes', (s) => (s.churn ? s.fixes.length / s.churn : 0)],
  bigc: ['commits that touched >10 files at once', (s) => L(s.bigc)],
  touched: ['changed at all in analysed history', (s) => (s.churn ? 1 : 0)],
  lauthors: ['different authors (log)', (s) => L(s.authors)],
  // code signals (NaN = file not read -> treated as the repo average)
  loc: ['lines of code', (s) => (s.code?.known ? L(s.code.loc) : NaN)],
  branches: ['decision points (if/for/while/…)', (s) => (s.code?.known ? L(s.code.branches) : NaN)],
  perFunc: ['complexity per function', (s) => (s.code?.known ? L(s.code.perFunc) : NaN)],
  longest: ['longest indented block', (s) => (s.code?.known ? L(s.code.longest) : NaN)],
  commentRatio: ['share of comment lines', (s) => (s.code?.known ? s.code.commentRatio : NaN)],
  fanOut: ['files it imports', (s) => (s.code?.known ? L(s.code.fanOut || 0) : NaN)],
  issues: ['proven issues in it', (s) => (s.code?.known ? L(s.code.issues) : NaN)],
  fanIn: ['files that import it', (s) => L(s.code?.fanIn || 0)],
  hasTest: ['has a matching test file', (s) => s.code?.hasTest || 0],
  isCode: ['is source code', (s) => (s.code?.code ? 1 : 0)],
};
export const BASE_FEATURES = ['churn', 'size', 'lines', 'authors', 'minor', 'partners', 'fixes', 'recency'];
export const featureList = (names) => names.map((k) => [k, FEATURE_DEFS[k][0]]);
export const FEATURES = featureList(BASE_FEATURES);

/** Raw per-file statistics + the evidence behind them. `ref` = time of the newest commit considered. */
export function fileStats(paths, sizes, commits, ref, code = null) {
  const cs = [...commits].sort((a, b) => a.date - b.date);
  const st = new Map(paths.map((p) => [p, { churn: 0, lines: 0, authors: new Map(), partners: new Set(), fixes: [], last: 0, first: 0, rchurn: 0, rfix: 0, bigc: 0 }]));
  const rcut = cs.length ? cs[Math.floor(cs.length * 0.75)].date : 0, fixedIn = new Map();
  for (const c of cs) {
    const fx = isFix(c);
    const touched = c.files.filter((f) => st.has(f.path));
    for (const f of touched) {
      const s = st.get(f.path);
      s.churn++; s.lines += f.ch || 0; s.last = Math.max(s.last, c.date); if (!s.first) s.first = c.date;
      s.authors.set(c.author, (s.authors.get(c.author) || 0) + 1);
      if (fx) { s.fixes.push(c); fixedIn.set(f.path, (fixedIn.get(f.path) || 0) + 1); }
      if (c.date >= rcut) { s.rchurn++; if (fx) s.rfix++; }
      if (touched.length > 10) s.bigc++;
      if (touched.length <= 25) for (const g of touched) if (g.path !== f.path) s.partners.add(g.path);
    }
  }
  const first = cs.length ? Math.min(cs[0].date, ref) : ref, span = Math.max(1, ref - first);
  return paths.map((p) => {
    const s = st.get(p), top = Math.max(0, ...s.authors.values());
    let pfix = 0; for (const q of s.partners) pfix += fixedIn.get(q) || 0;
    return { path: p, churn: s.churn, size: sizes.get(p) || 0, lines: s.lines, authors: s.authors.size,
      minor: s.churn ? 1 - top / s.churn : 0, partners: s.partners.size, fixes: s.fixes, last: s.last,
      recency: s.last ? 1 - (ref - s.last) / span : 0, age: s.first ? (ref - s.first) / span : 0,
      rchurn: s.rchurn, rfix: s.rfix, bigc: s.bigc, pfix, test: TEST_RE.test(p) ? 1 : 0, doc: DOC_RE.test(p) ? 1 : 0,
      cfg: CFG_RE.test(p) ? 1 : 0, depth: p.split('/').length, code: code?.get(p) || null };
  });
}
export const vector = (s, names = BASE_FEATURES) => names.map((k) => FEATURE_DEFS[k][1](s));

export function labels(paths, commits) {
  const hit = new Set();
  for (const c of commits) if (isFix(c)) for (const f of c.files) hit.add(f.path);
  return paths.map((p) => (hit.has(p) ? 1 : 0));
}

/** z-score each column within this repo. */
export function zscore(X) {
  const d = X[0]?.length || 0, mu = Array(d).fill(0), sd = Array(d).fill(0), cnt = Array(d).fill(0);
  for (const x of X) x.forEach((v, j) => { if (!Number.isNaN(v)) { mu[j] += v; cnt[j]++; } });
  for (let j = 0; j < d; j++) mu[j] /= cnt[j] || 1;
  for (const x of X) x.forEach((v, j) => { if (!Number.isNaN(v)) sd[j] += (v - mu[j]) ** 2; });
  for (let j = 0; j < d; j++) sd[j] = Math.sqrt(sd[j] / (cnt[j] || 1)) || 1;
  return X.map((x) => x.map((v, j) => (Number.isNaN(v) ? 0 : (v - mu[j]) / sd[j])));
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
export function predictRisk(files, commits, pretrained, code = null) {
  const paths = files.map((f) => f.path), sizes = new Map(files.map((f) => [f.path, f.size]));
  const P = periods(commits), cs = P.cs, fixCount = cs.filter(isFix).length;
  const out = { fixCount, commits: cs.length, ok: false, reason: '', source: null };

  if (cs.length < MIN_COMMITS) {
    out.reason = `Only ${cs.length} commit${cs.length === 1 ? '' : 's'} of history — too little to predict anything. CodeCity shows only proven issues for this repo.`;
    return out;
  }
  const canEval = cs.length >= MIN_EVAL.commits && fixCount >= MIN_EVAL.fixes;
  const pNames = pretrained?.features?.every((k) => FEATURE_DEFS[k]) ? pretrained.features : BASE_FEATURES;
  let model = pretrained && Array.isArray(pretrained.w) && pretrained.w.length === pNames.length ? { w: pretrained.w, b: pretrained.b } : null;
  const names = model ? pNames : BASE_FEATURES, feats = featureList(names), vec = (s) => vector(s, names);
  const now = cs.length ? cs[cs.length - 1].date : Date.now();
  out.source = model ? 'pretrained' : 'repo';

  if (canEval) {
    const Ste = fileStats(paths, sizes, P.AB, P.c75, code), Zte = zscore(Ste.map(vec)), yte = labels(paths, P.C);
    if (!model) { // fit on A -> B, test on AB -> C
      const Str = fileStats(paths, sizes, P.A, P.c50, code), ytr = labels(paths, P.B);
      if (ytr.some(Boolean)) {
        const m = trainLR(zscore(Str.map(vec)), ytr);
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
  const S = fileStats(paths, sizes, cs, now, code), Z = zscore(S.map(vec));
  out.risk = new Map(); out.stats = new Map(); out.contrib = new Map();
  S.forEach((s, i) => {
    out.risk.set(s.path, predict(model, Z[i]));
    out.stats.set(s.path, s);
    out.contrib.set(s.path, feats.map(([k, label], j) => ({ key: k, label, z: Z[i][j], c: Z[i][j] * model.w[j] })).sort((a, b) => Math.abs(b.c) - Math.abs(a.c)));
  });
  out.weights = feats.map(([k, label], j) => [label, model.w[j]]).sort((a, b) => Math.abs(b[1]) - Math.abs(a[1]));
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
    case 'rchurn': return `${pl(s.rchurn, 'commit')} in the latest quarter of history`;
    case 'rfix': return `${pl(s.rfix, 'bug fix')} in the latest quarter of history`;
    case 'age': return s.first || s.last ? `in history for ${Math.round(s.age * 100)}% of the analysed period` : 'not changed in analysed history';
    case 'pfix': return `${pl(s.pfix, 'bug fix')} in files it changes together with`;
    case 'test': return s.test ? 'is a test file' : 'is not a test file';
    case 'doc': return s.doc ? 'is documentation' : 'is not documentation';
    case 'cfg': return s.cfg ? 'is a config file' : 'is not a config file';
    case 'depth': return `${s.depth} folder level${s.depth === 1 ? '' : 's'} deep`;
    case 'avgch': return `${s.churn ? Math.round(s.lines / s.churn) : 0} lines changed per commit`;
    case 'fixratio': return `${s.churn ? Math.round((s.fixes.length / s.churn) * 100) : 0}% of its commits were bug fixes`;
    case 'bigc': return `${pl(s.bigc, 'large commit')} (>10 files)`;
    case 'touched': return s.churn ? 'changed in analysed history' : 'not changed in analysed history';
    case 'lauthors': return pl(s.authors, 'author');
    case 'loc': return s.code?.known ? `${s.code.loc.toLocaleString()} lines of code` : 'code not read';
    case 'branches': return s.code?.known ? `${pl(s.code.branches, 'decision point')} (if/for/while/…)` : 'code not read';
    case 'perFunc': return s.code?.known ? `complexity ${s.code.perFunc.toFixed(1)} per function` : 'code not read';
    case 'longest': return s.code?.known ? `longest indented block: ${s.code.longest} lines` : 'code not read';
    case 'commentRatio': return s.code?.known ? `${Math.round(s.code.commentRatio * 100)}% comment lines` : 'code not read';
    case 'fanOut': return s.code?.known ? `imports ${pl(s.code.fanOut || 0, 'file')} from this repo` : 'code not read';
    case 'issues': return s.code?.known ? pl(s.code.issues, 'proven issue') : 'code not read';
    case 'fanIn': return `imported by ${pl(s.code?.fanIn || 0, 'file')}`;
    case 'hasTest': return s.code?.hasTest ? 'has a matching test file' : 'no matching test file found';
    case 'isCode': return s.code?.code ? 'source code' : 'not source code';
    case 'recency': return s.last ? `last changed ${Math.max(0, Math.round((Date.now() - s.last) / 86400000))} days ago` : 'not changed in analysed history';
  }
}
