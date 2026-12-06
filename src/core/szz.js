// Bug origin finder: the SZZ algorithm (Śliwerski, Zimmermann & Zeller, 2005), "refined" variant.
// A bug fix changes or deletes the faulty lines. Blame those lines on the commit BEFORE the fix:
// the commits that last wrote them are the ones that most likely introduced the bug.
// Refinements used by later studies: ignore blank / comment-only / brace-only lines, ignore test and doc files,
// and say honestly when a fix only ADDED code (nothing to blame — classic SZZ can't trace those).
// Data access is injected, so the same code runs against the GitHub API in the app and against fakes in tests.

const TRIVIAL = /^\s*$|^\s*(\/\/|#(?!include|define|if|pragma)|\*|\/\*|\*\/|<!--|--\s)|^\s*[{}()[\];,]*\s*$|^\s*(else|end|fi|done|\}\s*else\s*\{?)\s*$/;
const SKIP_FILE = /(^|\/)(__tests__|tests?|spec|docs?|examples?|fixtures?)\/|[._-](test|spec)\.[a-z]+$|_test\.go$|\.(md|rst|txt|json|lock|ya?ml|toml|cfg|ini|svg|png|jpg|snap)$|(^|\/)(CHANGELOG|CHANGES|HISTORY|README|LICENSE)/i;

/** Old-file line numbers a unified diff removes (changed lines count as removed + added), with their text. */
export function removedLines(patch) {
  const out = []; if (!patch) return out;
  let ln = 0;
  for (const l of patch.split('\n')) {
    const h = l.match(/^@@ -(\d+)(?:,\d+)? \+\d+(?:,\d+)? @@/);
    if (h) { ln = +h[1]; continue; }
    if (l.startsWith('-')) { out.push({ line: ln, text: l.slice(1) }); ln++; }
    else if (l.startsWith('+') || l.startsWith('\\')) continue;
    else ln++;
  }
  return out;
}
/** Lines worth blaming: real code, not blanks, comments or lone braces. */
export const meaningful = (lines) => lines.filter((x) => !TRIVIAL.test(x.text));
export const traceableFile = (path) => !SKIP_FILE.test(path);

/**
 * Trace one bug-fix commit back to the commits that introduced the lines it repaired.
 * @param sha  the fix commit
 * @param io.getCommit(sha) -> {sha, date, msg, parents:[sha], files:[{filename, status, patch}]}
 * @param io.blame(path, ref) -> [{start, end, sha, date, msg, size, merge}]  (line ranges of the file at `ref`)
 * @param o.maxFiles  blame at most this many files (API budget)
 */
export async function traceOrigin(sha, io, { maxFiles = 6 } = {}) {
  const fix = await io.getCommit(sha);
  const parent = fix.parents?.[0];
  const res = { fix: { sha: fix.sha, date: fix.date, msg: fix.msg }, origins: [], files: [], lines: 0, reason: null };
  if (!parent) { res.reason = 'first commit: nothing before it'; return res; }
  if (fix.parents.length > 1) { res.reason = 'merge commit: trace the commits it merged instead'; return res; }
  const todo = [];
  for (const f of fix.files || []) {
    if (f.status === 'added' || !traceableFile(f.filename)) continue;
    if (!f.patch) { res.files.push({ path: f.filename, skipped: 'diff too large for GitHub to show' }); continue; }
    const rm = meaningful(removedLines(f.patch));
    if (!rm.length) { res.files.push({ path: f.filename, skipped: 'the fix only added code here' }); continue; }
    todo.push({ path: f.filename, prev: f.previous_filename || f.filename, rm });
  }
  todo.sort((a, b) => b.rm.length - a.rm.length);
  const by = new Map();
  for (const t of todo.slice(0, maxFiles)) {
    let ranges;
    try { ranges = await io.blame(t.prev, parent); } catch (e) { res.files.push({ path: t.path, skipped: 'blame failed: ' + (e.message || e) }); continue; }
    let hit = 0;
    for (const { line, text } of t.rm) {
      const r = ranges.find((x) => line >= x.start && line <= x.end); if (!r || r.merge || /^Merge (branch|tag|pull request|remote)/.test(r.msg || '')) continue; // merges only carry lines
      hit++;
      const o = by.get(r.sha) || { sha: r.sha, date: r.date, msg: r.msg, size: r.size, lines: 0, files: new Set(), sample: [] };
      o.lines++; o.files.add(t.path); if (o.sample.length < 3) o.sample.push({ path: t.path, line, text: text.trim().slice(0, 140) });
      by.set(r.sha, o);
    }
    res.lines += hit;
    res.files.push({ path: t.path, blamed: hit });
  }
  for (const t of todo.slice(maxFiles)) res.files.push({ path: t.path, skipped: 'over the per-fix file budget' });
  res.origins = [...by.values()].map((o) => ({ ...o, files: [...o.files], share: o.lines / (res.lines || 1), days: Math.max(0, (fix.date - o.date) / 864e5) }))
    .sort((a, b) => b.lines - a.lines || a.date - b.date);
  if (!res.origins.length && !res.reason) res.reason = todo.length ? 'no blamed lines' : 'the fix only added code (nothing to blame)';
  return res;
}

const median = (xs) => { if (!xs.length) return NaN; const s = [...xs].sort((a, b) => a - b), m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };

/**
 * What the traced fixes say about where bugs come from (no people: commits, sizes and time).
 * @param traces   traceOrigin() results
 * @param commits  analysed history [{sha, files:[{changes}], msg}] for the size baseline
 * @param isFix    (commit) -> boolean, to spot bugs introduced by earlier fixes
 */
export function summarize(traces, commits = [], isFix = () => false) {
  const traced = traces.filter((t) => t.origins.length);
  const main = traced.map((t) => t.origins[0]); // the commit that wrote most of the repaired lines
  const lifetimes = main.map((o) => o.days);
  const sizes = main.map((o) => o.size).filter((x) => x != null && x >= 0);
  const allSizes = commits.map((c) => (c.files || []).reduce((s, f) => s + (f.changes ?? f.ch ?? 0), 0)).filter((x) => x > 0);
  const fixInduced = main.filter((o) => isFix({ msg: o.msg || '', files: [] })).length; // the bug came from an earlier fix
  const big = (s) => s > 200;
  return {
    fixes: traces.length, traced: traced.length,
    untraced: traces.filter((t) => !t.origins.length).map((t) => ({ sha: t.fix.sha, msg: t.fix.msg, reason: t.reason })),
    medianDays: median(lifetimes), within30: lifetimes.filter((d) => d <= 30).length, overYear: lifetimes.filter((d) => d > 365).length,
    medianSize: median(sizes), baselineSize: median(allSizes),
    bigShare: sizes.length ? sizes.filter(big).length / sizes.length : NaN, bigBaseline: allSizes.length ? allSizes.filter(big).length / allSizes.length : NaN,
    fixInduced, origins: main,
    spread: median(traced.map((t) => t.origins.length)), // how many earlier commits each fix's lines came from
  };
}
