// PR risk check: every factor is a measured fact about the change, with its evidence.
// The factors are the ones research on "just-in-time" defect prediction keeps finding:
// change size, how spread out it is, the author's experience with the files, how bug-prone
// the touched files have been, and forgotten co-changes. Plus proven issues on the lines the PR adds.
import { isCode } from './codestats.js';
import { isFix } from './risk.js';
import { isTestPath } from './scan.js';

const dirOf = (p) => p.split('/').slice(0, -1).join('/') || '(root)';
const topOf = (p) => (p.includes('/') ? p.split('/')[0] : '(root)');
const CODE = /\.(js|jsx|mjs|cjs|ts|tsx|vue|svelte|py|java|kt|scala|go|rs|c|h|cc|cpp|hpp|cs|php|rb|swift|dart|sh)$/i;

/** Line numbers (in the new file) that a unified diff patch adds. */
export function addedLines(patch) {
  const out = new Set(); if (!patch) return out;
  let ln = 0;
  for (const l of patch.split('\n')) {
    const h = l.match(/^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
    if (h) { ln = +h[1]; continue; }
    if (l.startsWith('+')) { out.add(ln); ln++; }
    else if (l.startsWith('-')) continue;
    else if (l.startsWith('\\')) continue;
    else ln++;
  }
  return out;
}

/**
 * @param o.paths      changed file paths
 * @param o.a          state.analysis (files with risk, authors, churn; coupling)
 * @param o.commits    analysed commit history
 * @param o.pr         GitHub PR object or null (planned change)
 * @param o.impact     changeImpact() result
 * @param o.introduced findings on lines this PR adds [{rule, sev, file, line, snippet, title}]
 * @param o.contrib    (path) => top risk reason text
 */
export function prRisk({ paths, a, commits, pr, impact, introduced = [], contrib = () => '' }) {
  const F = []; let score = 0;
  const add = (pts, sev, id, title, evidence = []) => { score += pts; F.push({ id, sev, pts, title, evidence }); };
  const known = paths.filter((p) => a.byPath.has(p));

  // 1. proven issues introduced on added lines
  const hi = introduced.filter((x) => x.sev === 'high'), med = introduced.filter((x) => x.sev === 'medium');
  if (hi.length || med.length) add(Math.min(6, hi.length * 3 + med.length), hi.length ? 'high' : 'med', 'introduced',
    `Adds ${hi.length + med.length} proven issue${hi.length + med.length === 1 ? '' : 's'} on lines this PR writes`,
    [...hi, ...med].slice(0, 6).map((x) => ({ text: `${x.title} — ${x.file}:${x.line}`, code: x.snippet, file: x.file, line: x.line })));
  else if (pr && introduced.scanned) add(0, 'ok', 'introduced', `No proven issues on the ${introduced.scanned} changed file${introduced.scanned === 1 ? '' : 's'} it adds lines to`);

  // 2. size
  if (pr) {
    const lines = pr.additions + pr.deletions;
    if (lines > 500) add(3, 'high', 'size', `Large change: ${lines.toLocaleString()} lines`, [{ text: `+${pr.additions} / −${pr.deletions} in ${pr.changed_files} files. Large changes are the strongest single predictor of bugs; consider splitting.` }]);
    else if (lines > 200) add(2, 'med', 'size', `Medium-size change: ${lines} lines`, [{ text: `+${pr.additions} / −${pr.deletions} in ${pr.changed_files} files.` }]);
    else add(0, 'ok', 'size', `Small change: ${lines} lines`);
  }

  // 3. spread across the codebase
  const tops = [...new Set(paths.map(topOf))], dirs = [...new Set(paths.map(dirOf))];
  if (tops.length >= 3) add(2, 'med', 'spread', `Spread over ${tops.length} areas of the codebase`, [{ text: tops.slice(0, 6).join(', ') }]);
  else if (dirs.length >= 5) add(1, 'low', 'spread', `Touches ${dirs.length} folders`, [{ text: dirs.slice(0, 6).join(', ') }]);

  // 4. bug-prone files
  // only source code: a changelog or package.json is touched by most fixes, but isn't where bugs live
  const ranked = [...a.files].filter((f) => f.risk != null && isCode(f.path)).sort((x, y) => y.risk - x.risk);
  const cut = ranked[Math.max(0, Math.floor(ranked.length * 0.1) - 1)]?.risk ?? 1;
  const risky = known.map((p) => a.byPath.get(p)).filter((f) => f.risk != null && isCode(f.path) && f.risk >= cut).sort((x, y) => y.risk - x.risk);
  if (risky.length) add(Math.min(3, risky.length), risky.length > 1 ? 'high' : 'med', 'risky',
    `Edits ${risky.length} of the repo's most bug-prone files (top 10%)`,
    risky.slice(0, 5).map((f) => ({ text: `${f.path} — risk ${Math.round(f.risk * 100)}/100${contrib(f.path) ? ` (${contrib(f.path)})` : ''}`, file: f.path })));

  // 5. recent bug fixes on the same files
  const set = new Set(paths), sorted = [...commits].sort((x, y) => y.date - x.date);
  const recent = sorted.slice(0, Math.max(20, Math.ceil(sorted.length * 0.3))).filter((c) => isFix(c) && c.files.some((f) => set.has(f.path)));
  if (recent.length >= 3) add(2, 'med', 'fixes', `${recent.length} recent bug fixes touched these files`, recent.slice(0, 4).map((c) => ({ text: `${c.sha} ${c.msg}`, sha: c.sha })));
  else if (recent.length) add(1, 'low', 'fixes', `${recent.length} recent bug fix${recent.length === 1 ? '' : 'es'} touched these files`, recent.map((c) => ({ text: `${c.sha} ${c.msg}`, sha: c.sha })));

  // 6. forgotten co-changes
  const strong = impact.impacted.filter(([, v]) => v.n >= 3);
  if (strong.length) add(Math.min(3, strong.length), 'high', 'cochange', `${strong.length} file${strong.length === 1 ? '' : 's'} that always change with these are not in this change`,
    strong.slice(0, 5).map(([p, v]) => ({ text: `${p} — changed together with ${v.via} in ${v.n} past commits`, file: p })));

  // 7. author experience with these files
  const who = pr?.user?.login;
  if (who && known.length) {
    const mine = known.filter((p) => a.byPath.get(p).authors.has(who));
    const anyHistory = mine.length > 0 || commits.some((c) => c.author === who);
    const owner = (() => { const m = new Map(); for (const p of known) for (const [n, k] of a.byPath.get(p).authors) m.set(n, (m.get(n) || 0) + k); return [...m].sort((x, y) => y[1] - x[1])[0]?.[0]; })();
    if (!anyHistory) commits.length >= 100
      ? add(2, 'med', 'author', `@${who} has no commits in the last ${commits.length} commits`, [{ text: `New to this codebase. ${owner ? `@${owner} knows these files best — ask them to review.` : ''}` }])
      : add(0, 'low', 'author', `@${who} isn't in the last ${commits.length} commits analysed`, [{ text: `Too little history loaded to judge experience.${owner ? ` @${owner} knows these files best.` : ''}` }]);
    else if (!mine.length) add(1, 'low', 'author', `@${who} hasn't edited any of these files before`, [{ text: owner ? `@${owner} knows them best — ask them to review.` : '' }]);
    else add(0, 'ok', 'author', `@${who} has edited ${mine.length} of ${known.length} of these files before`);
  }

  // 8. tests
  const code = paths.filter((p) => CODE.test(p) && !isTestPath(p)), tests = paths.filter(isTestPath);
  if (code.length && !tests.length) add(1, 'low', 'tests', `Changes ${code.length} code file${code.length === 1 ? '' : 's'} but no tests`, impact.missingTests.length ? [{ text: `Existing tests not updated: ${impact.missingTests.map((p) => p.split('/').pop()).join(', ')}` }] : []);
  else if (tests.length) add(0, 'ok', 'tests', `Includes ${tests.length} test file${tests.length === 1 ? '' : 's'}`);

  const level = score >= 7 ? 'High' : score >= 3 ? 'Medium' : 'Low';
  const order = { high: 0, med: 1, low: 2, ok: 3 };
  F.sort((x, y) => order[x.sev] - order[y.sev] || y.pts - x.pts);
  return { score, level, factors: F };
}
