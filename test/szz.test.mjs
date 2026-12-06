// Run: node test/szz.test.mjs
import { removedLines, meaningful, traceableFile, traceOrigin, summarize } from '../src/core/szz.js';
import { isFix } from '../src/core/risk.js';

let pass = 0, fail = 0;
const ok = (c, name, info) => { if (c) pass++; else { fail++; console.log('FAIL', name, info !== undefined ? JSON.stringify(info) : ''); } };
const D = (s) => Date.parse(s);

// ---- diff parsing
{
  const patch = '@@ -10,6 +10,7 @@ function f() {\n   const a = 1;\n-  if (a > b) {\n+  if (a >= b) {\n     go();\n-  }\n+  }\n+  done();\n   // end\n@@ -40,2 +41,1 @@\n-  // old comment\n-  return x;\n+  return y;';
  const rm = removedLines(patch);
  ok(rm.map((x) => x.line).join(',') === '11,13,40,41', 'removed line numbers in the OLD file', rm);
  ok(meaningful(rm).map((x) => x.line).join(',') === '11,41', 'drops braces and comments', meaningful(rm));
  ok(removedLines('').length === 0 && removedLines(null).length === 0, 'empty patch');
  ok(!traceableFile('test/a.test.js') && !traceableFile('docs/x.md') && !traceableFile('CHANGELOG.md') && traceableFile('src/a.js'), 'skips tests/docs');
}

// ---- tracing against a fake repository
const commits = {
  fix1: { sha: 'fix1', date: D('2024-06-01'), msg: 'fix: off-by-one in pager', parents: ['p1'], files: [
    { filename: 'src/pager.js', status: 'modified', patch: '@@ -5,4 +5,4 @@\n const n = 10;\n-for (let i = 0; i <= n; i++) {\n+for (let i = 0; i < n; i++) {\n-  page[i] = load(i);\n+  page[i] = load(i + 1);\n }' },
    { filename: 'src/util.js', status: 'modified', patch: '@@ -1,2 +1,2 @@\n-export const clamp = (x) => x;\n+export const clamp = (x) => Math.max(0, x);' },
    { filename: 'test/pager.test.js', status: 'modified', patch: '@@ -1 +1 @@\n-a\n+b' },
  ] },
  fix2: { sha: 'fix2', date: D('2024-07-01'), msg: 'fix crash', parents: ['p2'], files: [{ filename: 'src/a.js', status: 'modified', patch: '@@ -1,1 +1,3 @@\n x\n+if (!y) return;\n+// guard' }] },
  merge: { sha: 'merge', date: D('2024-07-02'), msg: 'Merge', parents: ['a', 'b'], files: [] },
  root: { sha: 'root', date: D('2020-01-01'), msg: 'init', parents: [], files: [] },
};
const blames = {
  'src/pager.js@p1': [{ start: 1, end: 5, sha: 'c_old', date: D('2023-01-01'), msg: 'initial pager', size: 40 }, { start: 6, end: 6, sha: 'c_bad', date: D('2024-05-20'), msg: 'feat: faster paging', size: 620 }, { start: 7, end: 20, sha: 'c_bad', date: D('2024-05-20'), msg: 'feat: faster paging', size: 620 }],
  'src/util.js@p1': [{ start: 1, end: 9, sha: 'c_util', date: D('2022-03-01'), msg: 'fix: clamp negative values', size: 12 }],
};
const io = { getCommit: async (s) => commits[s], blame: async (p, ref) => { const b = blames[p + '@' + ref]; if (!b) throw new Error('no blame'); return b; } };

{
  const r = await traceOrigin('fix1', io);
  ok(r.origins.length === 2 && r.origins[0].sha === 'c_bad' && r.origins[0].lines === 2, 'main origin = commit that wrote most repaired lines', r.origins);
  ok(Math.round(r.origins[0].days) === 12, 'bug lifetime in days', r.origins[0].days);
  ok(r.origins[0].sample[0].text.startsWith('for (let i = 0; i <= n'), 'keeps the repaired line as evidence', r.origins[0].sample);
  ok(r.files.every((f) => f.path !== 'test/pager.test.js'), 'test file not blamed', r.files);
  ok(r.lines === 3, 'three meaningful lines blamed', r.lines);
  const r2 = await traceOrigin('fix2', io);
  ok(!r2.origins.length && /only added/.test(r2.reason), 'add-only fix is reported honestly', r2);
  ok(/merge/.test((await traceOrigin('merge', io)).reason), 'merge commits not traced');
  ok(/first commit/.test((await traceOrigin('root', io)).reason), 'root commit not traced');
  const budget = await traceOrigin('fix1', io, { maxFiles: 1 });
  ok(budget.files.some((f) => /budget/.test(f.skipped || '')), 'file budget respected', budget.files);
  const bad = await traceOrigin('fix1', { ...io, blame: async () => { throw new Error('403'); } });
  ok(!bad.origins.length && bad.files.every((f) => /blame failed/.test(f.skipped || '')), 'blame errors are reported, not thrown', bad.files);

  const S = summarize([r, r2], [{ sha: 'x', files: [{ changes: 10 }] }, { sha: 'y', files: [{ changes: 30 }] }, { sha: 'z', files: [{ changes: 300 }] }], isFix);
  ok(S.fixes === 2 && S.traced === 1 && S.untraced.length === 1, 'counts traced and untraced', S);
  ok(S.medianSize === 620 && S.baselineSize === 30, 'origin size vs typical commit size', [S.medianSize, S.baselineSize]);
  ok(S.bigShare === 1 && Math.abs(S.bigBaseline - 1 / 3) < 1e-9, 'share of large commits', [S.bigShare, S.bigBaseline]);
  ok(S.within30 === 1 && S.fixInduced === 0, 'lifetime buckets / fix-induced', S);
  // a bug introduced by an earlier fix
  const r3 = { fix: { sha: 'f3' }, origins: [{ sha: 'c_util', msg: 'fix: clamp negative values', days: 400, size: 12 }] };
  ok(summarize([r3], [], isFix).fixInduced === 1 && summarize([r3], [], isFix).overYear === 1, 'detects bugs introduced by earlier fixes');
}

{ // merge commits are never blamed
  const io2 = { getCommit: async (s) => commits[s], blame: async () => [{ start: 1, end: 99, sha: 'm', date: D('2024-01-01'), msg: "Merge tag '4.17.1'", size: 0 }] };
  const r = await traceOrigin('fix1', io2); ok(!r.origins.length, 'merge commits are not origins', r.origins);
  ok(summarize([], [{ files: [{ ch: 50 }] }]).baselineSize === 50, 'baseline reads the app commit format (ch)');
}
console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
