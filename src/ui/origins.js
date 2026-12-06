// Bug origin finder (SZZ) in the app: GitHub blame access, inspector button and the Proof-tab summary.
import { isCode } from '../core/codestats.js';
import { isFix } from '../core/risk.js';
import { summarize, traceOrigin } from '../core/szz.js';
import { gh } from '../data/github.js';
import { getToken } from '../data/token.js';
import { emit } from './bus.js';
import { commitLink, days, esc, sortedCommits } from './dom.js';
import { icon } from './icons.js';
import { ctx } from './state.js';

// For a bug-fix commit: blame the lines it repaired on the commit before it -> the commits that wrote them.
export const originCache = new Map();
export const BLAME_Q = `query($owner:String!,$repo:String!,$ref:String!,$path:String!){repository(owner:$owner,name:$repo){object(expression:$ref){...on Commit{blame(path:$path){ranges{startingLine endingLine commit{oid committedDate messageHeadline additions deletions parents(first:2){totalCount}}}}}}}}`;
export function szzIO() {
  const name = ctx.state.data.name, token = getToken();
  if (name.startsWith('demo/')) return demoSZZ();
  return {
    getCommit: async (sha) => { const d = await gh(`/repos/${name}/commits/${sha}`, token);
      return { sha: d.sha, date: Date.parse(d.commit.author.date), msg: d.commit.message.split('\n')[0], parents: (d.parents || []).map((p) => p.sha), files: d.files || [] }; },
    blame: async (path, ref) => {
      if (!token) throw new Error('needs a GitHub token');
      const [owner, repo] = name.split('/');
      const r = await fetch('https://api.github.com/graphql', { method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ query: BLAME_Q, variables: { owner, repo, ref, path } }) });
      const j = await r.json().catch(() => ({}));
      if (!r.ok || j.errors) throw new Error(j.errors?.[0]?.message || j.message || `GitHub ${r.status}`);
      const ranges = j.data?.repository?.object?.blame?.ranges; if (!ranges) throw new Error('file not found at that commit');
      return ranges.map((x) => ({ start: x.startingLine, end: x.endingLine, sha: x.commit.oid, date: Date.parse(x.commit.committedDate), msg: x.commit.messageHeadline, size: x.commit.additions + x.commit.deletions, merge: x.commit.parents.totalCount > 1 }));
    },
  };
}
/** Offline demo: synthetic diffs, blamed on the earlier demo commits that really touched the same file. */
export function demoSZZ() {
  const cs = sortedCommits();
  return {
    getCommit: async (sha) => { const i = cs.findIndex((c) => c.sha === sha), c = cs[i];
      return { sha, date: c.date, msg: c.msg, parents: i > 0 ? [cs[i - 1].sha] : [], files: c.files.filter((f) => isCode(f.path)).slice(0, 2).map((f) => ({ filename: f.path, status: 'modified', patch: '@@ -3,3 +3,3 @@\n-  if (value > limit) return cache[key];\n-  total = total + item.size;\n+  if (value >= limit) return cache.get(key);\n+  total += item.size ?? 0;\n   return total;' })) }; },
    blame: async (path, ref) => { const at = cs.find((c) => c.sha === ref)?.date ?? Date.now();
      const prev = cs.filter((c) => c.date <= at && c.files.some((f) => f.path === path));
      const a = prev.at(-1), b = prev.at(-Math.min(3, prev.length)) || a; if (!a) throw new Error('no history');
      const size = (c) => c.files.reduce((s2, f) => s2 + (f.ch || 0), 0);
      return [{ start: 1, end: 3, sha: b.sha, date: b.date, msg: b.msg, size: size(b) }, { start: 4, end: 99, sha: a.sha, date: a.date, msg: a.msg, size: size(a) }]; },
  };
}
export function originHtml(r) {
  if (r.error) return `<p class="hint">${esc(r.error)}</p>`;
  if (!r.origins.length) return `<p class="hint">Couldn't trace: ${esc(r.reason || 'no lines to blame')}.${r.files.some((f) => f.skipped) ? ' ' + esc(r.files.filter((f) => f.skipped).map((f) => `${f.path.split('/').pop()}: ${f.skipped}`).join('; ')) : ''}</p>`;
  const o = r.origins[0];
  return `<div class="og"><b>Most likely introduced by</b> ${commitLink(o.sha, `<code>${esc(o.sha.slice(0, 7))}</code> ${esc((o.msg || '').slice(0, 80))} ↗`)}
    <small>${days(o.days)} · wrote ${o.lines} of the ${r.lines} line${r.lines === 1 ? '' : 's'} this fix repaired${o.size != null ? ` · that commit changed ${o.size} lines` : ''}</small>
    ${o.sample.map((x) => `<code class="snip" title="${esc(x.path)}:${x.line} before the fix">${esc(x.text)}</code>`).join('')}
    ${r.origins.length > 1 ? `<small>Also: ${r.origins.slice(1, 4).map((x) => `${commitLink(x.sha, `<code>${esc(x.sha.slice(0, 7))}</code>`)} (${x.lines} line${x.lines === 1 ? '' : 's'})`).join(', ')}</small>` : ''}</div>`;
}
document.addEventListener('click', async (e) => {
  const b = e.target.closest?.('[data-origin]'); if (!b) return;
  const sha = b.dataset.origin, out = document.querySelector(`[data-origin-out="${CSS.escape(sha)}"]`);
  if (!ctx.state.data.name.startsWith('demo/') && !getToken()) { out.innerHTML = `<p class="hint">Tracing needs a GitHub token: line-by-line blame is only available in GitHub's GraphQL API, which requires sign-in. Click "Add token" (top right).</p>`; return; }
  b.disabled = true; out.innerHTML = '<p class="hint">Blaming the repaired lines…</p>';
  let r; try { r = await traceOrigin(sha, szzIO()); } catch (err) { r = { error: err.message || String(err) }; }
  if (!r.error) originCache.set(sha, r);
  out.innerHTML = originHtml(r); b.disabled = false;
});
// Repo-wide: trace the most recent bug fixes and summarise where bugs come from (never who).
const firstLine = (m, n) => { const l = String(m).split('\n')[0]; return l.length > n ? l.slice(0, n - 1) + '…' : l; };
export function szzHtml() {
  const szz = ctx.szz;
  const fixes = sortedCommits().filter(isFix).reverse(), N = Math.min(12, fixes.length), demo = ctx.state.data.name.startsWith('demo/');
  const head = `<h3>${icon('origin')}Where do bugs come from?</h3><p class="hint">For each recent bug fix, CodeCity takes the lines it changed or deleted and asks git who last wrote them, on the commit just before the fix (the SZZ algorithm, refined: blank lines, comments, braces, tests and docs are ignored). That finds the change that most likely introduced the bug.</p>`;
  if (!N) return `<section id="szzSec">${head}<p class="na-box">No bug-fix commits in the analysed history.</p></section>`;
  if (!szz || szz.repo !== ctx.state.data.name) return `<section id="szzSec">${head}
    ${!demo && !getToken() ? '<p class="na-box">Needs a GitHub token: blame is only in GitHub\'s GraphQL API. Click "Add token".</p>' : `<button id="szzRun" class="btn block">Trace the last ${N} bug fixes</button><p class="hint">${demo ? 'Demo: the diffs are synthetic; blame uses the demo history.' : `About ${N * 4} API requests.`}</p>`}</section>`;
  if (szz.running) return `<section id="szzSec">${head}<p class="hint">Tracing fix ${szz.done} of ${szz.total}…</p></section>`;
  const S = szz.summary, pct = (x) => (isNaN(x) ? '–' : Math.round(x * 100) + '%');
  if (!S.traced) return `<section id="szzSec">${head}<p class="na-box">None of the ${S.fixes} fixes could be traced (they only added code, or blame failed).</p></section>`;
  return `<section id="szzSec">${head}
    <div class="proof-score">
      <div><b>${days(S.medianDays).replace(' earlier', '')}</b><small>median time a bug lived before its fix</small></div>
      <div class="${S.medianSize > S.baselineSize * 1.5 ? 'win' : ''}"><b>${isNaN(S.medianSize) ? '–' : Math.round(S.medianSize)} lines</b><small>median size of a bug-introducing commit · typical commit: ${isNaN(S.baselineSize) ? '–' : Math.round(S.baselineSize)}</small></div>
      <div><b>${S.fixInduced} of ${S.traced}</b><small>bugs introduced by an earlier fix</small></div>
    </div>
    <ul class="origin-facts">
      <li>${S.traced} of ${S.fixes} recent fixes traced.</li>
      <li><b>${pct(S.bigShare)}</b> of bug-introducing commits changed over 200 lines, against ${pct(S.bigBaseline)} of all commits.</li>
      <li>${S.within30} fixed within a month; <b>${S.overYear}</b> lived over a year.</li>
    </ul>
    <p class="hint">Based on commits, sizes and time, never on people.</p>
    <h4 class="sub-h">Each fix and the change that caused it</h4>
    <ul class="origin-list">${szz.traces.filter((t) => t.origins.length).map((t) => { const o = t.origins[0]; return `<li>
      <div class="ol-fix">${icon('check', 'ic sm')}${commitLink(t.fix.sha, esc(firstLine(t.fix.msg, 90)))}</div>
      <div class="ol-cause"><span class="lbl">Introduced by</span> ${commitLink(o.sha, `<code>${esc(o.sha.slice(0, 7))}</code> ${esc(firstLine(o.msg || '', 70))}`)}</div>
      <div class="ol-meta"><span>${days(o.days)}</span>${o.size != null ? `<span>${o.size} lines changed</span>` : ''}<span title="Lines the fix changed that this commit last wrote">${o.lines} of ${t.lines} fixed lines</span></div>
      ${o.sample[0] ? `<code class="snip">${esc(o.sample[0].text.trim())}</code>` : ''}</li>`; }).join('')}</ul>
    ${S.untraced.length ? `<p class="hint">Not traced: ${S.untraced.map((u) => `${commitLink(u.sha, esc(u.msg.slice(0, 40)))} (${esc(u.reason || '')})`).join(' · ')}</p>` : ''}
  </section>`;
}
document.addEventListener('click', async (e) => {
  if (e.target.id !== 'szzRun') return;
  const fixes = sortedCommits().filter(isFix).reverse().slice(0, 12), io = szzIO(), repo = ctx.state.data.name;
  const szz = ctx.szz = { repo, running: true, done: 0, total: fixes.length, traces: [] }; emit('szz');
  for (const c of fixes) {
    if (ctx.state.data.name !== repo) return;
    try { szz.traces.push(await traceOrigin(c.sha, io, { maxFiles: 4 })); } catch (err) { szz.traces.push({ fix: { sha: c.sha, msg: c.msg }, origins: [], files: [], lines: 0, reason: err.message || String(err) }); if (/limit/i.test(err.title || err.message)) break; }
    szz.done++; emit('szz');
  }
  szz.running = false; szz.summary = summarize(szz.traces, ctx.state.data.commits, isFix); emit('szz');
});
