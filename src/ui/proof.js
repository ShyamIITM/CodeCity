// Proof tab: rewind to a past date, predict with older history only, compare with what really broke.
import { isCode } from '../core/codestats.js';
import { auc, isFix, predictRisk } from '../core/risk.js';
import { getToken } from '../data/token.js';
import { setFocus } from './city.js';
import { $, DAY, esc, linkFiles, sortedCommits } from './dom.js';
import { icon } from './icons.js';
import { PRETRAINED } from './scan.js';
import { ctx } from './state.js';

// Rewind to a past date, predict with ONLY the history before it, then compare with what really happened after.
export const PROOF_COL = { hit: '#3fb950', miss: '#6e7681', missed: '#d29922' };
export function proofRun(cut) {
  const data = ctx.state.data, cs = sortedCommits();
  const before = cs.slice(0, cut), after = cs.slice(cut);
  // judge only files that already existed at the cutoff (touched before it, or never touched in the analysed history)
  const seenBefore = new Set(before.flatMap((c) => c.files.map((f) => f.path)));
  const touchedAfter = new Set(after.flatMap((c) => c.files.map((f) => f.path)));
  const files = data.files.filter((f) => seenBefore.has(f.path) || !touchedAfter.has(f.path));
  const model = predictRisk(files, before, PRETRAINED);
  if (!model.ok) return { before, after, error: model.reason };
  const broke = new Map();
  for (const c of after) if (isFix(c)) for (const f of c.files) { if (!broke.has(f.path)) broke.set(f.path, []); broke.get(f.path).push(c); }
  // judge source code only: changelogs and docs are edited in every fix and would crowd the top 10
  const rows = files.filter((f) => isCode(f.path)).map((f) => ({ path: f.path, p: model.risk.get(f.path), churn: model.stats.get(f.path).churn, fixes: broke.get(f.path) || null }));
  const y = rows.map((r) => (r.fixes ? 1 : 0)), pos = y.reduce((a, b) => a + b, 0), N = Math.min(10, rows.length);
  const top = [...rows].sort((a, b) => b.p - a.p).slice(0, N), topChurn = [...rows].sort((a, b) => b.churn - a.churn).slice(0, N);
  return { before, after, rows, top, N, pos, hits: top.filter((r) => r.fixes).length, churnHits: topChurn.filter((r) => r.fixes).length,
    random: (pos / rows.length) * N, auc: auc(rows.map((r) => r.p), y), churnAuc: auc(rows.map((r) => r.churn), y),
    missed: rows.filter((r) => r.fixes && !top.includes(r)).sort((a, b) => b.p - a.p) };
}
export function showProof() { showProofMain(); linkFiles($('proofBox')); }
export function showProofMain() {
  const el = $('proofBox'), cs = ctx.state.data.commits, n = cs.length, fixes = cs.filter(isFix).length;
  const head = `<h3>${icon('check')}Proof: would CodeCity have predicted it?</h3>
    <p class="hint">Rewind to a past date. The model sees <b>only the history before it</b> and picks the files most likely to need bug fixes; then we check what really happened afterwards.</p>`;
  if (n < 30 || fixes < 4) {
    el.innerHTML = `<section>${head}<p class="na-box">This needs at least 30 commits and a few bug-fix commits in the analysed history (found ${n} commit${n === 1 ? '' : 's'}, ${fixes} bug fix${fixes === 1 ? '' : 'es'}). ${getToken() ? '' : 'Add a token to analyse up to 300 commits.'}</p></section>`;
    return;
  }
  const sorted = sortedCommits(), lo = Math.max(20, Math.floor(n * 0.4)), hi = Math.floor(n * 0.85);
  if (ctx.proofIdx == null || ctx.proofIdx < lo || ctx.proofIdx > hi) { // default: 6 months ago if inside the range, else 70% through history
    const i = sorted.findIndex((c) => c.date >= Date.now() - 182 * DAY);
    ctx.proofIdx = i >= lo && i <= hi ? i : Math.floor(n * 0.7);
  }
  const R = proofRun(ctx.proofIdx), when = new Date(sorted[ctx.proofIdx].date).toISOString().slice(0, 10);
  const link = (c) => `<a target="_blank" rel="noopener" href="https://github.com/${esc(ctx.state.data.name)}/commit/${esc(c.sha)}">${esc(c.sha)}</a> ${esc(c.msg.slice(0, 70))} · ${new Date(c.date).toISOString().slice(0, 10)}`;
  let html = `<section>${head}
    <div class="proof-cut"><span>Rewind to</span><input type="range" id="proofCut" min="${lo}" max="${hi}" value="${ctx.proofIdx}"><b>${when}</b></div>
    <p class="hint">${R.before.length} commits before → ${R.after.length} commits after this date.</p>`;
  if (R.error) { el.innerHTML = html + `<p class="na-box">${esc(R.error)}</p></section>`; bindProof(); return; }
  if (!R.pos) { el.innerHTML = html + `<p class="na-box">No bug-fix commits after ${when} touched these files, so there is nothing to check against. Move the date earlier.</p></section>`; bindProof(); return; }
  const win = R.hits > Math.max(R.random, R.churnHits);
  html += `<div class="proof-score">
      <div class="${win ? 'win' : ''}"><b>${R.hits}/${R.N}</b><small>of CodeCity's top ${R.N} really needed bug fixes</small></div>
      <div><b>${R.random.toFixed(1)}/${R.N}</b><small>expected picking files at random</small></div>
      <div><b>${R.churnHits}/${R.N}</b><small>picking the ${R.N} most-edited files</small></div>
    </div>
    <p class="hint">Across all ${R.rows.length} files: ranking accuracy <b>${isNaN(R.auc) ? '–' : R.auc.toFixed(2)}</b> vs ${isNaN(R.churnAuc) ? '–' : R.churnAuc.toFixed(2)} for “most edited”. ${R.pos} file${R.pos === 1 ? '' : 's'} actually got bug fixes after ${when}.</p>
    <div class="proof-key"><span><i style="background:${PROOF_COL.hit}"></i>predicted &amp; broke</span><span><i style="background:${PROOF_COL.miss}"></i>predicted, stayed fine</span><span><i style="background:${PROOF_COL.missed}"></i>broke, not in top ${R.N}</span></div>
    <button id="proofShow" class="btn block">Show on the city</button></section>
    <section><h3>CodeCity's top ${R.N} as of ${when}</h3><ul class="proof-list">${R.top.map((r, i) => `<li><span class="rk">${i + 1}</span><div><span class="f" data-p="${esc(r.path)}">${esc(r.path)}</span>
      ${r.fixes ? `<small>Needed ${r.fixes.length} fix${r.fixes.length === 1 ? '' : 'es'} afterwards: ${link(r.fixes[0])}</small>` : '<small>No bug fix afterwards.</small>'}</div>
      <span class="${r.fixes ? 'ok' : 'no'}" title="predicted risk">${r.fixes ? '✓' : '–'} ${Math.round(r.p * 100)}</span></li>`).join('')}</ul></section>
    ${R.missed.length ? `<section><h3>Missed: broke but not in the top ${R.N} (${R.missed.length})</h3><p class="hint">Shown for honesty: these needed fixes that the model did not rank in its top ${R.N}.</p><ul class="proof-list">${R.missed.slice(0, 8).map((r) => `<li><span class="rk">#${R.rows.filter((x) => x.p > r.p).length + 1}</span><div><span class="f" data-p="${esc(r.path)}">${esc(r.path)}</span><small>${link(r.fixes[0])}</small></div><span class="no">${Math.round(r.p * 100)}</span></li>`).join('')}</ul></section>` : ''}`;
  el.innerHTML = html;
  linkFiles(el); bindProof();
  $('proofShow').onclick = () => {
    const m = new Map();
    for (const r of R.missed) m.set(r.path, PROOF_COL.missed);
    for (const r of R.top) m.set(r.path, r.fixes ? PROOF_COL.hit : PROOF_COL.miss);
    setFocus(m, `Proof as of ${when}: green = predicted & broke · grey = predicted, fine · amber = missed`);
  };
}
export function bindProof() {
  const r = $('proofCut'); if (!r) return;
  r.oninput = () => { r.nextElementSibling.textContent = new Date(sortedCommits()[+r.value].date).toISOString().slice(0, 10); };
  r.onchange = () => { ctx.proofIdx = +r.value; showProof(); };
}
