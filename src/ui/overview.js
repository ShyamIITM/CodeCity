// Explore tab: repository stats, deep-analysis summary, architecture map and the model card.
import { GLOSSARY } from '../core/insights.js';
import { isFix } from '../core/risk.js';
import { getToken } from '../data/token.js';
import { MODULE_COL, modLabel, restyle, setFocus } from './city.js';
import { $, DAY, days, esc, g } from './dom.js';
import { issueFilter, showIssues } from './issues.js';
import { szz } from './origins.js';
import { PRETRAINED } from './scan.js';
import { ctx } from './state.js';
import { showTab } from './tabs.js';
import { linkFiles } from './inspector.js';

/** Top-of-Explore summary of the deep analyses, each with a button to its full view. */
export function showDeep() {
  const el = $('deepSec'); if (!el || !ctx.state?.analysis) return;
  const sc = ctx.state.scan, A = ctx.state.analysis.arch, fixes = ctx.state.data.commits.filter(isFix).length, demo = ctx.state.data.name.startsWith('demo/');
  const row = (icon, title, body, btn, id) => `<li><i class="di">${icon}</i><div><b>${title}</b><small>${body}</small></div>${btn ? `<button class="btn sm" id="${id}">${btn}</button>` : ''}</li>`;
  const scanning = !sc || !sc.done;
  el.innerHTML = `<h3>Deep analysis</h3><ul class="deep">
    ${row('⇢', 'Traced data flows', scanning ? 'Reading the code…' : sc.traced ? `<span class="bad">${sc.traced}</span> place${sc.traced === 1 ? '' : 's'} where user input reaches a dangerous call (SQL, shell, eval, files, HTML…), traced line by line` : 'No user input reaches a dangerous call ✓', !scanning && sc.traced ? 'See paths' : '', 'deepTaint')}
    ${row('◫', 'Architecture', !A ? 'Mapping imports after the scan…' : A.nodes < 4 ? 'Too few linked source files to map' : `${A.cycles.length ? `<span class="bad">${A.cycles.length}</span> import cycle${A.cycles.length === 1 ? '' : 's'}` : 'No import cycles ✓'} · ${A.modules.length} modules · modularity ${A.q.toFixed(2)} (folders ${A.folderQ.toFixed(2)})`, A && A.nodes >= 4 ? 'Show map' : '', 'deepArch')}
    ${row('⟵', 'Bug origins', !fixes ? 'No bug-fix commits in the analysed history' : !demo && !getToken() ? `${fixes} bug fixes found. Add a token to trace which commits introduced them` : szz?.summary && szz.repo === ctx.state.data.name ? `${szz.summary.traced} of ${szz.summary.fixes} fixes traced · bugs lived a median of ${days(szz.summary.medianDays).replace(' earlier', '')}` : `${fixes} bug fixes found: trace which commits introduced them`, fixes && (demo || getToken()) ? 'Trace' : '', 'deepSzz')}
  </ul>`;
  const go = (id, fn) => { const b = $(id); if (b) b.onclick = fn; };
  go('deepTaint', () => { issueFilter.q = 'traced'; showTab('issues'); showIssues(); });
  go('deepArch', () => { $('colorBy').value = 'module'; restyle(); $('archSec').scrollIntoView({ behavior: 'smooth', block: 'start' }); });
  go('deepSzz', () => { showTab('proof'); const s2 = $('szzSec'); s2?.scrollIntoView({ behavior: 'smooth', block: 'start' }); if (!szz || szz.repo !== ctx.state.data.name) $('szzRun')?.click(); });
}
export function showArch() {
  const el = $('archSec'), A = ctx.state.analysis.arch; if (!el) return;
  if (!A) { el.innerHTML = `<h3>Architecture</h3><p class="hint">Mapped from the real imports once the code scan finishes.</p>`; return; }
  if (A.nodes < 4) { el.innerHTML = `<h3>Architecture</h3><p class="hint">Too few linked source files to map modules (${A.nodes}).</p>`; return; }
  const better = A.q - A.folderQ;
  el.innerHTML = `<h3>Architecture: how the code is really wired</h3>
    <p class="hint">Built from ${A.edges} links between ${A.nodes} source files: imports read from the code plus files that change together in git. Groups found by the Louvain method.</p>
    <table><tr><td${g('modularity')}>Modularity of real groups</td><td><b>${A.q.toFixed(2)}</b></td></tr>
      <tr><td>Same score for the folder layout</td><td>${A.folderQ.toFixed(2)} ${A.q < 0.3 ? '<span class="pill sev-low">no clear modules: everything is wired to everything</span>' : better > 0.1 ? '<span class="pill sev-medium">folders don\'t match the wiring</span>' : '<span class="pill sev-none">folders match</span>'}</td></tr>
      <tr><td>Import cycles</td><td>${A.cycles.length ? `<b class="bad">${A.cycles.length}</b>` : '0 ✓'}</td></tr></table>
    <button id="archColour" class="btn block">Colour the city by module</button>
    ${A.cycles.length ? `<h4>Import cycles <small class="hint">files that (indirectly) import each other: they can't be understood, tested or reused separately</small></h4>
    <ul class="lst arch">${A.cycles.slice(0, 6).map((c, i) => `<li><div><b>${c.files.length} files</b> <button class="btn sm" data-cycle="${i}">Show</button>
      <small class="loop">${c.loop.map((p) => `<span class="f" data-p="${esc(p)}">${esc(p.split('/').pop())}</span>`).join(' → ')}</small></div></li>`).join('')}</ul>` : ''}
    <h4>Modules <small class="hint">cohesion = share of each group's links that stay inside it</small></h4>
    <ul class="lst arch">${A.modules.slice(0, 8).map((m, i) => `<li><i class="sw" style="background:${MODULE_COL[i % MODULE_COL.length]}"></i><div><b>${esc(modLabel(m))}</b>
      <small>${m.files.length} files · cohesion ${Math.round(m.cohesion * 100)}% · spans ${m.spread} folder${m.spread === 1 ? '' : 's'}${m.spread > 1 ? `: ${m.folders.slice(0, 3).map(([d]) => esc(d)).join(', ')}` : ''}</small></div></li>`).join('')}</ul>
    ${A.misplaced.length ? `<h4>Possibly misplaced files <small class="hint">they live in one folder but are wired to another</small></h4>
    <ul class="lst arch">${A.misplaced.slice(0, 6).map((x) => `<li><div><span class="f" data-p="${esc(x.path)}">${esc(x.path)}</span>
      <small>${Math.round(x.share * 100)}% of its links go to <b>${esc(x.to)}/</b> (weight ${x.toW} vs ${x.homeW} in its own folder)</small></div></li>`).join('')}</ul>` : ''}`;
  linkFiles(el);
  $('archColour').onclick = () => { $('colorBy').value = 'module'; restyle(); };
  el.querySelectorAll('[data-cycle]').forEach((b) => (b.onclick = () => {
    const c = A.cycles[+b.dataset.cycle], m = new Map(c.files.map((p) => [p, '#d29922']));
    for (const p of c.loop) m.set(p, '#f85149');
    setFocus(m, `Import cycle: ${c.files.length} files · red = the shortest loop`);
  }));
}
export function showStats() {
  queueMicrotask(showDeep);
  const { data, analysis: a } = ctx.state;
  const loc = a.files.reduce((s, f) => s + f.loc, 0);
  const days = data.commits.length ? Math.round((Date.now() - a.oldest) / DAY) : 0;
  const solo = a.files.filter((f) => f.churn >= 3 && f.bus === 1).length;
  $('stats').innerHTML = `<h3>Repository · ${esc(data.name)}${data.prefix ? ' / ' + esc(data.prefix) : ''}</h3><table>
    <tr><td>Files</td><td>${a.files.length}${data.truncated ? ' (tree truncated)' : ''}</td></tr>
    <tr><td>Est. LOC</td><td>${loc.toLocaleString()}</td></tr>
    <tr><td>Commits analysed</td><td>${data.commits.length} (last ${days} days)</td></tr>
    <tr><td>Authors</td><td>${a.authors.size}</td></tr>
    <tr><td>Coupled pairs</td><td>${a.coupling.length}</td></tr>
    <tr><td>Single-owner busy files</td><td>${solo}</td></tr></table>`;
  const top = [...a.files].filter((f) => f.churn).sort((x, y) => y.hotspot - x.hotspot).slice(0, 10);
  $('hotlist').innerHTML = `<h3>Top hotspots — refactor these first</h3><ul class="lst">${top.map((f) => `<li><div><span class="f" data-p="${esc(f.path)}">${esc(f.path)}</span><small>${f.churn} commits · ~${f.loc} lines</small></div></li>`).join('')}</ul>`;
  linkFiles($('hotlist'));
}
export function showModel() {
  const m = ctx.state.analysis.model, el = $('model');
  const pct = (v) => (v == null || isNaN(v) ? '–' : (v * 100).toFixed(0) + '%');
  const L = PRETRAINED?.loro;
  const src = m.source === 'pretrained' && PRETRAINED
    ? `Pre-trained on ${PRETRAINED.repos} public repositories (${(PRETRAINED.commits || 0).toLocaleString()} commits, ${PRETRAINED.date}).`
    : 'Fitted on this repository’s own history (no pre-trained model.json loaded).';
  const card = m.source === 'pretrained' && L ? `<details class="mcard"><summary>Model card · AUC ${L.auc.toFixed(2)} on unseen repos (commit-count baseline ${L.baseAuc.toFixed(2)})</summary>
    <p>${esc(PRETRAINED.method || '')}</p><p>Beats the commit-count baseline on ${L.beatsBaseline} of ${L.repos || PRETRAINED.repos} repositories. Top-10 hit rate ${pct(L.p10)} (baseline ${pct(L.baseP10)}).</p>
    ${PRETRAINED.labels ? `<p><b>What counts as a bug:</b> ${esc(PRETRAINED.labels.rule)}${PRETRAINED.labels.confirmedRepos ? ` ${PRETRAINED.labels.confirmedRepos} repositories also had GitHub bug labels, used as confirmed bugs.` : ''}</p>` : ''}
    ${PRETRAINED.eval?.conf300 ? `<p>Checked against <b>confirmed bugs only</b> (issues labelled “bug”): AUC ${PRETRAINED.eval.conf300.auc.toFixed(2)} vs baseline ${PRETRAINED.eval.conf300.baseAuc.toFixed(2)} on ${PRETRAINED.eval.conf300.repos} repositories.</p>` : ''}
    ${PRETRAINED.eval?.clean100 ? `<p>With only 100 commits of history (e.g. no token): AUC ${PRETRAINED.eval.clean100.auc.toFixed(2)} vs baseline ${PRETRAINED.eval.clean100.baseAuc.toFixed(2)}.</p>` : ''}
    <table class="loro"><tr><th>Held-out repo</th><th>AUC</th><th>Baseline</th></tr>${L.perRepo.map((r) =>
      `<tr><td><a href="https://github.com/${esc(r.repo)}" target="_blank" rel="noopener">${esc(r.repo)}</a></td><td class="${r.auc > r.baseAuc ? 'good' : 'bad'}">${r.auc.toFixed(2)}</td><td>${r.baseAuc.toFixed(2)}</td></tr>`).join('')}</table>
    <p>Limits: bug fixes are detected from commit messages, so repos that don't write "fix" in messages are under-counted. A high score means "statistically likely to need a fix", never "has a bug" — the Issues tab is for proven problems.</p></details>` : '';
  let html = `<h3>Bug-risk prediction</h3><table>
    <tr><td>History analysed</td><td>${m.commits} commit${m.commits === 1 ? '' : 's'}</td></tr>
    <tr><td>Bug-fix commits found</td><td title="Commits whose message reports a fix — typo, lint, docs-only and test-only commits are not counted">${m.fixCount}</td></tr>${m.codeTotal ? `
    <tr><td>Code read for signals</td><td>${m.codeRead} of ${m.codeTotal} code files</td></tr>` : ''}`;
  if (!m.ok) { el.innerHTML = html + `</table><p class="na-box">${esc(m.reason)}</p>`; return; }
  if (m.eval && !isNaN(m.eval.auc)) {
    const e = m.eval, win = e.auc > e.baseAuc + 0.02, weak = +e.auc.toFixed(2) < 0.6;
    html += `<tr><td title="${esc(GLOSSARY.AUC)}">Tested on this repo (AUC)</td><td class="${weak ? 'bad' : win ? 'good' : ''}">${e.auc.toFixed(2)}${weak ? ' · weak' : ''}</td></tr>
      <tr><td>Baseline: commit count only</td><td>${e.baseAuc.toFixed(2)}</td></tr>
      <tr><td>Top-10 hit rate (model)</td><td>${pct(e.p10)}</td></tr>
      <tr><td>Random pick would hit</td><td>${pct(e.prevalence)}</td></tr></table>
      <p>Test: the model scored files using only the older ${e.trainCommits + e.labelCommits} commits, then we checked which files really got bug fixes in the newest ${e.testCommits} commits (${e.positives} files did).${weak ? ' <b>Result is weak for this repo — treat the scores as a rough guide.</b>' : ''}</p>`;
  } else html += `</table><p>Not enough bug-fix history in this repo to test the model here (needs ≥${30} commits and ≥6 fixes).</p>`;
  const mx = Math.max(...m.weights.map((w) => Math.abs(w[1])));
  html += `<h3 style="margin-top:14px">What the model learned</h3>` + m.weights.map(([n, w]) =>
    `<div class="w"><span>${esc(n)}</span><i style="width:${(Math.abs(w) / mx) * 100}px;background:${w > 0 ? 'var(--red)' : 'var(--blue)'}"></i></div>`).join('');
  html += `<p>${src} Click any building to see exactly which of these facts drove its score, with links to the commits.</p>` + card;
  el.innerHTML = html;
}
