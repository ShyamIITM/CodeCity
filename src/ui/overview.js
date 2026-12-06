// Overview tab: the action plan, a summary of the deep analyses, repository facts, the architecture map
// and a short guide for newcomers.
import { GLOSSARY } from '../core/insights.js';
import { suggestFix } from '../core/fixes.js';
import { actionPlan, planChecklist, testReach } from '../core/plan.js';
import { isFix } from '../core/risk.js';
import { getToken } from '../data/token.js';
import { emit } from './bus.js';
import { MODULE_COL, city, modLabel, restyle, setFocus } from './city.js';
import { $, DAY, days, esc, g, linkFiles, showTab, status } from './dom.js';
import { SEV_LABEL, fixHtml } from './fragments.js';
import { icon } from './icons.js';
import { visibleFindings } from './scan.js';
import { ctx } from './state.js';

const KIND = { security: 'Security', bug: 'Bug-prone code', tests: 'Missing tests', design: 'Design', knowledge: 'Knowledge', complexity: 'Complexity' };
const EFFORT = { S: 'Small: under an hour', M: 'Medium: about half a day', L: 'Large: a day or more' };

/** Build the ranked plan from everything measured so far (findings, risk, imports, ownership, parsed functions). */
export function computePlan() {
  const { analysis: a, scan: sc } = ctx.state;
  if (!sc?.done) return null;
  const code = sc.code || new Map(), deps = new Map();
  for (const [p, c] of code) if (c.deps) deps.set(p, c.deps);
  const reached = testReach(deps);
  const files = a.files.map((f) => { const c = code.get(f.path) || {};
    return { path: f.path, risk: f.risk, fanIn: c.fanIn || 0, hasTest: c.hasTest, tested: reached.has(f.path), code: c.code, loc: c.loc ?? f.loc, bus: f.bus, churn: f.churn, top: f.top }; });
  const functions = [...sc.ast].flatMap(([file, x]) => x.functions.map((fn) => ({ file, ...fn })));
  return (ctx.state.plan = actionPlan({ findings: visibleFindings(), files, arch: a.arch, functions, fixFor: suggestFix, limit: 40 }));
}
export const planMarkdown = () => planChecklist(ctx.state.plan || computePlan() || [], ctx.state.data.name);

let planOpen = 6;
export function showPlan() {
  const el = $('planSec'); if (!el || !ctx.state?.analysis) return;
  const sc = ctx.state.scan;
  const head = `<h3>${icon('plan')}What to fix first</h3>`;
  if (!sc?.done) {
    const pct = sc?.total ? Math.round((sc.scanned / sc.total) * 100) : 0;
    el.innerHTML = `${head}<p class="hint">Reading the code to build your plan… ${pct}%</p><div class="prog"><i style="width:${pct}%"></i></div>`;
    return;
  }
  const plan = computePlan();
  if (!plan.length) { el.innerHTML = `${head}<div class="empty">${icon('check', 'big ok')}Nothing urgent found. Keep an eye on the Risk tab as the code changes.</div>`; return; }
  el.innerHTML = `${head}<p class="hint">One list from everything CodeCity checked, ranked by how serious it is, how sure we are, and how many files depend on it.</p>
    <ol class="plan">${plan.slice(0, planOpen).map((p, i) => {
      const x = p.evidence.finding, cyc = p.evidence.cycle;
      const where = x ? `<span class="f" data-open="${esc(p.file)}" data-line="${p.line || 0}">${esc(p.file)}${p.line ? ':' + p.line : ''}</span>`
        : cyc ? `<button class="btn sm" data-cycle-plan="${i}">Show on the city</button>` : `<span class="f" data-p="${esc(p.file)}">${esc(p.file)}${p.line ? ':' + p.line : ''}</span>`;
      return `<li class="sev-${p.sev}"><div class="ph"><span class="pill sev-${p.sev}">${SEV_LABEL[p.sev]}</span><span class="kind">${KIND[p.kind]}</span>${p.review ? '<span class="conf check" title="A pattern match that tracing could not confirm: read the line before acting.">Needs review</span>' : ''}<span class="eff" title="Effort · ${EFFORT[p.effort]}">${p.effort}</span></div>
        <b class="pt">${esc(p.title)}</b><p class="why">${esc(p.why)}</p><p class="act">${icon('back', 'flip')}${esc(p.action)}</p>
        <div class="where">${where}</div>${x && p.evidence.fix ? `<details class="pfix"><summary>Show the fix</summary>${fixHtml(x)}</details>` : ''}</li>`;
    }).join('')}</ol>
    <div class="grid2">${plan.length > planOpen ? `<button id="planMore" class="btn">Show all ${plan.length}</button>` : planOpen > 6 ? '<button id="planLess" class="btn">Show fewer</button>' : '<span></span>'}
      <button class="btn" data-copy="${esc(planMarkdown())}">${icon('copy')}Copy as checklist</button></div>`;
  linkFiles(el);
  el.querySelectorAll('[data-open]').forEach((s) => (s.onclick = () => { const k = city.index.get(s.dataset.open); if (k !== undefined) { ctx.selected = k; restyle(); } emit('openCode', s.dataset.open, +s.dataset.line); }));
  el.querySelectorAll('[data-cycle-plan]').forEach((b) => (b.onclick = () => showCycle(plan[+b.dataset.cyclePlan].evidence.cycle)));
  if ($('planMore')) $('planMore').onclick = () => { planOpen = 40; showPlan(); };
  if ($('planLess')) $('planLess').onclick = () => { planOpen = 6; showPlan(); };
}
function showCycle(c) {
  const m = new Map(c.files.map((p) => [p, '#d29922']));
  for (const p of c.loop) m.set(p, '#f85149');
  setFocus(m, `Import cycle: ${c.files.length} files · red = the shortest loop`);
}

/** Summary of the three deep analyses, each with a button to its full view. */
export function showDeep() {
  const el = $('deepSec'); if (!el || !ctx.state?.analysis) return;
  const sc = ctx.state.scan, A = ctx.state.analysis.arch, fixes = ctx.state.data.commits.filter(isFix).length;
  const S = ctx.szz?.repo === ctx.state.data.name ? ctx.szz.summary : null;
  const row = (ic, title, body, btn, id, term) => `<li><span class="di">${icon(ic)}</span><div><b${term ? g(term) : ''}>${title}</b><small>${body}</small></div>${btn ? `<button class="btn sm" id="${id}">${btn}</button>` : ''}</li>`;
  const scanning = !sc || !sc.done;
  el.innerHTML = `<h3>${icon('sparkle')}Deep analysis</h3><ul class="deep">
    ${row('flow', 'Traced data flows', scanning ? 'Reading the code…' : sc.traced ? `<span class="bad">${sc.traced}</span> place${sc.traced === 1 ? '' : 's'} where user input reaches a dangerous call (SQL, shell, HTML…), followed line by line` : 'No user input reaches a dangerous call', !scanning && sc.traced ? 'See them' : '', 'deepTaint', 'Traced flow')}
    ${row('arch', 'Architecture', !A ? 'Mapping imports after the scan…' : A.nodes < 4 ? 'Too few linked source files to map' : `${A.cycles.length ? `<span class="bad">${A.cycles.length}</span> import cycle${A.cycles.length === 1 ? '' : 's'}` : 'No import cycles'} · ${A.modules.length} modules · module clarity ${A.q.toFixed(2)}`, A && A.nodes >= 4 ? 'Show map' : '', 'deepArch', 'Module clarity')}
    ${row('origin', 'Bug origins', !fixes ? 'No bug-fix commits in the analysed history' : !getToken() ? `${fixes} bug fixes found. Add a token to trace which changes introduced them` : S ? `${S.traced} of ${S.fixes} fixes traced · bugs lived ${days(S.medianDays).replace(' earlier', '')} (median)` : `${fixes} bug fixes found: trace which changes introduced them`, fixes && getToken() ? (S ? 'View' : 'Trace') : '', 'deepSzz')}
  </ul>`;
  const go = (id, fn) => { const b = $(id); if (b) b.onclick = fn; };
  go('deepTaint', () => emit('issuesFilter', 'traced'));
  go('deepArch', () => { $('colorBy').value = 'module'; restyle(); $('archSec').scrollIntoView({ behavior: 'smooth', block: 'start' }); });
  go('deepSzz', () => { showTab('risk'); $('szzSec')?.scrollIntoView({ behavior: 'smooth', block: 'start' }); if (!S) $('szzRun')?.click(); });
}

export function showArch() {
  const el = $('archSec'), A = ctx.state.analysis.arch; if (!el) return;
  const head = `<h3>${icon('arch')}Architecture</h3>`;
  if (!A) { el.innerHTML = `${head}<p class="hint">Mapped from the real imports once the code has been read.</p>`; return; }
  if (A.nodes < 4) { el.innerHTML = `${head}<p class="hint">Too few linked source files to map modules (${A.nodes}).</p>`; return; }
  const verdict = A.q < 0.3 ? '<span class="pill sev-low">no clear modules: everything is wired to everything</span>' : A.q - A.folderQ > 0.1 ? '<span class="pill sev-medium">folders don\'t match the wiring</span>' : '<span class="pill sev-none">folders match the wiring</span>';
  el.innerHTML = `${head}<p class="hint">How the code is really wired: ${A.edges} links between ${A.nodes} source files, from imports and files that change together.</p>
    <table><tr><td${g('Module clarity')}>Module clarity</td><td><b>${A.q.toFixed(2)}</b> <small class="muted">folders: ${A.folderQ.toFixed(2)}</small></td></tr>
      <tr><td></td><td>${verdict}</td></tr>
      <tr><td>Import cycles</td><td>${A.cycles.length ? `<b class="bad">${A.cycles.length}</b>` : '0'}</td></tr></table>
    <button id="archColour" class="btn block">Colour the city by module</button>
    ${A.cycles.length ? `<h4>Import cycles <small class="hint">files that import each other, so none can be understood, tested or reused alone</small></h4>
    <ul class="lst arch">${A.cycles.slice(0, 6).map((c, i) => `<li><div><b>${c.files.length} files</b> <button class="btn sm" data-cycle="${i}">Show</button>
      <small class="loop">${c.loop.map((p) => `<span class="f" data-p="${esc(p)}">${esc(p.split('/').pop())}</span>`).join(' → ')}</small></div></li>`).join('')}</ul>` : ''}
    <h4>Modules <small class="hint">cohesion = share of each group's links that stay inside it</small></h4>
    <ul class="lst arch">${A.modules.slice(0, 8).map((m, i) => `<li><i class="sw" style="background:${MODULE_COL[i % MODULE_COL.length]}"></i><div><b>${esc(modLabel(m))}</b>
      <small>${m.files.length} files · cohesion ${Math.round(m.cohesion * 100)}% · spans ${m.spread} folder${m.spread === 1 ? '' : 's'}${m.spread > 1 ? `: ${m.folders.slice(0, 3).map(([d]) => esc(d)).join(', ')}` : ''}</small></div></li>`).join('')}</ul>
    ${A.misplaced.length ? `<h4>Possibly in the wrong folder <small class="hint">they live in one folder but are wired to another</small></h4>
    <ul class="lst arch">${A.misplaced.slice(0, 6).map((x) => `<li><div><span class="f" data-p="${esc(x.path)}">${esc(x.path)}</span>
      <small>${Math.round(x.share * 100)}% of its links go to <b>${esc(x.to)}/</b></small></div></li>`).join('')}</ul>` : ''}`;
  linkFiles(el);
  $('archColour').onclick = () => { $('colorBy').value = 'module'; restyle(); };
  el.querySelectorAll('[data-cycle]').forEach((b) => (b.onclick = () => showCycle(A.cycles[+b.dataset.cycle])));
}

export function showStats() {
  const { data, analysis: a } = ctx.state;
  const loc = a.files.reduce((s, f) => s + f.loc, 0);
  const span = data.commits.length ? Math.round((Date.now() - a.oldest) / DAY) : 0;
  const tile = (v, k, title = '') => `<div class="tile"${title ? ` title="${esc(title)}"` : ''}><div class="v">${v}</div><div class="k">${k}</div></div>`;
  const big = (n) => (n >= 10000 ? Math.round(n / 1000) + 'k' : n.toLocaleString());
  $('stats').innerHTML = `<h3>${icon('info')}${esc(data.name)}${data.prefix ? ' / ' + esc(data.prefix) : ''}</h3>
    <div class="tiles four">${tile(a.files.length, 'files', data.truncated ? 'GitHub truncated the file list' : '')}${tile(big(loc), 'lines', 'Estimated from file sizes')}${tile(data.commits.length, 'commits', `Over the last ${span} days`)}${tile(a.authors.size, 'authors')}</div>`;
}

/** "New here?": what to read first, how the code is organised, a guided tour and the glossary. */
export function showNew() {
  const { data, ob } = ctx.state, pct = (v) => (v * 100).toFixed(0) + '%';
  $('newSec').innerHTML = `<details class="newhere"><summary>${icon('book')}<span><b>New to ${esc(data.name.split('/').pop())}?</b><small>What to read first, how it is organised, and a guided tour</small></span></summary>
    <p class="hint">Main languages: ${ob.languages.map(([e, s]) => `${esc(e)} ${pct(s)}`).join(', ') || '–'} · test code ${pct(ob.testShare)}${ob.lastCommit ? ` · last commit ${Math.round((Date.now() - ob.lastCommit.date) / DAY)} days ago` : ''}</p>
    <h4>Read these first</h4><ul class="lst">${ob.entries.map((e) => `<li><span class="f" data-p="${esc(e.path)}">${esc(e.path)}</span><small>${esc(e.why)}</small></li>`).join('') || '<li>No README or manifest found here.</li>'}</ul>
    <button id="tour" class="btn block">Take the guided tour</button>
    <h4>How the code is organised</h4><ul class="lst">${ob.districts.slice(0, 8).map((d) => `<li><b>${esc(d.name)}${d.name.startsWith('(') ? '' : '/'}</b> ${esc(d.purpose)}<small>${d.files} files · ${pct(d.share)} of the code${d.recent ? ` · ${d.recent} changed in the last 30 days` : ''}</small></li>`).join('')}</ul>
    <details class="how"><summary>${icon('info')}Glossary</summary><dl class="gl">${Object.entries(GLOSSARY).map(([k, v]) => `<dt>${esc(k)}</dt><dd>${esc(v)}</dd>`).join('')}</dl></details>
  </details>`;
  linkFiles($('newSec'));
  $('tour').onclick = tour;
}
export async function tour() {
  const { ob, analysis: a, data } = ctx.state;
  const stops = [...ob.entries.slice(0, 3).map((e) => [e.path, e.why]),
    ...ob.districts.slice(0, 3).map((d) => { const f = a.files.filter((x) => x.path.slice(data.prefix.length).startsWith(d.name + '/')).sort((x, y) => y.loc - x.loc)[0]; return f && [f.path, `${d.name}/: ${d.purpose}`]; }).filter(Boolean),
    ...ob.firsts.slice(0, 2).map((f) => [f.path, 'A good first file to read'])];
  for (const [p, why] of stops) {
    if (city.index.get(p) === undefined) continue;
    emit('selectPath', p); status(`Tour · ${why}`);
    await new Promise((r) => setTimeout(r, 2600));
  }
  status('Tour finished. Click any building to explore on your own.', false, true);
}
