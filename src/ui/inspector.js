// The inspector panel for one selected building: facts, advice, risk reasons, functions and issues.
import { GLOSSARY, advice } from '../core/insights.js';
import { describe, isFix } from '../core/risk.js';
import { SEV, ruleInfo } from '../core/scan.js';
import { city, flyTo, restyle } from './city.js';
import { openCode } from './codeViewer.js';
import { $, ago, esc, g, lvl } from './dom.js';
import { SEV_LABEL, flowHtml } from './issues.js';
import { originCache, originHtml } from './origins.js';
import { runImpact } from './review.js';
import { ctx } from './state.js';
import { showTab } from './tabs.js';
import { focusAuthor } from './team.js';

export function select(i, fly) {
  if (i === undefined) i = -1;
  ctx.selected = i; restyle();
  if (i < 0) {
    $('inspector').innerHTML = `<div class="empty"><b>◎</b>Click a building or search for a file<br>to see its risk, owners and history.</div>`;
    return;
  }
  if (fly) flyTo(i);
  showTab('city');
  const f = city.lots[i].f, a = ctx.state.analysis;
  const parts = f.path.split('/'), name = parts.pop();
  const coupled = a.coupling.filter((c) => c.a === f.path || c.b === f.path).slice(0, 5)
    .map((c) => `<li><span class="f" data-p="${esc(c.a === f.path ? c.b : c.a)}">${esc(c.a === f.path ? c.b : c.a)}</span><small>${c.n} commits together · ${(c.deg * 100).toFixed(0)}% of the time</small></li>`).join('');
  const recent = ctx.state.data.commits.filter((c) => c.files.some((x) => x.path === f.path)).sort((x, y) => y.date - x.date).slice(0, 5)
    .map((c) => `<li>${isFix(c) ? '<span style="color:var(--red)">● </span>' : ''}${esc(c.msg)}<small><code>${c.sha}</code> · ${esc(c.author)} · ${new Date(c.date).toISOString().slice(0, 10)}</small></li>`).join('');
  const adv = advice(f, a).map(([lv, t]) => `<li class="${lv}">${esc(t)}</li>`).join('');
  const tile = (k, v, cls, term) => `<div class="tile ${cls || ''}"${term ? g(term) : ''}><div class="v">${v}</div><div class="k">${k}</div></div>`;
  $('inspector').innerHTML = `
    <div class="file-head"><div class="name">${esc(name)}</div><div class="dir">${esc(parts.join('/') || '/')}</div></div>
    <div class="actions">
      <button id="bCode" class="btn">View code</button>
      <button id="bBlast" class="btn">Blast radius</button>
      <button id="bOwn" class="btn">Who to ask</button>
      <a class="btn" href="https://github.com/${ctx.state.data.name}/blob/${ctx.state.data.branch}/${f.path}" target="_blank" rel="noopener">Open on GitHub ↗</a>
    </div>
    <div class="tiles">
      ${tile('Issues', f.issues ? f.issues.list.length : '…', f.issues?.high ? 'hi' : f.issues?.medium ? 'mid' : f.issues ? 'lo' : '', 'Proven issues')}
      ${tile('Bug risk', f.risk == null ? 'n/a' : Math.round(f.risk * 100), f.risk == null ? '' : lvl(f.risk, 0.7, 0.4), 'Predicted bug risk')}
      ${tile('Hotspot', Math.round(f.hotspot * 100), lvl(f.hotspot, 0.6, 0.3), 'Hotspot')}
      ${tile('Bus factor', f.churn ? f.bus : '–', f.churn >= 4 && f.bus === 1 ? 'hi' : '', 'Bus factor')}
      ${tile('Commits', f.churn, '', 'Churn')}
      ${tile('Bug fixes', f.fixes, f.fixes >= 3 ? 'mid' : '', 'Bug-fix commit')}
    </div>
    <div id="inspIssues">${inspectorIssuesHtml(f)}</div>
    <div class="sub"><h3>What this means for you</h3><ul class="adv">${adv}</ul></div>
    ${ctx.state.scan?.ast?.get(f.path)?.functions.length ? `<div class="sub"><h3>Most complex functions <small class="hint">parsed by Tree-sitter</small></h3>${functionsHtml(f.path, ctx.state.scan.ast.get(f.path).functions, 4)}</div>` : ''}
    ${riskExplainHtml(f)}
    <div class="sub"><h3>Details</h3><table>
      <tr><td${g('Est. LOC')}>Size</td><td>${(f.size / 1024).toFixed(1)} KB · ~${f.loc} lines</td></tr>
      <tr><td>Lines changed</td><td>${f.lines.toLocaleString()}</td></tr>
      <tr><td${g('Age')}>Last change</td><td>${ago(f.last)}</td></tr>
      <tr><td>Top authors</td><td>${f.top.map(([n, c]) => `${esc(n)} (${c})`).join(', ') || '–'}</td></tr></table></div>
    ${coupled ? `<div class="sub"><h3${g('Coupling')}>Usually changes together with</h3><ul class="lst">${coupled}</ul></div>` : ''}
    ${recent ? `<div class="sub"><h3>Recent commits</h3><ul class="lst">${recent}</ul></div>` : ''}`;
  linkFiles($('inspector'));
  $('bCode').onclick = () => openCode(f.path, f.issues?.list.slice().sort((a, b) => SEV[b.sev] - SEV[a.sev])[0]?.line);
  $('inspector').querySelectorAll('[data-goto]').forEach((li) => (li.onclick = () => openCode(f.path, +li.dataset.goto)));
  refreshInspectorIssues();
  $('bBlast').onclick = () => runImpact([f.path], null, `Blast radius of ${name}`);
  $('bOwn').onclick = () => { showTab('people'); const top = f.top[0]?.[0]; if (top) focusAuthor(top); };
  $('inspector').parentElement.scrollTop = 0;
}
export const calledFrom = (name) => ctx.state.scan?.callIndex?.get(name) || null;
export function functionsHtml(path, fns, limit = 8) {
  if (!fns?.length) return '';
  const rows = [...fns].filter((f) => f.name !== '(anonymous)' || f.complexity > 5).sort((a, b) => b.complexity - a.complexity).slice(0, limit);
  const col = (c) => (c >= 30 ? 'var(--red)' : c >= 15 ? 'var(--amber)' : c >= 8 ? 'var(--text)' : 'var(--dim)');
  return `<ul class="fnlist">${rows.map((f) => { const cf = calledFrom(f.name);
    return `<li data-goto="${f.line}"><span class="fn">${esc(f.name)}</span><span class="cx" style="color:${col(f.complexity)}" title="Cyclomatic complexity: independent paths through the function">${f.complexity}</span>
      <small>lines ${f.line}–${f.endLine} · ${f.params} param${f.params === 1 ? '' : 's'} · nesting ${f.nesting}${cf ? ` · called ${cf.calls}× in ${cf.files.size} file${cf.files.size === 1 ? '' : 's'} (by name)` : ''}</small></li>`; }).join('')}</ul>`;
}
export function refreshInspectorIssues() {
  const box = $('inspIssues'); if (!box) return;
  const f = city.lots[ctx.selected]?.f; if (!f) return;
  box.innerHTML = inspectorIssuesHtml(f);
  box.querySelectorAll('[data-open]').forEach((s2) => (s2.onclick = () => openCode(s2.dataset.open, +s2.dataset.line)));
}
export function inspectorIssuesHtml(f) {
  if (!ctx.state.scan) return '';
  if (!f.issues) return `<h3>Proven issues</h3><p class="hint">${ctx.state.scan.done ? 'This file was not scanned (binary, vendored or too large).' : 'Scanning…'}</p>`;
  const xs = [...f.issues.list].sort((a, b) => SEV[b.sev] - SEV[a.sev] || a.line - b.line);
  if (!xs.length) return `<h3>Proven issues</h3><p class="hint ok">✓ No rule violations found in this file.</p>`;
  return `<h3>Proven issues (${xs.length})</h3><ul class="occ">${xs.slice(0, 12).map((x) => `<li>
    <div class="loc"><span class="pill sev-${x.sev}">${SEV_LABEL[x.sev]}</span> <span class="f" data-open="${esc(x.file)}" data-line="${x.line}">${esc(ruleInfo(x.rule)?.title || x.rule)}${x.line ? ' · line ' + x.line : ''}</span></div>
    ${x.flow ? flowHtml(x) : `${x.snippet ? `<code class="snip">${esc(x.snippet)}</code>` : ''}${x.detail ? `<small>${esc(x.detail)}</small>` : ''}`}</li>`).join('')}</ul>
    ${xs.length > 12 ? `<p class="hint">+${xs.length - 12} more in the Issues tab.</p>` : ''}`;
}
export function riskExplainHtml(f) {
  const m = ctx.state.analysis.model;
  if (!m.ok) return `<div class="sub"><h3>Predicted bug risk</h3><p class="hint">${esc(m.reason)}</p></div>`;
  const parts = m.contrib.get(f.path) || [], st = m.stats.get(f.path);
  const mx = Math.max(1e-9, ...parts.map((p) => Math.abs(p.c)));
  const fixes = st.fixes.slice().sort((a, b) => b.date - a.date);
  return `<div class="sub"><h3 title="${esc(GLOSSARY['Predicted bug risk'])}">Why the risk score is ${Math.round(f.risk * 100)}</h3>
    <p class="hint">Each bar is one measured fact about this file compared with the rest of this repo. Red pushes risk up, blue pulls it down.</p>
    ${parts.slice(0, 6).map((p) => `<div class="why-row"><span>${esc(describe(p.key, st))}</span><i style="width:${(Math.abs(p.c) / mx) * 90}px;background:${p.c > 0 ? 'var(--red)' : 'var(--blue)'}"></i></div>`).join('')}
    ${fixes.length ? `<h3 style="margin-top:12px">Evidence: bug-fix commits on this file</h3><ul class="lst">${fixes.slice(0, 6).map((c) => `<li><a target="_blank" rel="noopener" href="https://github.com/${esc(ctx.state.data.name)}/commit/${esc(c.sha)}">${esc(c.msg)} ↗</a><small><code>${esc(c.sha)}</code> · ${esc(c.author)} · ${new Date(c.date).toISOString().slice(0, 10)} <button class="btn sm" data-origin="${esc(c.sha)}" title="Find the commit that introduced the lines this fix repaired (SZZ)">Where did this bug come from?</button></small><div class="origin" data-origin-out="${esc(c.sha)}">${originCache.has(c.sha) ? originHtml(originCache.get(c.sha)) : ''}</div></li>`).join('')}</ul>` : ''}
  </div>`;
}
/** Make every [data-p] path inside `root` select that building. */
export function linkFiles(root) {
  root.querySelectorAll('[data-p]').forEach((el) => (el.onclick = () => { const k = city.index.get(el.dataset.p); if (k !== undefined) select(k, true); }));
}
