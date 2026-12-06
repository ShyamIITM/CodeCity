// Issues tab: proven problems grouped by rule, with filters, traced data flows and checklist export.
import { SEV, cweUrl, ruleInfo } from '../core/scan.js';
import { getToken } from '../data/token.js';
import { city, flyTo, restyle } from './city.js';
import { openCode } from './codeViewer.js';
import { $, esc } from './dom.js';
import { applyFindings, countBy, dismissKey, dismissed, fid, visibleFindings } from './scan.js';
import { ctx } from './state.js';

export const SEV_LABEL = { high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
export const CONF_LABEL = { certain: 'Certain', likely: 'Likely', check: 'Needs review' };
export const CONF_HINT = {
  certain: 'The matched code is itself the problem (e.g. a committed key, a parse error, an empty catch).',
  likely: 'A known-dangerous pattern; almost always a real problem, but check the context.',
  check: 'Worth a human look; the pattern can be safe depending on where the value comes from.',
};
export const issueFilter = { sev: new Set(['high', 'medium', 'low']), conf: 'all', q: '' };
export function showIssues() {
  const el = $('tab-issues'); if (!el || !ctx.state?.scan) return;
  const sc = ctx.state.scan, all = visibleFindings();
  const c = countBy(all);
  const list = all.filter((x) => issueFilter.sev.has(x.sev) && (issueFilter.conf === 'all' || (issueFilter.conf === 'certain' ? x.conf === 'certain' : x.conf !== 'check'))
    && (!issueFilter.q || (x.file + ' ' + (ruleInfo(x.rule)?.title || '') + ' ' + (x.detail || '')).toLowerCase().includes(issueFilter.q)));
  const groups = new Map();
  for (const x of list) { const g = groups.get(x.rule) || []; g.push(x); groups.set(x.rule, g); }
  const ordered = [...groups.entries()].sort((a, b) => SEV[b[1][0].sev] - SEV[a[1][0].sev] || b[1].length - a[1].length);
  const pct = sc.total ? Math.round((sc.scanned / sc.total) * 100) : 100;
  const depLine = { pending: 'Dependency check waits for the scan…', checking: `Checking ${sc.deps.count} dependencies against OSV.dev…`, none: 'No dependency lockfiles/manifests found.',
    ok: `${sc.deps.count} dependencies checked against the OSV.dev vulnerability database: ${sc.deps.vulns} known vulnerabilit${sc.deps.vulns === 1 ? 'y' : 'ies'}.`,
    error: `Dependency check unavailable (${esc(sc.deps.error || '')}). You can check manually at <a target="_blank" rel="noopener" href="https://osv.dev">osv.dev</a>.`,
    demo: 'Dependency vulnerability lookup runs on real repositories only.' }[sc.deps.status];
  const scrollTop = el.scrollTop;
  el.innerHTML = `
  <section>
    <h3>Proven issues · ${esc(ctx.state.data.name)}</h3>
    <div class="tiles four">
      ${['high', 'medium', 'low', 'info'].map((k) => `<button class="tile sevtile ${k} ${issueFilter.sev.has(k) ? 'on' : ''}" data-sev="${k}"><div class="v">${c[k]}</div><div class="k">${SEV_LABEL[k]}</div></button>`).join('')}
    </div>
    ${sc.done ? `<p class="hint">Scanned ${sc.scanned} file${sc.scanned === 1 ? '' : 's'}${sc.failed ? ` (${sc.failed} could not be read)` : ''}${sc.skipped ? ` · ${sc.skipped} skipped (binary/vendored or over limit)` : ''}. Every item below shows the exact line and the public rule (CWE) it breaks.${sc.ast?.size ? ` ${sc.ast.size} files were fully parsed with Tree-sitter${sc.commentDropped ? `; ${sc.commentDropped} pattern match${sc.commentDropped === 1 ? ' was' : 'es were'} dropped because the parser confirmed ${sc.commentDropped === 1 ? 'it was' : 'they were'} inside comments` : ''}.${sc.traced ? ` ${sc.traced} issue${sc.traced === 1 ? ' was' : 's were'} confirmed by tracing user input step by step to a dangerous call (taint tracking).` : ''}` : ''}</p>`
      : sc.total ? `<div class="prog"><i style="width:${pct}%"></i></div><p class="hint">Scanning ${sc.scanned} / ${sc.total} files…</p>` : `<p class="hint">${ctx.state.data.private && !getToken() ? 'Add a token to scan this private repo.' : 'Nothing to scan.'}</p>`}
    <p class="hint">${depLine}</p>
    <div class="filters">
      <input id="issueQ" placeholder="Filter by file or rule…" value="${esc(issueFilter.q)}">
      <select id="issueConf"><option value="all">All confidence</option><option value="likely">Certain + likely</option><option value="certain">Certain only</option></select>
    </div>
    <div class="conf-key">${Object.entries(CONF_LABEL).map(([k, l]) => `<span class="conf ${k}" title="${esc(CONF_HINT[k])}">${l}</span>`).join('')}<span class="muted">hover for meaning</span></div>
  </section>
  ${ordered.length ? ordered.map(([rid, xs]) => {
    const r = ruleInfo(rid) || { title: rid, why: '', fix: '' };
    return `<section class="rule">
      <div class="rule-head"><span class="pill sev-${xs[0].sev}">${SEV_LABEL[xs[0].sev]}</span><span class="conf ${xs[0].conf}" title="${esc(CONF_HINT[xs[0].conf])}">${CONF_LABEL[xs[0].conf]}</span><b>${esc(r.title)}</b><span class="count">${xs.length}</span></div>
      <p class="why"><b>Why it matters:</b> ${esc(r.why)}</p>
      <p class="why"><b>How to fix:</b> ${esc(r.fix)}${r.cwe ? ` <a target="_blank" rel="noopener" href="${cweUrl(r.cwe)}">CWE-${r.cwe} ↗</a>` : ''}</p>
      <ul class="occ">${xs.slice(0, 40).map((x) => `<li>
        <div class="loc"><span class="f" data-open="${esc(x.file)}" data-line="${x.line}">${esc(x.file)}${x.line ? ':' + x.line : ''}</span><button class="x" data-dismiss="${esc(fid(x))}" title="Mark as not a problem">Not a problem</button></div>
        ${x.flow ? flowHtml(x) : x.snippet ? `<code class="snip">${esc(x.snippet)}</code>` : ''}
        ${x.detail && !x.flow ? `<small>${x.advisory ? `<a target="_blank" rel="noopener" href="https://osv.dev/vulnerability/${esc(x.advisory)}">${esc(x.detail)} ↗</a>` : esc(x.detail)}</small>` : ''}</li>`).join('')}
        ${xs.length > 40 ? `<li class="muted">…and ${xs.length - 40} more (filter by file to narrow down)</li>` : ''}</ul>
    </section>`;
  }).join('') : `<section><div class="empty"><b>✓</b>${sc.done ? 'No issues match these filters.' : 'Nothing found yet…'}</div></section>`}
  ${dismissed().size ? `<section><button id="undismiss" class="btn sm">Restore ${dismissed().size} dismissed item(s)</button></section>` : ''}
  <section><div class="grid2"><button id="issuesCopy" class="btn">Copy as GitHub checklist</button><button id="issuesColor" class="btn">Colour city by issues</button></div></section>`;
  el.scrollTop = scrollTop;
  $('issueConf').value = issueFilter.conf;
  $('issueConf').onchange = (e) => { issueFilter.conf = e.target.value; showIssues(); };
  $('issueQ').oninput = (e) => { issueFilter.q = e.target.value.toLowerCase(); clearTimeout(showIssues.t); showIssues.t = setTimeout(() => { showIssues(); $('issueQ').focus(); $('issueQ').setSelectionRange(99, 99); }, 250); };
  el.querySelectorAll('[data-sev]').forEach((b) => (b.onclick = () => { const k = b.dataset.sev; issueFilter.sev.has(k) ? issueFilter.sev.delete(k) : issueFilter.sev.add(k); showIssues(); }));
  el.querySelectorAll('[data-open]').forEach((s2) => (s2.onclick = () => { const k = city.index.get(s2.dataset.open); if (k !== undefined) { ctx.selected = k; restyle(); flyTo(k); } openCode(s2.dataset.open, +s2.dataset.line); }));
  el.querySelectorAll('[data-dismiss]').forEach((b) => (b.onclick = () => { const d = dismissed(); d.add(b.dataset.dismiss); localStorage.setItem(dismissKey(), JSON.stringify([...d])); applyFindings(); showIssues(); }));
  if ($('undismiss')) $('undismiss').onclick = () => { localStorage.removeItem(dismissKey()); applyFindings(); showIssues(); };
  $('issuesColor').onclick = () => { $('colorBy').value = 'issues'; restyle(); };
  $('issuesCopy').onclick = () => {
    const md = [`## CodeCity proven issues — ${ctx.state.data.name}`, '', ...ordered.flatMap(([rid, xs]) => {
      const r = ruleInfo(rid); return [`### ${SEV_LABEL[xs[0].sev]}: ${r.title} (${xs.length})`, `${r.why} **Fix:** ${r.fix}${r.cwe ? ` ([CWE-${r.cwe}](${cweUrl(r.cwe)}))` : ''}`, '',
        ...xs.map((x) => `- [ ] \`${x.file}${x.line ? ':' + x.line : ''}\`${x.detail ? ' — ' + x.detail : ''}${x.flow ? '\n' + x.flow.map((st) => `  - line ${st.line}: ${st.note}`).join('\n') : ''}`), ''];
    })].join('\n');
    navigator.clipboard?.writeText(md); $('issuesCopy').textContent = '✓ Copied';
  };
  // tab badge
  const b = document.querySelector('#tabs [data-tab=issues] .badge');
  if (b) { const hi = c.high + c.medium; b.textContent = hi || ''; b.hidden = !hi; }
}
/** A traced data flow: where the untrusted value enters, each place it is copied, and the dangerous call. */
export function flowHtml(x) {
  return `<ol class="flow">${x.flow.map((s, i) => `<li class="${i === 0 ? 'src' : i === x.flow.length - 1 ? 'sink' : ''}">
    <span class="f" data-open="${esc(x.file)}" data-line="${s.line}">line ${s.line}</span> <small>${esc(s.note)}</small><code class="snip">${esc(s.code)}</code></li>`).join('')}</ol>`;
}
