// Risk tab: the bug-risk prediction (with its model card), the files most likely to need a fix next,
// the Proof time machine and where bugs come from.
import { isCode } from '../core/codestats.js';
import { GLOSSARY } from '../core/insights.js';
import { isTestPath } from '../core/scan.js';
import { $, esc, g, linkFiles } from './dom.js';
import { icon } from './icons.js';
import { szzHtml } from './origins.js';
import { showProof } from './proof.js';
import { PRETRAINED } from './scan.js';
import { ctx } from './state.js';

const pct = (v) => (v == null || isNaN(v) ? '–' : (v * 100).toFixed(0) + '%');

export function showRisk() { showModel(); showHotlist(); showProof(); showOrigins(); }
export function showOrigins() { const el = $('originsBox'); if (el && ctx.state) { el.innerHTML = szzHtml(); linkFiles(el); } }

export function showHotlist() {
  const a = ctx.state.analysis, m = a.model;
  const rows = m.ok ? [...a.files].filter((f) => f.risk != null && isCode(f.path) && !isTestPath(f.path)).sort((x, y) => y.risk - x.risk).slice(0, 8)
    : [...a.files].filter((f) => f.churn).sort((x, y) => y.hotspot - x.hotspot).slice(0, 8);
  $('hotlist').innerHTML = `<h3>${icon('target')}${m.ok ? 'Most likely to need a bug fix next' : 'Busiest files'}</h3>
    <p class="hint">${m.ok ? 'Be careful here: review changes twice and add tests first.' : 'Large files that change often; refactoring them pays off most.'}</p>
    <ul class="lst rank">${rows.map((f, i) => `<li><span class="rk">${i + 1}</span><div><span class="f" data-p="${esc(f.path)}">${esc(f.path)}</span>
      <small>${f.churn} commit${f.churn === 1 ? '' : 's'} · ${f.fixes} bug fix${f.fixes === 1 ? '' : 'es'}${f.top[0] ? ` · ask ${esc(f.top[0][0])}` : ''}</small></div>
      ${m.ok ? `<span class="score ${f.risk >= 0.7 ? 'hi' : f.risk >= 0.4 ? 'mid' : ''}" title="Predicted bug risk">${Math.round(f.risk * 100)}</span>` : ''}</li>`).join('')}</ul>`;
  linkFiles($('hotlist'));
}

export function showModel() {
  const m = ctx.state.analysis.model, el = $('model');
  const L = PRETRAINED?.loro;
  const src = m.source === 'pretrained' && PRETRAINED
    ? `Trained on ${PRETRAINED.repos} public projects (${(PRETRAINED.commits || 0).toLocaleString()} commits, ${PRETRAINED.date}) and checked on projects it never saw.`
    : 'Fitted on this repository’s own history (no pre-trained model loaded).';
  const card = m.source === 'pretrained' && L ? `<details class="how"><summary>${icon('info')}Model card: how well it works on projects it never saw</summary>
    <p>Ranking accuracy <b>${L.auc.toFixed(2)}</b>, against ${L.baseAuc.toFixed(2)} for simply picking the most-edited files. Better than that baseline on ${L.beatsBaseline} of ${L.repos || PRETRAINED.repos} projects. Hits in its top 10: ${pct(L.p10)} (baseline ${pct(L.baseP10)}).</p>
    <p class="muted">${esc(PRETRAINED.method || '')}</p>
    ${PRETRAINED.labels ? `<p><b>What counts as a bug:</b> ${esc(PRETRAINED.labels.rule)}${PRETRAINED.labels.confirmedRepos ? ` ${PRETRAINED.labels.confirmedRepos} projects also had GitHub “bug” labels, used as confirmed bugs.` : ''}</p>` : ''}
    ${PRETRAINED.eval?.conf300 ? `<p>Against <b>confirmed bugs only</b> (issues labelled “bug”): ${PRETRAINED.eval.conf300.auc.toFixed(2)} vs ${PRETRAINED.eval.conf300.baseAuc.toFixed(2)} on ${PRETRAINED.eval.conf300.repos} projects.</p>` : ''}
    ${PRETRAINED.eval?.clean100 ? `<p>With only 100 commits of history (no token): ${PRETRAINED.eval.clean100.auc.toFixed(2)} vs ${PRETRAINED.eval.clean100.baseAuc.toFixed(2)}.</p>` : ''}
    <table class="loro"><tr><th>Project it never saw</th><th${g('Ranking accuracy')}>Accuracy</th><th>Baseline</th></tr>${L.perRepo.map((r) =>
      `<tr><td><a href="https://github.com/${esc(r.repo)}" target="_blank" rel="noopener">${esc(r.repo)}</a></td><td class="${r.auc > r.baseAuc ? 'good' : 'bad'}">${r.auc.toFixed(2)}</td><td>${r.baseAuc.toFixed(2)}</td></tr>`).join('')}</table>
    <p>Limits: bug fixes are recognised from commit messages, so projects that don't write “fix” are under-counted. A high score means “likely to need a fix”, never “has a bug”: the Issues tab is for proven problems.</p></details>` : '';
  let html = `<h3>${icon('risk')}Bug-risk prediction</h3><table>
    <tr><td>History analysed</td><td>${m.commits} commit${m.commits === 1 ? '' : 's'}</td></tr>
    <tr><td title="${esc(GLOSSARY['Bug-fix commit'])}">Bug-fix commits found</td><td>${m.fixCount}</td></tr>${m.codeTotal ? `
    <tr><td>Code read for signals</td><td>${m.codeRead} of ${m.codeTotal} code files</td></tr>` : ''}`;
  if (!m.ok) { el.innerHTML = html + `</table><p class="na-box">${esc(m.reason)}</p>`; return; }
  if (m.eval && !isNaN(m.eval.auc)) {
    const e = m.eval, win = e.auc > e.baseAuc + 0.02, weak = +e.auc.toFixed(2) < 0.6;
    html += `<tr><td${g('Ranking accuracy')}>Ranking accuracy here</td><td class="${weak ? 'bad' : win ? 'good' : ''}">${e.auc.toFixed(2)}${weak ? ' · weak' : ''} <small class="muted">most-edited: ${e.baseAuc.toFixed(2)}</small></td></tr>
      <tr><td${g('Hits in top 10')}>Hits in top 10</td><td>${pct(e.p10)} <small class="muted">random: ${pct(e.prevalence)}</small></td></tr></table>
      <p class="hint">Checked on this repository: scored with only the older ${e.trainCommits + e.labelCommits} commits, then compared with the files that really got bug fixes in the newest ${e.testCommits} (${e.positives} did).${weak ? ' <b>Weak result here: treat scores as a rough guide.</b>' : ''}</p>`;
  } else html += `</table><p class="hint">Not enough bug fixes in this history to check the model here (needs 30+ commits and 6+ fixes).</p>`;
  const mx = Math.max(...m.weights.map((w) => Math.abs(w[1])));
  html += `<details class="how"><summary>${icon('info')}What the model looks at</summary><p class="hint">Red raises the risk, blue lowers it. Click a building to see which facts drove its own score.</p>` + m.weights.map(([n, w]) =>
    `<div class="w"><span>${esc(n)}</span><i style="width:${(Math.abs(w) / mx) * 100}px;background:${w > 0 ? 'var(--red)' : 'var(--blue)'}"></i></div>`).join('') + `<p class="hint">${src}</p></details>` + card;
  el.innerHTML = html;
}
