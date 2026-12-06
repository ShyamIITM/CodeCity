// Start tab: a reading order for newcomers and a guided tour.
import { GLOSSARY } from '../core/insights.js';
import { city } from './city.js';
import { $, DAY, esc, status } from './dom.js';
import { linkFiles, select } from './inspector.js';
import { ctx } from './state.js';

export function showStart() {
  const { data, analysis: a, ob } = ctx.state;
  const pct = (v) => (v * 100).toFixed(0) + '%';
  const lc = ob.lastCommit;
  $('tab-start').innerHTML = `
  <section><h3>Welcome to ${esc(data.name)}</h3>
    <p class="hint">New to this codebase? This page is generated from the repo itself: what to read first, how it is organised, and where it is safe to start.</p>
    <table><tr><td>Main languages</td><td>${ob.languages.map(([e, s]) => `${esc(e)} ${pct(s)}`).join(', ')}</td></tr>
    <tr><td>Test code share</td><td>${pct(ob.testShare)}</td></tr>
    <tr><td>Last commit</td><td>${lc ? Math.round((Date.now() - lc.date) / DAY) + ' days ago' : '–'}</td></tr>
    <tr><td>Contributors (sample)</td><td>${a.authors.size}</td></tr></table></section>
  <section><h3>1 · Read these first</h3><ul class="lst">${ob.entries.map((e) => `<li><span class="f" data-p="${esc(e.path)}">${esc(e.path)}</span><small>${esc(e.why)}</small></li>`).join('') || '<li>No README / manifest found in this folder.</li>'}</ul>
    <button id="tour" class="btn block">Take the guided tour →</button></section>
  <section><h3>2 · How the code is organised</h3><ul class="lst">${ob.districts.slice(0, 10).map((d) => `<li><b>${esc(d.name)}${d.name.startsWith("(") ? "" : "/"}</b> — ${esc(d.purpose)}<small>${d.files} files · ${pct(d.share)} of the code${d.recent ? ` · ${d.recent} changed in last 30 days` : ''}</small></li>`).join('')}</ul></section>
  <section><h3>3 · Good first files to read or change</h3><p class="hint">Small, low-risk, actively maintained code — ideal for a first contribution.</p>
    <ul class="lst">${ob.firsts.map((f) => `<li><span class="f" data-p="${esc(f.path)}">${esc(f.path)}</span><small>~${f.loc} lines${f.risk == null ? '' : ` · risk ${Math.round(f.risk * 100)}/100`} · ${f.owners} author${f.owners === 1 ? '' : 's'}</small></li>`).join('') || '<li>Not enough history yet.</li>'}</ul></section>
  <section><h3>4 · Be careful here</h3><p class="hint">Highest predicted bug risk — ask a maintainer before changing.</p>
    <ul class="lst">${[...a.files].sort((x, y) => (y.risk ?? 0) - (x.risk ?? 0) || y.hotspot - x.hotspot).slice(0, 5).map((f) => `<li><span class="f" data-p="${esc(f.path)}">${esc(f.path)}</span><small>${f.risk == null ? `${f.churn} commit${f.churn === 1 ? '' : 's'}` : `risk ${Math.round(f.risk * 100)}/100`} · ask ${esc(f.top[0]?.[0] || '–')}</small></li>`).join('')}</ul>
    <p class="hint">See the Issues tab for problems proven line-by-line.</p></section>
  <section><h3>Glossary</h3><dl class="gl">${Object.entries(GLOSSARY).map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join('')}</dl></section>`;
  linkFiles($('tab-start'));
  $('tour').onclick = tour;
}
export async function tour() {
  const stops = [...ctx.state.ob.entries.slice(0, 3).map((e) => [e.path, e.why]),
    ...ctx.state.ob.districts.slice(0, 3).map((d) => { const f = ctx.state.analysis.files.filter((x) => x.path.slice(ctx.state.data.prefix.length).startsWith(d.name + '/')).sort((x, y) => y.loc - x.loc)[0]; return f && [f.path, `${d.name}/ — ${d.purpose}`]; }).filter(Boolean),
    ...ctx.state.ob.firsts.slice(0, 2).map((f) => [f.path, 'A good first file to read'])];
  for (const [p, why] of stops) {
    const k = city.index.get(p); if (k === undefined) continue;
    select(k, true); status(`Tour · ${why}`);
    await new Promise((r) => setTimeout(r, 2600));
  }
  status('Tour finished — click any building to explore on your own', false, true);
}
