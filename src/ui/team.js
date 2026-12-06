// People tab: who knows what, and knowledge-loss risk.
import { knowledgeLoss } from '../core/insights.js';
import { setFocus } from './city.js';
import { $, ago, esc } from './dom.js';
import { ctx } from './state.js';
import { linkFiles } from './inspector.js';

export function showPeople() {
  const { analysis: a } = ctx.state;
  const rows = ctx.state.people.slice(0, 25).map((p) => {
    const kl = knowledgeLoss(p.name, a);
    return `<li class="person"><div><span class="f" data-a="${esc(p.name)}">${esc(p.name)}</span><small>${p.commits} commits · owns ${p.owns.length} files · last active ${ago(p.last)}</small></div><span class="badge ${kl.share > 0.15 ? 'warn' : ''}" title="Share of active code nobody else knows well">${(kl.share * 100).toFixed(0)}% at risk</span></li>`;
  }).join('');
  const solo = a.files.filter((f) => f.churn >= 4 && f.bus === 1).sort((x, y) => y.churn - x.churn).slice(0, 8);
  $('tab-people').innerHTML = `<section><h3>Who knows what</h3><p class="hint">Click a person to light up the code they own and see what would be orphaned if they left (the "bus factor").</p><ul class="lst">${rows}</ul></section>
    <section id="personOut"></section>
    <section><h3>Single points of failure</h3><p class="hint">Busy files that only one person really knows. Pair-program or document these.</p><ul class="lst">${solo.map((f) => `<li><span class="f" data-p="${esc(f.path)}">${esc(f.path)}</span><small>${f.churn} commits · ${esc(f.top[0][0])} made ${f.top[0][1]}</small></li>`).join('') || '<li>None found — knowledge is well shared.</li>'}</ul></section>`;
  linkFiles($('tab-people'));
  $('tab-people').querySelectorAll('[data-a]').forEach((el) => (el.onclick = () => focusAuthor(el.dataset.a)));
}
export function focusAuthor(name) {
  const a = ctx.state.analysis, kl = knowledgeLoss(name, a);
  const m = new Map();
  for (const f of a.files) if (f.authors.has(name)) m.set(f.path, '#3fb950');
  for (const f of kl.files) m.set(f.path, '#ff2e4c');
  setFocus(m, `${name}: green = touched, red = would be orphaned`);
  $('personOut').innerHTML = `<h3>If ${esc(name)} left tomorrow</h3>
    <p class="big">${kl.files.length} files (${(kl.share * 100).toFixed(0)}% of active code) have no one else who knows them well.</p>
    <ul class="lst">${kl.files.sort((x, y) => y.loc - x.loc).slice(0, 10).map((f) => `<li><span class="f" data-p="${esc(f.path)}">${esc(f.path)}</span><small>~${f.loc} lines · ${f.authors.get(name)}/${f.churn} commits by ${esc(name)}</small></li>`).join('') || '<li>Nothing — knowledge is well shared.</li>'}</ul>`;
  linkFiles($('personOut'));
}
