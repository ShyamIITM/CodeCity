// Side-panel tab switching.
import { onboarding, people } from '../core/insights.js';
import { $, esc } from './dom.js';
import { showReport } from './export.js';
import { showProof } from './proof.js';
import { showStart } from './start.js';
import { ctx } from './state.js';
import { showPeople } from './team.js';

export function showTab(name) {
  document.querySelectorAll('#tabs button').forEach((b) => b.classList.toggle('on', b.dataset.tab === name));
  document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('on', t.id === 'tab-' + name));
}
document.querySelectorAll('#tabs button').forEach((b) => (b.onclick = () => showTab(b.dataset.tab)));
export function showExtras() {
  const { data, analysis: a } = ctx.state;
  ctx.state.ob = onboarding(data, a); ctx.state.people = people(data, a);
  $('filelist').innerHTML = a.files.map((f) => `<option value="${esc(f.path)}">`).join('');
  ctx.proofIdx = null; showStart(); showPeople(); showReport(); showProof(); $('prOut').innerHTML = '';
}
