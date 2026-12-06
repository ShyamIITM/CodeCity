// Entry point: wires the header, the views and the event bus, and runs an analysis.
import { onboarding, people } from './core/insights.js';
import { gh, loadRepo, parseRepo } from './data/github.js';
import { getToken, setTokenUser, updateTokenState } from './data/token.js';
import { analyse } from './ui/analysis.js';
import { emit, on } from './ui/bus.js';
import { buildCity, camera, controls, fitCamera, renderer, resize, restyle, scene, setupTimeline, takeDirty } from './ui/city.js';
import { $, esc, showLoader, showTab, status } from './ui/dom.js';
import './ui/export.js';
import { hydrateIcons } from './ui/icons.js';
import './ui/inspector.js';
import { showIssues } from './ui/issues.js';
import { showArch, showDeep, showNew, showPlan, showStats } from './ui/overview.js';
import './ui/review.js';
import { showOrigins, showRisk } from './ui/risk.js';
import { pretrainedReady, startScan } from './ui/scan.js';
import { ctx } from './ui/state.js';
import { showPeople } from './ui/team.js';

hydrateIcons();
document.querySelectorAll('#tabs button').forEach((b) => (b.onclick = () => showTab(b.dataset.tab)));

// views follow the analysis as it progresses
on('scan:progress', () => { showIssues(); showPlan(); showDeep(); });
on('findings', () => { showIssues(); if (ctx.state.scan?.done) showPlan(); });
on('scan:done', () => { showIssues(); showPlan(); showDeep(); });
on('risk', () => { showArch(); showDeep(); showRisk(); });
on('szz', () => { showOrigins(); showDeep(); });

/** Everything that depends only on the history (not on the code scan). */
function showExtras() {
  const { data, analysis: a } = ctx.state;
  ctx.state.ob = onboarding(data, a); ctx.state.people = people(data, a);
  $('filelist').innerHTML = a.files.map((f) => `<option value="${esc(f.path)}">`).join('');
  ctx.proofIdx = null; if (ctx.szz?.repo !== data.name) ctx.szz = null;
  showNew(); showPeople(); showRisk(); $('prOut').innerHTML = '';
}

function showError(e) {
  $('loader').hidden = true;
  $('errTitle').textContent = e.title || 'Something went wrong';
  $('errDetail').textContent = e.detail || e.message || '';
  const lk = $('errLink'); lk.hidden = !e.link; if (e.link) { lk.href = e.link[0]; lk.textContent = e.link[1] + ' ↗'; }
  $('errToken').hidden = e.kind !== 'token' && !/limit|private/i.test(e.title || '');
  $('errToken').textContent = getToken() ? 'Change token' : 'Add a GitHub token';
  $('errorCard').hidden = false;
}

export let busy = false;
export async function run(repoStr, path) {
  if (busy) return;
  busy = true; $('build').disabled = true; $('errorCard').hidden = true;
  try {
    const token = getToken();
    const ref = parseRepo(repoStr);
    if (ref.path && !path) { path = ref.path; $('path').value = path; }
    $('repo').value = `github.com/${ref.owner}/${ref.repo}`;
    showLoader(`Connecting to ${ref.owner}/${ref.repo}…`, 0.01);
    const data = await loadRepo(ref, path, token, showLoader);
    showLoader('Building the city…', 1);
    if (document.body.classList.contains('empty')) { document.body.classList.remove('empty'); resize(); }
    await pretrainedReady;
    await new Promise((r) => setTimeout(r, 30));
    ctx.state = { data, analysis: analyse(data) }; ctx.selected = -1;
    ctx.focus = null; $('focusBar').hidden = true;
    ctx.state.scan = null; ctx.scanRun++;
    setupTimeline(); buildCity(); showStats(); showArch(); emit('select', -1); showExtras(); showTab('overview');
    startScan(); showPlan(); showDeep();
    $('loader').hidden = true; $('welcome').hidden = true;
    status(`${data.name}: ${ctx.state.analysis.files.length} files, ${data.commits.length} commits${data.partial ? ' (stopped early — GitHub limit reached; add a token for more)' : ''}`, !!data.partial, !data.partial);
    history.replaceState(null, '', `#${data.name}${path ? ':' + path : ''}`);
    if (token) gh('/user', token).then((u) => setTokenUser(u.login)).catch(() => {});
  } catch (e) { console.warn(e); showError(e); }
  finally { busy = false; $('build').disabled = false; }
}
$('form').onsubmit = (e) => { e.preventDefault(); run($('repo').value, $('path').value.trim()); };
$('examples').onchange = (e) => {
  const v = e.target.value; e.target.value = ''; if (!v) return;
  const [r, p] = v.split('|'); $('repo').value = r; $('path').value = p; run(r, p);
};
document.addEventListener('click', (e) => { if (!$('settings').contains(e.target)) $('settings').open = false; });
['colorBy', 'heightBy', 'coupling'].forEach((id) => ($(id).onchange = restyle));
$('topDown').onchange = () => { restyle(); fitCamera(); };
resize();
renderer.setAnimationLoop(() => {
  if (ctx.tween) {
    ctx.tween.t = Math.min(1, ctx.tween.t + 0.04); const e = 1 - (1 - ctx.tween.t) ** 3;
    controls.target.lerpVectors(ctx.tween.t0, ctx.tween.t1, e); camera.position.lerpVectors(ctx.tween.p0, ctx.tween.p1, e);
    if (ctx.tween.t >= 1) ctx.tween = null;
    controls.update(); takeDirty(); renderer.render(scene, camera); return;
  }
  // controls.update() is true while the camera moves (dragging, zooming, damping)
  if (controls.update() | takeDirty()) renderer.render(scene, camera);
});
$('errRetry').onclick = () => $('form').requestSubmit();
$('errToken').onclick = (e) => { e.stopPropagation(); $('errorCard').hidden = true; $('settings').open = true; setTimeout(() => $('token').focus(), 50); };
$('repo').addEventListener('paste', () => setTimeout(() => { if ($('repo').value.trim()) $('form').requestSubmit(); }, 0));
(() => { const t = localStorage.getItem('cc:token') || sessionStorage.getItem('cc:token'); if (t) { $('token').value = t; $('remember').checked = !!localStorage.getItem('cc:token'); } updateTokenState(); })();
$('token').oninput = () => { updateTokenState(); setTokenUser(''); };
$('remember').onchange = () => { if (!$('remember').checked) localStorage.removeItem('cc:token'); else if ($('token').value.trim()) localStorage.setItem('cc:token', $('token').value.trim()); };
$('clearToken').onclick = () => { $('token').value = ''; sessionStorage.removeItem('cc:token'); localStorage.removeItem('cc:token'); $('remember').checked = false; updateTokenState(); };
$('tokenGo').onclick = () => { getToken(); $('settings').open = false; updateTokenState(); if ($('repo').value.trim()) $('form').requestSubmit(); };
export const h = decodeURIComponent(location.hash.slice(1));
if (h) { const [r, p = ''] = h.split(':'); $('repo').value = r; $('path').value = p; run(r, p); }
else { document.body.classList.add('empty'); $('welcome').hidden = false; }
document.querySelectorAll('#welcome [data-repo]').forEach((b) => (b.onclick = () => { $('repo').value = b.dataset.repo; $('path').value = ''; run(b.dataset.repo, ''); }));

// search
$('search').onkeydown = (e) => {
  if (e.key !== 'Enter' || !ctx.state) return;
  const raw = $('search').value.trim();
  if (/github\.com[/:]|^https?:\/\//i.test(raw)) { $('search').value = ''; $('repo').value = raw; $('path').value = ''; return run(raw, ''); }
  const q = raw.toLowerCase(); if (!q) return;
  const hit = ctx.state.analysis.files.find((f) => f.path.toLowerCase() === q) || ctx.state.analysis.files.find((f) => f.path.toLowerCase().includes(q));
  if (hit) emit('selectPath', hit.path); else status(`No file matching "${q}".`, true);
};
