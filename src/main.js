// Entry point: wires the header form, examples and token settings, and runs an analysis.
import { demoData } from './data/demo.js';
import { gh, loadRepo, parseRepo } from './data/github.js';
import { getToken, setTokenUser, updateTokenState } from './data/token.js';
import { analyse } from './ui/analysis.js';
import { buildCity, city, camera, controls, fitCamera, renderer, resize, restyle, scene, setupTimeline } from './ui/city.js';
import { $, showError, showLoader, status } from './ui/dom.js';
import { select } from './ui/inspector.js';
import { showArch, showModel, showStats } from './ui/overview.js';
import { pretrainedReady, startScan } from './ui/scan.js';
import { ctx } from './ui/state.js';
import { showExtras, showTab } from './ui/tabs.js';

export let busy = false;
export async function run(repoStr, path, demo) {
  if (busy) return;
  busy = true; $('build').disabled = true; $('errorCard').hidden = true;
  try {
    const token = getToken();
    let data;
    if (demo) data = demoData();
    else {
      const ref = parseRepo(repoStr);
      if (ref.path && !path) { path = ref.path; $('path').value = path; }
      $('repo').value = `github.com/${ref.owner}/${ref.repo}`;
      showLoader(`Connecting to ${ref.owner}/${ref.repo}…`, 0.01);
      data = await loadRepo(ref, path, token, showLoader);
    }
    showLoader('Building the city…', 1);
    await pretrainedReady;
    await new Promise((r) => setTimeout(r, 30));
    ctx.state = { data, analysis: analyse(data) }; ctx.selected = -1;
    ctx.focus = null; $('focusBar').hidden = true;
    ctx.state.scan = null; ctx.scanRun++;
    setupTimeline(); buildCity(); showStats(); showArch(); showModel(); select(-1); showExtras(); showTab('city');
    startScan();
    $('loader').hidden = true;
    status(`${data.name}: ${ctx.state.analysis.files.length} files, ${data.commits.length} commits${data.partial ? ' (stopped early — GitHub limit reached; add a token for more)' : ''}`, !!data.partial, !data.partial);
    if (!demo) history.replaceState(null, '', `#${data.name}${path ? ':' + path : ''}`);
    if (!demo && token) gh('/user', token).then((u) => setTokenUser(u.login)).catch(() => {});
  } catch (e) { console.warn(e); showError(e); }
  finally { busy = false; $('build').disabled = false; }
}
$('form').onsubmit = (e) => { e.preventDefault(); run($('repo').value, $('path').value.trim()); };
$('examples').onchange = (e) => {
  const v = e.target.value; e.target.value = ''; if (!v) return;
  if (v === 'demo') { $('repo').value = ''; $('path').value = ''; return run('', '', true); }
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
  }
  controls.update(); renderer.render(scene, camera);
});
$('errRetry').onclick = () => $('form').requestSubmit();
$('errDemo').onclick = () => run('', '', true);
$('errToken').onclick = (e) => { e.stopPropagation(); $('errorCard').hidden = true; $('settings').open = true; setTimeout(() => $('token').focus(), 50); };
$('repo').addEventListener('paste', () => setTimeout(() => { if ($('repo').value.trim()) $('form').requestSubmit(); }, 0));
(() => { const t = localStorage.getItem('cc:token') || sessionStorage.getItem('cc:token'); if (t) { $('token').value = t; $('remember').checked = !!localStorage.getItem('cc:token'); } updateTokenState(); })();
$('token').oninput = () => { updateTokenState(); setTokenUser(''); };
$('remember').onchange = () => { if (!$('remember').checked) localStorage.removeItem('cc:token'); else if ($('token').value.trim()) localStorage.setItem('cc:token', $('token').value.trim()); };
$('clearToken').onclick = () => { $('token').value = ''; sessionStorage.removeItem('cc:token'); localStorage.removeItem('cc:token'); $('remember').checked = false; updateTokenState(); };
$('tokenGo').onclick = () => { getToken(); $('settings').open = false; updateTokenState(); if ($('repo').value.trim()) $('form').requestSubmit(); };
export const h = decodeURIComponent(location.hash.slice(1));
if (h) { const [r, p = ''] = h.split(':'); $('repo').value = r; $('path').value = p; run(r, p); }
else run('', '', true);

// search
$('search').onkeydown = (e) => {
  if (e.key !== 'Enter' || !ctx.state) return;
  const raw = $('search').value.trim();
  if (/github\.com[/:]|^https?:\/\//i.test(raw)) { $('search').value = ''; $('repo').value = raw; $('path').value = ''; return run(raw, ''); }
  const q = raw.toLowerCase(); if (!q) return;
  const hit = ctx.state.analysis.files.find((f) => f.path.toLowerCase() === q) || ctx.state.analysis.files.find((f) => f.path.toLowerCase().includes(q));
  if (hit) select(city.index.get(hit.path), true); else status(`No file matching "${q}".`, true);
};
