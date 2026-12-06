// The 3D city: Three.js scene, colours, legends, co-change arcs, camera, picking and the history timeline.
import * as THREE from 'three';
import { OrbitControls } from '../../vendor/OrbitControls.js';
import { $, DAY, esc } from './dom.js';
import { emit } from './bus.js';
import { icon } from './icons.js';
import { buildTree, layout } from './layout.js';
import { ctx } from './state.js';

export const view = $('view');
export const renderer = new THREE.WebGLRenderer({ antialias: true, preserveDrawingBuffer: true });
renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
view.appendChild(renderer.domElement);
export const scene = new THREE.Scene();
scene.background = new THREE.Color(0x0d1117);
scene.fog = new THREE.Fog(0x0d1117, 400, 1400);
export const persp = new THREE.PerspectiveCamera(45, 1, 0.5, 5000);
export const ortho = new THREE.OrthographicCamera(-1, 1, 1, -1, -1000, 5000);
export let camera = persp;
export let controls = new OrbitControls(camera, renderer.domElement);
scene.add(new THREE.HemisphereLight(0xbfd4ff, 0x202030, 1.2));
export const sun = new THREE.DirectionalLight(0xffffff, 1.4);
sun.position.set(200, 400, 150);
scene.add(sun);
export let city = null;
// Draw only when something changed: an idle city costs no CPU or battery, and the scan workers get the cores.
let dirty = true;
export const requestRender = () => { dirty = true; };
export const takeDirty = () => { const d = dirty; dirty = false; return d; };
export const SIZE = 400;
export function resize() {
  const w = view.clientWidth, h = view.clientHeight; renderer.setSize(w, h);
  persp.aspect = w / h; persp.updateProjectionMatrix(); dirty = true;
  const s = SIZE * 0.62; ortho.left = -s * w / h; ortho.right = s * w / h; ortho.top = s; ortho.bottom = -s; ortho.updateProjectionMatrix();
}
addEventListener('resize', resize);
export const ramps = {
  hotspot: ['#2d6a4f', '#f4d35e', '#e63946'], churn: ['#1d3557', '#457b9d', '#f1faee'],
  age: ['#f0883e', '#9ecae1', '#3a4a6b'], owners: ['#e63946', '#f4d35e', '#52b788'],
  risk: ['#1f6f8b', '#c9a227', '#ff2e4c'], heat: ['#2a3140', '#f0883e', '#fff3b0'],
};
export const ISSUE_COL = { none: '#2f7d5b', info: '#4c6a88', low: '#c9a227', medium: '#f0883e', high: '#ff2e4c', pending: '#3a4250' };
export const NA_COL = '#3a4250';
export const rampColor = (name, t) => {
  const r = ramps[name].map((c) => new THREE.Color(c)); t = Math.max(0, Math.min(1, t));
  return t < 0.5 ? r[0].clone().lerp(r[1], t * 2) : r[1].clone().lerp(r[2], (t - 0.5) * 2);
};
export function metricT(f, by) {
  const a = ctx.state.analysis;
  if (by === 'risk') return f.risk ?? -1;
  if (by === 'hotspot') return f.hotspot;
  if (by === 'churn') return Math.log1p(f.churn) / Math.log1p(a.maxChurn);
  if (by === 'age') return f.last ? (Date.now() - f.last) / (Date.now() - a.oldest + 1) : 1;
  if (by === 'owners') return f.churn ? Math.min(1, (f.bus - 1) / 3) : 0.5;
}
export const MODULE_COL = ['#4e79a7', '#f28e2b', '#59a14f', '#e15759', '#b07aa1', '#edc948', '#76b7b2', '#ff9da7', '#9c755f', '#bab0ac', '#86bcb6', '#d4a6c8'];
export const modLabel = (m) => `${m.name.split('/').slice(-2).join('/')} · ${m.hub.startsWith(m.name + '/') ? m.hub.slice(m.name.length + 1) : m.hub.split('/').slice(-2).join('/')}`;
export function legend(by) {
  if (by === 'module') {
    const A = ctx.state.analysis.arch;
    $('legend').innerHTML = !A ? `<div class="t">Modules</div><div class="na">Appears when the code scan finishes (it needs the imports).</div>`
      : `<div class="t">Modules found from imports + co-changes</div><div class="chips">${A.modules.slice(0, 8).map((m, i) => `<span><i style="background:${MODULE_COL[i % MODULE_COL.length]}"></i>${esc(modLabel(m))}</span>`).join('')}<span><i style="background:#2a313b"></i>not linked</span></div>`;
    return;
  }
  if (by === 'issues') {
    const sc = ctx.state.scan, done = sc && sc.done;
    $('legend').innerHTML = `<div class="t">Proven issues${done ? '' : ' · scanning…'}</div><div class="chips">${[['high', 'High'], ['medium', 'Medium'], ['low', 'Low'], ['info', 'Info'], ['none', 'None found'], ['pending', 'Not scanned']].map(([k, l]) => `<span><i style="background:${ISSUE_COL[k]}"></i>${l}</span>`).join('')}</div>`;
    return;
  }
  if (by === 'risk' && !ctx.state.analysis.model.ok) {
    $('legend').innerHTML = `<div class="t">Predicted bug risk</div><div class="na">No prediction — ${ctx.state.analysis.model.commits} commit${ctx.state.analysis.model.commits === 1 ? '' : 's'} is too little history. See “Proven issues”.</div>`;
    return;
  }
  const lbl = { heat: ['quiet', 'just changed'], risk: ['low', 'high'], hotspot: ['cold', 'hot'], churn: ['0', `${ctx.state.analysis.maxChurn}`], age: ['recent', 'old'], owners: ['1 owner', '4+ owners'] }[by];
  const title = { heat: 'Recent activity', risk: 'Predicted bug risk', hotspot: 'Hotspot (churn × size)', churn: 'Commits', age: 'Last change', owners: 'Bus factor' }[by];
  $('legend').innerHTML = `<div class="t">${title}</div><div class="bar" style="background:linear-gradient(90deg,${ramps[by].join(',')})"></div><div class="ends"><span>${lbl[0]}</span><span>${lbl[1]}</span></div>`;
}
export function buildCity() {
  if (city) { scene.remove(city.group); city.group.traverse((o) => { o.geometry?.dispose(); o.material?.dispose?.(); }); }
  const { analysis, data } = ctx.state;
  const tree = buildTree(analysis.files, data.prefix);
  const plots = [], lots = [];
  layout(tree, -SIZE / 2, -SIZE / 2, SIZE, SIZE, 0, plots, lots);
  const group = new THREE.Group(); const box = new THREE.BoxGeometry(1, 1, 1); box.translate(0, 0.5, 0);
  // districts
  const pm = new THREE.InstancedMesh(box, new THREE.MeshLambertMaterial(), plots.length);
  const m4 = new THREE.Matrix4(), col = new THREE.Color();
  plots.forEach((p, i) => {
    m4.makeScale(p.w, 0.6, p.h).setPosition(p.x + p.w / 2, p.depth * 0.6, p.y + p.h / 2);
    pm.setMatrixAt(i, m4); pm.setColorAt(i, col.setHSL(0.6, 0.15, 0.12 + p.depth * 0.05));
  });
  group.add(pm);
  // buildings
  const bm = new THREE.InstancedMesh(box, new THREE.MeshLambertMaterial(), lots.length);
  group.add(bm);
  const cone = new THREE.ConeGeometry(0.6, 1, 4); cone.translate(0, 0.5, 0); cone.rotateX(Math.PI);  cone.translate(0, 1, 0);
  const mk = new THREE.InstancedMesh(cone, new THREE.MeshBasicMaterial(), lots.length);
  mk.raycast = () => {}; group.add(mk);
  const maxLoc = Math.max(...lots.map((l) => l.f.loc)), maxChurn = analysis.maxChurn;
  const depthOf = new Map(); plots.forEach((p) => p.node.files.forEach((f) => depthOf.set(f.path, p.depth)));
  lots.forEach((l) => {
    const m = Math.min(l.w, l.h) * 0.12;
    l.bw = Math.max(0.3, l.w - 2 * m); l.bd = Math.max(0.3, l.h - 2 * m);
    l.cx = l.x + l.w / 2; l.cz = l.y + l.h / 2; l.base = (depthOf.get(l.f.path) + 1) * 0.6;
  });
  city = { group, bm, mk, lots, plots, arcs: null, maxLoc, maxChurn, index: new Map(lots.map((l, i) => [l.f.path, i])) };
  scene.add(group); dirty = true;
  restyle();
  fitCamera();
}
export function restyle() {
  if (!city) return;
  const hb = $('heightBy').value, flat = $('topDown').checked;
  const tl = ctx.state.analysis.timeline, T = timeIdx(), live = T < tl.length - 1;
  const by = live ? 'heat' : $('colorBy').value;
  const tDate = tl[T]?.date ?? Date.now(), halfLife = Math.max(DAY, (tl.at(-1)?.date - tl[0]?.date) * 0.04 || DAY);
  const m4 = new THREE.Matrix4();
  city.lots.forEach((l, i) => {
    const f = l.f;
    let n = f.touch.length, heat = 0;
    if (live) { n = upTo(f.touch, T); heat = n ? Math.exp(-(tDate - tl[f.touch[n - 1]].date) / halfLife) : 0; }
    const t = hb === 'loc' ? Math.log1p(f.loc) / Math.log1p(city.maxLoc) : Math.log1p(n) / Math.log1p(city.maxChurn);
    const hidden = live && f.born > T;
    l.ht = hidden ? 0.001 : flat ? 0.8 : 1 + t * 90;
    m4.makeScale(hidden ? 0.001 : l.bw, l.ht, hidden ? 0.001 : l.bd).setPosition(l.cx, l.base, l.cz);
    city.bm.setMatrixAt(i, m4);
    let c;
    if (live) c = rampColor('heat', heat);
    else if (by === 'issues') c = new THREE.Color(ISSUE_COL[!f.issues ? 'pending' : f.issues.max || 'none']);
    else if (by === 'risk' && f.risk == null) c = new THREE.Color(NA_COL);
    else if (by === 'module') { const m = ctx.state.analysis.arch?.moduleOf.get(f.path); c = new THREE.Color(m == null ? '#2a313b' : MODULE_COL[m % MODULE_COL.length]); }
    else c = rampColor(by, metricT(f, by));
    // roof marker for files with high/medium proven issues
    const mk = !live && f.issues && (f.issues.high || f.issues.medium);
    m4.makeScale(mk ? Math.min(l.bw, l.bd) * 0.5 : 0.0001, mk ? 3 : 0.0001, mk ? Math.min(l.bw, l.bd) * 0.5 : 0.0001).setPosition(l.cx, l.base + l.ht + 0.6, l.cz);
    city.mk.setMatrixAt(i, m4);
    city.mk.setColorAt(i, new THREE.Color(f.issues?.high ? ISSUE_COL.high : ISSUE_COL.medium));
    if (ctx.focus && !live) { const fc = ctx.focus.get(f.path); if (fc) c.set(fc); else c.multiplyScalar(0.16); }
    if (i === ctx.selected) c.set('#ffffff');
    city.bm.setColorAt(i, c);
  });
  city.bm.instanceMatrix.needsUpdate = true; city.bm.instanceColor.needsUpdate = true; dirty = true;
  city.mk.instanceMatrix.needsUpdate = true; if (city.mk.instanceColor) city.mk.instanceColor.needsUpdate = true;
  city.bm.computeBoundingSphere();
  legend(by);
  if (!live || !playing) drawArcs();
}
export const upTo = (arr, T) => { let lo = 0, hi = arr.length; while (lo < hi) { const m = (lo + hi) >> 1; arr[m] <= T ? (lo = m + 1) : (hi = m); } return lo; };
export const timeIdx = () => Math.min(+$('time').value, (ctx.state?.analysis.timeline.length || 1) - 1);
export function drawArcs() {
  dirty = true;
  if (city.arcs) { city.group.remove(city.arcs); city.arcs.geometry.dispose(); city.arcs = null; }
  if (!$('coupling').checked) return;
  const pts = [], colors = [];
  const only = ctx.selected >= 0 ? city.lots[ctx.selected].f.path : null;
  for (const c of ctx.state.analysis.coupling) {
    if (only && c.a !== only && c.b !== only) continue;
    const A = city.lots[city.index.get(c.a)], B = city.lots[city.index.get(c.b)]; if (!A || !B) continue;
    const p0 = new THREE.Vector3(A.cx, A.base + A.ht, A.cz), p2 = new THREE.Vector3(B.cx, B.base + B.ht, B.cz);
    const mid = p0.clone().add(p2).multiplyScalar(0.5); mid.y += 20 + p0.distanceTo(p2) * 0.35;
    const curve = new THREE.QuadraticBezierCurve3(p0, mid, p2).getPoints(24);
    const cc = new THREE.Color().setHSL(0.8 - c.deg * 0.3, 1, 0.6);
    for (let i = 0; i < curve.length - 1; i++) { pts.push(curve[i], curve[i + 1]); colors.push(cc.r, cc.g, cc.b, cc.r, cc.g, cc.b); }
  }
  if (!pts.length) return;
  const g = new THREE.BufferGeometry().setFromPoints(pts);
  g.setAttribute('color', new THREE.Float32BufferAttribute(colors, 3));
  city.arcs = new THREE.LineSegments(g, new THREE.LineBasicMaterial({ vertexColors: true, transparent: true, opacity: 0.8 }));
  city.group.add(city.arcs);
}
export function flyTo(i) {
  const l = city.lots[i]; if (!l) return;
  const t1 = new THREE.Vector3(l.cx, l.base + l.ht / 2, l.cz);
  const dir = camera.position.clone().sub(controls.target).normalize();
  const dist = $("topDown").checked ? 800 : 160 + l.ht * 2;
  const p1 = $('topDown').checked ? new THREE.Vector3(l.cx, 800, l.cz + 0.01) : t1.clone().add(dir.multiplyScalar(dist));
  ctx.tween = { t: 0, t0: controls.target.clone(), t1, p0: camera.position.clone(), p1 };
  if ($('topDown').checked) { camera.zoom = 3; camera.updateProjectionMatrix(); }
}
export function setFocus(map, label) {
  ctx.focus = map; $('focusBar').hidden = !map; $('focusLabel').textContent = label || ''; restyle();
}
$('clearFocus').onclick = () => setFocus(null);
export function fitCamera() {
  const flat = $('topDown').checked;
  camera = flat ? ortho : persp;
  controls.dispose(); controls = new OrbitControls(camera, renderer.domElement);
  controls.enableDamping = true;
  if (flat) { camera.position.set(0, 800, 0.01); controls.enableRotate = false; camera.zoom = 1; camera.updateProjectionMatrix(); }
  else camera.position.set(SIZE * 0.75, SIZE * 0.7, SIZE * 0.9);
  controls.target.set(0, 0, 0); controls.update(); dirty = true;
}
// picking
export const ray = new THREE.Raycaster(), mouse = new THREE.Vector2();
export function pick(e) {
  if (!city) return -1;
  const r = renderer.domElement.getBoundingClientRect();
  mouse.set(((e.clientX - r.left) / r.width) * 2 - 1, -((e.clientY - r.top) / r.height) * 2 + 1);
  ray.setFromCamera(mouse, camera);
  const hit = ray.intersectObject(city.bm)[0];
  return hit ? hit.instanceId : -1;
}
export const tip = $('tip');
renderer.domElement.addEventListener('pointermove', (e) => {
  const i = pick(e);
  if (i < 0) { tip.style.display = 'none'; return; }
  const f = city.lots[i].f;
  const pl = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
  tip.innerHTML = `<b>${esc(f.path)}</b><br>~${f.loc} lines · ${pl(f.churn, 'commit')} · ${pl(f.owners, 'author')}${f.issues ? ` · <span style="color:${ISSUE_COL[f.issues.max || 'none']}">${f.issues.list.length ? pl(f.issues.list.length, 'issue') : 'no issues'}</span>` : ''}`;
  tip.style.display = 'block'; tip.style.left = e.clientX + 14 + 'px'; tip.style.top = e.clientY + 10 + 'px';
});
renderer.domElement.addEventListener('pointerleave', () => (tip.style.display = 'none'));
export let downAt = null;
renderer.domElement.addEventListener('pointerdown', (e) => (downAt = [e.clientX, e.clientY]));
renderer.domElement.addEventListener('pointerup', (e) => {
  if (!downAt || Math.hypot(e.clientX - downAt[0], e.clientY - downAt[1]) > 4) return;
  emit('select', pick(e));
});
// history replay
export let playing = false, playTimer = 0;
export function setupTimeline() {
  const n = ctx.state.analysis.timeline.length; const r = $('time');
  r.max = Math.max(0, n - 1); r.value = r.max; updateTimeLabel();
}
export function updateTimeLabel() {
  const tl = ctx.state.analysis.timeline, T = timeIdx(), c = tl[T];
  $('timeLabel').textContent = !c ? 'No commits' : T >= tl.length - 1 ? `Now · ${tl.length} commits · drag or press play to replay`
    : `${new Date(c.date).toISOString().slice(0, 10)} · ${c.sha} ${c.author}: ${c.msg}`;
}
$('time').oninput = () => { updateTimeLabel(); restyle(); };
$('play').onclick = () => {
  if (!ctx.state) return;
  playing = !playing; $('play').innerHTML = icon(playing ? 'pause' : 'play');
  clearInterval(playTimer); if (!playing) { restyle(); return; }
  const r = $('time'); if (+r.value >= +r.max) r.value = 0;
  const step = Math.max(1, Math.round(+r.max / 300));
  playTimer = setInterval(() => {
    r.value = Math.min(+r.max, +r.value + step); updateTimeLabel(); restyle();
    if (+r.value >= +r.max) $('play').click();
  }, 50);
};
