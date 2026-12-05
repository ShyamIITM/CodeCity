import * as THREE from 'three';
import { OrbitControls } from './vendor/OrbitControls.js';
import { predictRisk, isFix } from './risk.js';

const $ = (id) => document.getElementById(id);
const DAY = 86400000;

// ---------------------------------------------------------------- data fetch
const MAX_COMMITS_ANON = 40, MAX_COMMITS_TOKEN = 300;

function parseRepo(s) {
  s = s.trim().replace(/\.git$/, '').replace(/\/$/, '');
  const m = s.match(/github\.com\/([^/]+)\/([^/#?]+)/) || s.match(/^([\w.-]+)\/([\w.-]+)$/);
  if (!m) throw new Error('Could not read a GitHub owner/repo from that input.');
  return { owner: m[1], repo: m[2] };
}

async function gh(url, token) {
  const headers = { Accept: 'application/vnd.github+json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  const r = await fetch('https://api.github.com' + url, { headers });
  if (!r.ok) {
    let msg = `${r.status} ${r.statusText}`;
    try { msg = (await r.json()).message || msg; } catch {}
    if (r.status === 403 || r.status === 429) msg += ' — rate limited? Add a GitHub token (no scopes needed for public repos).';
    throw new Error(msg);
  }
  return r.json();
}

async function pool(items, n, fn) {
  const out = new Array(items.length); let i = 0;
  await Promise.all(Array.from({ length: n }, async () => {
    while (i < items.length) { const k = i++; out[k] = await fn(items[k], k); }
  }));
  return out;
}

async function loadRepo({ owner, repo }, path, token, status) {
  const key = `cc2:${owner}/${repo}:${path}`;
  const cached = JSON.parse(localStorage.getItem(key) || 'null');
  if (cached && Date.now() - cached.at < DAY) { status('Loaded from cache (<24h old).'); return cached.data; }

  status('Reading repository info…');
  const info = await gh(`/repos/${owner}/${repo}`, token);
  const branch = info.default_branch;
  status(`Reading file tree of ${branch}…`);
  const tree = await gh(`/repos/${owner}/${repo}/git/trees/${branch}?recursive=1`, token);
  const prefix = path ? path.replace(/^\/|\/$/g, '') + '/' : '';
  const files = tree.tree.filter((t) => t.type === 'blob' && t.path.startsWith(prefix))
    .map((t) => ({ path: t.path, size: t.size || 0 }));
  if (!files.length) throw new Error(`No files found under "${prefix || '/'}".`);

  const max = token ? MAX_COMMITS_TOKEN : MAX_COMMITS_ANON;
  const list = [];
  for (let page = 1; list.length < max; page++) {
    status(`Listing commits (${list.length})…`);
    const q = `per_page=100&page=${page}&sha=${branch}` + (prefix ? `&path=${encodeURIComponent(prefix.slice(0, -1))}` : '');
    const batch = await gh(`/repos/${owner}/${repo}/commits?${q}`, token);
    list.push(...batch);
    if (batch.length < 100) break;
  }
  const shas = list.slice(0, max);
  let done = 0;
  const commits = await pool(shas, 6, async (c) => {
    const d = await gh(`/repos/${owner}/${repo}/commits/${c.sha}`, token);
    status(`Analysing commits ${++done}/${shas.length}…`);
    return {
      sha: c.sha.slice(0, 7),
      author: d.author?.login || d.commit.author.name,
      date: Date.parse(d.commit.author.date),
      msg: d.commit.message.split('\n')[0].slice(0, 100),
      files: (d.files || []).map((f) => ({ path: f.filename, ch: f.changes || 0, st: f.status })),
    };
  });
  const data = { name: `${owner}/${repo}`, branch, prefix, files, commits, truncated: !!tree.truncated };
  try { localStorage.setItem(key, JSON.stringify({ at: Date.now(), data })); } catch {}
  return data;
}

function demoData() {
  let seed = 7; const rnd = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);
  const dirs = ['src/core', 'src/ui/components', 'src/ui/hooks', 'src/net', 'src/util', 'tests', 'docs', 'scripts'];
  const files = [];
  for (const d of dirs) for (let i = 0, n = 4 + (rnd() * 14 | 0); i < n; i++)
    files.push({ path: `${d}/file${i}.${d === 'docs' ? 'md' : 'ts'}`, size: (200 + rnd() ** 3 * 40000) | 0 });
  const authors = ['ana', 'bo', 'chen', 'dev', 'eli'];
  const commits = [];
  const now = Date.now(), seen = new Set();
  for (let i = 0; i < 200; i++) {
    const base = files[(rnd() ** 2 * files.length) | 0];
    const set = new Set([base.path]);
    for (let k = rnd() * 4 | 0; k > 0; k--) set.add(files[(rnd() * files.length) | 0].path);
    if (base.path.includes('core/file0')) set.add('tests/file0.ts');
    const date = now - (200 - i) * 2 * DAY - rnd() * DAY;
    const risky = base.size > 12000 || base.path.includes('core');
    const fix = rnd() < (risky ? 0.55 : 0.12);
    commits.push({ sha: i.toString(16).padStart(7, '0'), author: authors[(rnd() ** 1.5 * 5) | 0], date,
      msg: fix ? `fix: crash in ${base.path.split('/').pop()}` : 'feat: update ' + base.path.split('/').pop(),
      files: [...set].map((p) => ({ path: p, ch: 1 + (rnd() * 80 | 0), st: seen.has(p) ? 'modified' : (seen.add(p), i > 20 ? 'added' : 'modified') })) });
  }
  return { name: 'demo/offline-city', branch: 'main', prefix: '', files, commits, truncated: false };
}

// ---------------------------------------------------------------- forensics
function analyse(data) {
  const byPath = new Map();
  for (const f of data.files) byPath.set(f.path, { ...f, loc: Math.max(1, Math.round(f.size / 40)), churn: 0, lines: 0, last: 0, authors: new Map() });
  const pairs = new Map();
  for (const c of data.commits) {
    const touched = c.files.map((f) => f.path).filter((p) => byPath.has(p));
    for (const f of c.files) {
      const m = byPath.get(f.path); if (!m) continue;
      m.churn++; m.lines += f.ch; m.last = Math.max(m.last, c.date);
      m.authors.set(c.author, (m.authors.get(c.author) || 0) + 1);
    }
    if (touched.length > 1 && touched.length <= 25)
      for (let i = 0; i < touched.length; i++) for (let j = i + 1; j < touched.length; j++) {
        const k = [touched[i], touched[j]].sort().join('\u0000');
        pairs.set(k, (pairs.get(k) || 0) + 1);
      }
  }
  const files = [...byPath.values()];
  const maxChurn = Math.max(1, ...files.map((f) => f.churn));
  const maxLoc = Math.max(1, ...files.map((f) => f.loc));
  const oldest = Math.min(...data.commits.map((c) => c.date), Date.now());
  for (const f of files) {
    f.hotspot = (f.churn / maxChurn) * Math.sqrt(f.loc / maxLoc);
    f.owners = f.authors.size;
    // bus factor: min #authors covering >50% of commits on the file
    const counts = [...f.authors.values()].sort((a, b) => b - a); let acc = 0; f.bus = 0;
    for (const c of counts) { acc += c; f.bus++; if (acc * 2 > f.churn) break; }
    f.top = [...f.authors.entries()].sort((a, b) => b[1] - a[1]).slice(0, 3);
  }
  const maxHot = Math.max(1e-9, ...files.map((f) => f.hotspot));
  for (const f of files) f.hotspot /= maxHot;
  const coupling = [...pairs.entries()].filter(([, n]) => n >= 2).sort((a, b) => b[1] - a[1]).slice(0, 40)
    .map(([k, n]) => { const [a, b] = k.split('\u0000'); return { a, b, n, deg: n / Math.min(byPath.get(a).churn, byPath.get(b).churn) }; });
  const authors = new Set(data.commits.map((c) => c.author));
  // ML bug-risk prediction (see risk.js)
  const model = predictRisk(data.files, data.commits);
  const rv = [...model.risk.values()], rmin = Math.min(...rv), rmax = Math.max(...rv);
  for (const f of files) { f.riskRaw = model.risk.get(f.path) ?? 0; f.risk = rmax > rmin ? (f.riskRaw - rmin) / (rmax - rmin) : 0; f.fixes = 0; }
  // timeline for history replay (oldest -> newest)
  const timeline = [...data.commits].sort((a, b) => a.date - b.date);
  for (const f of files) { f.touch = []; f.born = -1; }
  timeline.forEach((c, i) => {
    const fx = isFix(c);
    for (const x of c.files) {
      const m = byPath.get(x.path); if (!m) continue;
      m.touch.push(i); if (fx) m.fixes++;
      if (x.st === 'added' && m.born < 0) m.born = i;
    }
  });
  return { files, byPath, coupling, maxChurn, oldest, authors, model, timeline };
}

// ---------------------------------------------------------------- layout
function buildTree(files, prefix) {
  const root = { name: prefix || '/', children: new Map(), files: [] };
  for (const f of files) {
    const parts = f.path.slice(prefix.length).split('/'); let n = root;
    for (const p of parts.slice(0, -1)) {
      if (!n.children.has(p)) n.children.set(p, { name: p, children: new Map(), files: [] });
      n = n.children.get(p);
    }
    n.files.push(f);
  }
  const weigh = (n) => (n.w = n.files.reduce((s, f) => s + wt(f), 0) + [...n.children.values()].reduce((s, c) => s + weigh(c), 0));
  weigh(root);
  return root;
}
const wt = (f) => Math.pow(f.loc, 0.6) + 2;

function squarify(items, x, y, w, h, out) {
  items = items.filter((i) => i.w > 0).sort((a, b) => b.w - a.w);
  const total = items.reduce((s, i) => s + i.w, 0); if (!total) return;
  const scale = (w * h) / total;
  let row = [], rest = items.slice();
  const worst = (r, side) => {
    const s = r.reduce((a, i) => a + i.w * scale, 0); const mx = Math.max(...r.map((i) => i.w * scale)), mn = Math.min(...r.map((i) => i.w * scale));
    return Math.max((side * side * mx) / (s * s), (s * s) / (side * side * mn));
  };
  while (rest.length) {
    const side = Math.min(w, h), it = rest[0];
    if (!row.length || worst(row, side) >= worst([...row, it], side)) { row.push(it); rest.shift(); continue; }
    [x, y, w, h] = layRow(row, x, y, w, h, scale, out); row = [];
  }
  if (row.length) layRow(row, x, y, w, h, scale, out);
}
function layRow(row, x, y, w, h, scale, out) {
  const s = row.reduce((a, i) => a + i.w * scale, 0);
  if (w >= h) { const cw = s / h; let cy = y; for (const i of row) { const ch = (i.w * scale) / cw; out.push([i, x, cy, cw, ch]); cy += ch; } return [x + cw, y, w - cw, h]; }
  const rh = s / w; let cx = x; for (const i of row) { const cw2 = (i.w * scale) / rh; out.push([i, cx, y, cw2, rh]); cx += cw2; } return [x, y + rh, w, h - rh];
}

function layout(node, x, y, w, h, depth, plots, lots) {
  plots.push({ node, x, y, w, h, depth });
  const pad = Math.min(w, h) * 0.04 + 0.4;
  x += pad; y += pad; w -= 2 * pad; h -= 2 * pad; if (w <= 0 || h <= 0) return;
  const items = [...node.children.values(), ...node.files.map((f) => ({ file: f, w: wt(f) }))];
  const out = []; squarify(items, x, y, w, h, out);
  for (const [it, ix, iy, iw, ih] of out) {
    if (it.file) lots.push({ f: it.file, x: ix, y: iy, w: iw, h: ih });
    else layout(it, ix, iy, iw, ih, depth + 1, plots, lots);
  }
}

// ---------------------------------------------------------------- render
const view = $('view');
const renderer = new THREE.WebGLRenderer({ antialias: true, preserveDrawingBuffer: true });
renderer.setPixelRatio(Math.min(devicePixelRatio, 2));
view.appendChild(renderer.domElement);
const scene = new THREE.Scene(); scene.background = new THREE.Color(0x0d1117);
scene.fog = new THREE.Fog(0x0d1117, 400, 1400);
const persp = new THREE.PerspectiveCamera(45, 1, 0.5, 5000);
const ortho = new THREE.OrthographicCamera(-1, 1, 1, -1, -1000, 5000);
let camera = persp;
let controls = new OrbitControls(camera, renderer.domElement);
scene.add(new THREE.HemisphereLight(0xbfd4ff, 0x202030, 1.2));
const sun = new THREE.DirectionalLight(0xffffff, 1.4); sun.position.set(200, 400, 150); scene.add(sun);

let city = null, state = null, selected = -1;
const SIZE = 400;

function resize() {
  const w = view.clientWidth, h = view.clientHeight; renderer.setSize(w, h);
  persp.aspect = w / h; persp.updateProjectionMatrix();
  const s = SIZE * 0.62; ortho.left = -s * w / h; ortho.right = s * w / h; ortho.top = s; ortho.bottom = -s; ortho.updateProjectionMatrix();
}
addEventListener('resize', resize);

const ramps = {
  hotspot: ['#2d6a4f', '#f4d35e', '#e63946'], churn: ['#1d3557', '#457b9d', '#f1faee'],
  age: ['#f0883e', '#9ecae1', '#3a4a6b'], owners: ['#e63946', '#f4d35e', '#52b788'],
  risk: ['#1f6f8b', '#c9a227', '#ff2e4c'], heat: ['#2a3140', '#f0883e', '#fff3b0'],
};
const rampColor = (name, t) => {
  const r = ramps[name].map((c) => new THREE.Color(c)); t = Math.max(0, Math.min(1, t));
  return t < 0.5 ? r[0].clone().lerp(r[1], t * 2) : r[1].clone().lerp(r[2], (t - 0.5) * 2);
};
function metricT(f, by) {
  const a = state.analysis;
  if (by === 'risk') return f.risk;
  if (by === 'hotspot') return f.hotspot;
  if (by === 'churn') return Math.log1p(f.churn) / Math.log1p(a.maxChurn);
  if (by === 'age') return f.last ? (Date.now() - f.last) / (Date.now() - a.oldest + 1) : 1;
  if (by === 'owners') return f.churn ? Math.min(1, (f.bus - 1) / 3) : 0.5;
}
function legend(by) {
  const lbl = { heat: ['quiet', 'just changed'], risk: ['low predicted risk', 'high predicted risk'], hotspot: ['cold', 'hotspot'], churn: ['0 commits', `${state.analysis.maxChurn} commits`], age: ['changed recently', 'untouched / old'], owners: ['1 owner (risk)', '4+ owners'] }[by];
  $('legend').innerHTML = `<div class="bar" style="background:linear-gradient(90deg,${ramps[by].join(',')})"></div><div class="ends"><span>${lbl[0]}</span><span>${lbl[1]}</span></div>`;
}

function buildCity() {
  if (city) { scene.remove(city.group); city.group.traverse((o) => { o.geometry?.dispose(); o.material?.dispose?.(); }); }
  const { analysis, data } = state;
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
  const maxLoc = Math.max(...lots.map((l) => l.f.loc)), maxChurn = analysis.maxChurn;
  const depthOf = new Map(); plots.forEach((p) => p.node.files.forEach((f) => depthOf.set(f.path, p.depth)));
  lots.forEach((l) => {
    const m = Math.min(l.w, l.h) * 0.12;
    l.bw = Math.max(0.3, l.w - 2 * m); l.bd = Math.max(0.3, l.h - 2 * m);
    l.cx = l.x + l.w / 2; l.cz = l.y + l.h / 2; l.base = (depthOf.get(l.f.path) + 1) * 0.6;
  });
  city = { group, bm, lots, plots, arcs: null, maxLoc, maxChurn, index: new Map(lots.map((l, i) => [l.f.path, i])) };
  scene.add(group);
  restyle();
  fitCamera();
}

function restyle() {
  if (!city) return;
  const hb = $('heightBy').value, flat = $('topDown').checked;
  const tl = state.analysis.timeline, T = timeIdx(), live = T < tl.length - 1;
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
    const c = rampColor(by, live ? heat : metricT(f, by));
    if (i === selected) c.set('#ffffff');
    city.bm.setColorAt(i, c);
  });
  city.bm.instanceMatrix.needsUpdate = true; city.bm.instanceColor.needsUpdate = true;
  city.bm.computeBoundingSphere();
  legend(by);
  if (!live || !playing) drawArcs();
}
const upTo = (arr, T) => { let lo = 0, hi = arr.length; while (lo < hi) { const m = (lo + hi) >> 1; arr[m] <= T ? (lo = m + 1) : (hi = m); } return lo; };
const timeIdx = () => Math.min(+$('time').value, (state?.analysis.timeline.length || 1) - 1);

function drawArcs() {
  if (city.arcs) { city.group.remove(city.arcs); city.arcs.geometry.dispose(); city.arcs = null; }
  if (!$('coupling').checked) return;
  const pts = [], colors = [];
  const only = selected >= 0 ? city.lots[selected].f.path : null;
  for (const c of state.analysis.coupling) {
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

function fitCamera() {
  const flat = $('topDown').checked;
  camera = flat ? ortho : persp;
  controls.dispose(); controls = new OrbitControls(camera, renderer.domElement);
  controls.enableDamping = true;
  if (flat) { camera.position.set(0, 800, 0.01); controls.enableRotate = false; camera.zoom = 1; camera.updateProjectionMatrix(); }
  else camera.position.set(SIZE * 0.75, SIZE * 0.7, SIZE * 0.9);
  controls.target.set(0, 0, 0); controls.update();
}

// picking
const ray = new THREE.Raycaster(), mouse = new THREE.Vector2();
function pick(e) {
  if (!city) return -1;
  const r = renderer.domElement.getBoundingClientRect();
  mouse.set(((e.clientX - r.left) / r.width) * 2 - 1, -((e.clientY - r.top) / r.height) * 2 + 1);
  ray.setFromCamera(mouse, camera);
  const hit = ray.intersectObject(city.bm)[0];
  return hit ? hit.instanceId : -1;
}
const tip = $('tip');
renderer.domElement.addEventListener('pointermove', (e) => {
  const i = pick(e);
  if (i < 0) { tip.style.display = 'none'; return; }
  const f = city.lots[i].f;
  tip.innerHTML = `<b>${esc(f.path)}</b><br>~${f.loc} LOC · ${f.churn} commits · ${f.owners} authors`;
  tip.style.display = 'block'; tip.style.left = e.clientX + 14 + 'px'; tip.style.top = e.clientY + 10 + 'px';
});
renderer.domElement.addEventListener('pointerleave', () => (tip.style.display = 'none'));
let downAt = null;
renderer.domElement.addEventListener('pointerdown', (e) => (downAt = [e.clientX, e.clientY]));
renderer.domElement.addEventListener('pointerup', (e) => {
  if (!downAt || Math.hypot(e.clientX - downAt[0], e.clientY - downAt[1]) > 4) return;
  select(pick(e));
});

function select(i) {
  selected = i; restyle();
  if (i < 0) { $('inspector').innerHTML = '<em>Click a building to inspect it.</em>'; return; }
  const f = city.lots[i].f, a = state.analysis;
  const coupled = a.coupling.filter((c) => c.a === f.path || c.b === f.path).slice(0, 5)
    .map((c) => `<li data-p="${esc(c.a === f.path ? c.b : c.a)}">${esc(c.a === f.path ? c.b : c.a)} <small>(${c.n}× together)</small></li>`).join('');
  const recent = state.data.commits.filter((c) => c.files.some((x) => x.path === f.path)).slice(0, 5)
    .map((c) => `<li>${c.sha} ${esc(c.author)}: ${esc(c.msg)}</li>`).join('');
  $('inspector').innerHTML = `<h3>Inspector</h3><div class="path">${esc(f.path)}</div><table>
    <tr><td>Size</td><td>${(f.size / 1024).toFixed(1)} KB (~${f.loc} LOC)</td></tr>
    <tr><td>Commits (sampled)</td><td>${f.churn}</td></tr>
    <tr><td>Lines changed</td><td>${f.lines}</td></tr>
    <tr><td>Last change</td><td>${f.last ? Math.round((Date.now() - f.last) / DAY) + ' days ago' : 'not in sample'}</td></tr>
    <tr><td>Predicted bug risk</td><td>${(f.risk * 100).toFixed(0)} / 100</td></tr>
    <tr><td>Bug-fix commits</td><td>${f.fixes}</td></tr>
    <tr><td>Hotspot score</td><td>${(f.hotspot * 100).toFixed(0)}</td></tr>
    <tr><td>Bus factor</td><td>${f.churn ? f.bus : '–'}</td></tr>
    <tr><td>Top authors</td><td>${f.top.map(([n, c]) => `${esc(n)} (${c})`).join('<br>') || '–'}</td></tr></table>
    ${coupled ? `<h3 style="margin-top:8px">Changes together with</h3><ol class="lnk">${coupled}</ol>` : ''}
    ${recent ? `<h3 style="margin-top:8px">Recent commits</h3><ol>${recent}</ol>` : ''}
    <p><a href="https://github.com/${state.data.name}/blob/${state.data.branch}/${f.path}" target="_blank" rel="noopener" style="color:#79c0ff">Open on GitHub ↗</a></p>`;
  $('inspector').querySelectorAll('.lnk li').forEach((li) => (li.onclick = () => select(city.index.get(li.dataset.p))));
}
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function showStats() {
  const { data, analysis: a } = state;
  const loc = a.files.reduce((s, f) => s + f.loc, 0);
  const days = data.commits.length ? Math.round((Date.now() - a.oldest) / DAY) : 0;
  const solo = a.files.filter((f) => f.churn >= 3 && f.bus === 1).length;
  $('stats').innerHTML = `<h3>${esc(data.name)}${data.prefix ? ' / ' + esc(data.prefix) : ''}</h3><table>
    <tr><td>Files</td><td>${a.files.length}${data.truncated ? ' (tree truncated)' : ''}</td></tr>
    <tr><td>Est. LOC</td><td>${loc.toLocaleString()}</td></tr>
    <tr><td>Commits analysed</td><td>${data.commits.length} (last ${days} days)</td></tr>
    <tr><td>Authors</td><td>${a.authors.size}</td></tr>
    <tr><td>Coupled pairs</td><td>${a.coupling.length}</td></tr>
    <tr><td>Single-owner busy files</td><td>${solo}</td></tr></table>`;
  const top = [...a.files].filter((f) => f.churn).sort((x, y) => y.hotspot - x.hotspot).slice(0, 10);
  $('hotlist').innerHTML = `<h3>Top hotspots</h3><ol>${top.map((f) => `<li data-p="${esc(f.path)}">${esc(f.path)}</li>`).join('')}</ol>`;
  $('hotlist').querySelectorAll('li').forEach((li) => (li.onclick = () => select(city.index.get(li.dataset.p))));
}

function showModel() {
  const m = state.analysis.model, el = $('model');
  const pct = (v) => (isNaN(v) ? '–' : (v * 100).toFixed(0) + '%');
  let html = `<h3>Bug-risk model</h3><table><tr><td>Bug-fix commits found</td><td>${m.fixCount} / ${m.commits}</td></tr>`;
  if (m.eval) {
    const e = m.eval, win = e.auc > e.baseAuc;
    html += `<tr><td>Forward-test AUC</td><td class="${win ? 'good' : 'bad'}">${e.auc.toFixed(2)}</td></tr>
      <tr><td>Churn-only baseline AUC</td><td>${e.baseAuc.toFixed(2)}</td></tr>
      <tr><td>Precision@10 (model)</td><td>${pct(e.p10)}</td></tr>
      <tr><td>Precision@10 (baseline)</td><td>${pct(e.baseP10)}</td></tr>
      <tr><td>Random guess would hit</td><td>${pct(e.prevalence)}</td></tr></table>`;
    const mx = Math.max(...m.weights.map((w) => Math.abs(w[1])));
    html += `<h3 style="margin-top:8px">What drives risk</h3>` + m.weights.map(([n, w]) =>
      `<div class="w"><span>${n}</span><i style="width:${(Math.abs(w) / mx) * 100}px;background:${w > 0 ? '#ff7b72' : '#58a6ff'}"></i></div>`).join('');
    html += `<p>Logistic regression trained on history up to the 50% mark to predict bug fixes in 50–75%, then tested on the newest 25% it never saw (${e.testCommits} commits). Red bars raise risk, blue lower it.</p>`;
  } else html += `</table><p>${m.reason} Showing a heuristic risk score instead.</p>`;
  el.innerHTML = html;
}

// history replay
let playing = false, playTimer = 0;
function setupTimeline() {
  const n = state.analysis.timeline.length; const r = $('time');
  r.max = Math.max(0, n - 1); r.value = r.max; updateTimeLabel();
}
function updateTimeLabel() {
  const tl = state.analysis.timeline, T = timeIdx(), c = tl[T];
  $('timeLabel').textContent = !c ? 'No commits' : T >= tl.length - 1 ? `Now · ${tl.length} commits · drag or ▶ to replay`
    : `${new Date(c.date).toISOString().slice(0, 10)} · ${c.sha} ${c.author}: ${c.msg}`;
}
$('time').oninput = () => { updateTimeLabel(); restyle(); };
$('play').onclick = () => {
  if (!state) return;
  playing = !playing; $('play').textContent = playing ? '❚❚' : '▶';
  clearInterval(playTimer); if (!playing) { restyle(); return; }
  const r = $('time'); if (+r.value >= +r.max) r.value = 0;
  const step = Math.max(1, Math.round(+r.max / 300));
  playTimer = setInterval(() => {
    r.value = Math.min(+r.max, +r.value + step); updateTimeLabel(); restyle();
    if (+r.value >= +r.max) $('play').click();
  }, 50);
};

// ---------------------------------------------------------------- wiring
function status(msg, err) { $('status').textContent = msg; $('status').className = err ? 'err' : ''; }

async function run(repoStr, path, demo) {
  try {
    const token = $('token').value.trim() || sessionStorage.getItem('cc:token') || '';
    if ($('token').value) sessionStorage.setItem('cc:token', $('token').value.trim());
    const data = demo ? demoData() : await loadRepo(parseRepo(repoStr), path, token, status);
    state = { data, analysis: analyse(data) }; selected = -1;
    setupTimeline(); buildCity(); showStats(); showModel(); select(-1);
    status(`Built ${state.analysis.files.length} buildings from ${data.commits.length} commits.`);
    if (!demo) history.replaceState(null, '', `#${data.name}${path ? ':' + path : ''}`);
  } catch (e) { console.warn(e); status(e.message, true); }
}

$('form').onsubmit = (e) => { e.preventDefault(); run($('repo').value, $('path').value.trim()); };
document.querySelectorAll('.presets button').forEach((b) => (b.onclick = () => {
  if (b.dataset.demo) return run('', '', true);
  $('repo').value = b.dataset.repo; $('path').value = b.dataset.path || ''; run(b.dataset.repo, b.dataset.path || '');
}));
['colorBy', 'heightBy', 'coupling'].forEach((id) => ($(id).onchange = restyle));
$('topDown').onchange = () => { restyle(); fitCamera(); };

resize();
renderer.setAnimationLoop(() => { controls.update(); renderer.render(scene, camera); });
const h = decodeURIComponent(location.hash.slice(1));
if (h) { const [r, p = ''] = h.split(':'); $('repo').value = r; $('path').value = p; run(r, p); }
else run('', '', true);
