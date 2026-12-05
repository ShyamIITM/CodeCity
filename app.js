import * as THREE from 'three';
import { OrbitControls } from './vendor/OrbitControls.js';
import { predictRisk, isFix } from './risk.js';
import { advice, onboarding, people, knowledgeLoss, changeImpact, analyseSource, resolveImport, reportMarkdown, GLOSSARY, isTest } from './insights.js';

const $ = (id) => document.getElementById(id);
const DAY = 86400000;

// ---------------------------------------------------------------- data fetch
const MAX_COMMITS_ANON = 40, MAX_COMMITS_TOKEN = 300;

/** Accepts: owner/repo · github.com/owner/repo · https://github.com/owner/repo(.git) ·
 *  …/tree/<branch>/<sub/folder> · …/blob/<branch>/<file> · git@github.com:owner/repo.git */
export function parseRepo(input) {
  let s = String(input || '').trim().replace(/[?#].*$/, '').replace(/\/+$/, '');
  if (!s) throw new UserError('Paste a GitHub repository link first', 'Example: https://github.com/facebook/react');
  s = s.replace(/^git@github\.com:/i, 'github.com/').replace(/^(https?:\/\/)?(www\.)?/i, '');
  let parts;
  if (/^github\.com\//i.test(s)) parts = s.split('/').slice(1);
  else if (/^[\w.-]+\/[\w.-]+(\/|$)/.test(s) && !/\.(com|org|io|net)\//i.test(s)) parts = s.split('/');
  else throw new UserError('That doesn’t look like a GitHub link', 'Use a link like https://github.com/owner/repo (GitLab and Bitbucket aren’t supported yet).');
  const [owner, rawRepo, kind, ...rest] = parts;
  if (!owner || !rawRepo) throw new UserError('The link is missing the repository name', 'It should look like github.com/owner/repo.');
  const repo = rawRepo.replace(/\.git$/i, '');
  const out = { owner, repo };
  if ((kind === 'tree' || kind === 'blob') && rest.length) {
    out.branch = rest[0];
    const sub = rest.slice(1);
    if (kind === 'blob') sub.pop();
    out.path = sub.join('/');
  }
  return out;
}

class UserError extends Error { constructor(title, detail, kind, link) { super(title); this.title = title; this.detail = detail; this.kind = kind; this.link = link; } }
const CLASSIC_URL = 'https://github.com/settings/tokens/new?scopes=repo&description=CodeCity';
const FINE_URL = 'https://github.com/settings/personal-access-tokens/new';

/** A token was sent but the repo came back 404: work out why, so the user gets a fix, not a guess. */
async function diagnoseNotFound(owner, repo, token) {
  const get = async (url, auth) => { try { const r = await fetch('https://api.github.com' + url, { headers: { Accept: 'application/vnd.github+json', ...(auth ? { Authorization: `Bearer ${token}` } : {}) } }); return { status: r.status, body: r.ok ? await r.json() : null }; } catch { return { status: 0 }; } };
  const me = await get('/user', true);
  if (me.status === 401) return new UserError('Your GitHub token isn\u2019t valid', 'It may be expired, revoked or pasted incompletely. Create a new one and paste it again.', 'token', [FINE_URL, 'Create a new token']);
  const login = me.body?.login;
  if (login) setTokenUser(login);
  const ownerInfo = await get(`/users/${owner}`, true);
  if (ownerInfo.status === 404) return new UserError(`There is no GitHub account called "${owner}"`, 'Check the link for typos.', 'link');
  if (login && login.toLowerCase() !== owner.toLowerCase() && ownerInfo.body?.type !== 'Organization')
    return new UserError(`Your token belongs to ${login}, but this repo belongs to ${owner}`,
      `Fine-grained tokens can only read repos owned by the account that created them. Either create the token while signed in as ${owner}, or create a classic token with the "repo" scope as ${login} (it works for repos you collaborate on).`, 'token', [CLASSIC_URL, 'Create a classic token']);
  if (login && ownerInfo.body?.type === 'Organization')
    return new UserError(`Your token can\u2019t see ${owner}/${repo}`, `This repo belongs to the organisation "${owner}". Create a fine-grained token with Resource owner = ${owner} (an org admin may need to approve it), or a classic token with the "repo" scope.`, 'token', [CLASSIC_URL, 'Create a classic token']);
  return new UserError(`Your token doesn\u2019t include ${repo}`, `Open your token on GitHub → Repository access → add "${repo}", and set Contents and Metadata to Read-only. If the repo was renamed, check the link.`, 'token', ['https://github.com/settings/personal-access-tokens', 'Edit my tokens']);
}

async function gh(url, token) {
  const headers = { Accept: 'application/vnd.github+json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  let r;
  try { r = await fetch('https://api.github.com' + url, { headers }); }
  catch { throw new UserError('Couldn’t reach GitHub', 'Check your internet connection. Some ad-blockers or office networks block api.github.com.'); }
  if (r.ok) return r.json();
  let msg = ''; try { msg = (await r.json()).message || ''; } catch {}
  const remaining = r.headers.get('x-ratelimit-remaining'), reset = +r.headers.get('x-ratelimit-reset');
  if ((r.status === 403 || r.status === 429) && (remaining === '0' || /rate limit/i.test(msg))) {
    const at = reset ? new Date(reset * 1000).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : 'within the hour';
    throw new UserError('GitHub’s request limit was reached', `Without a token GitHub allows 60 requests per hour (resets at ${at}). Click "Add token" (top right) and paste a free GitHub token to get 5,000/hour.`, 'token');
  }
  if (r.status === 401) throw new UserError('Your GitHub token was rejected', 'It may be expired or mistyped. Click "Token added" (top right) to fix or clear it.', 'token');
  if (r.status === 404) throw new UserError(token ? 'Repository not found' : 'Repository not found — is it private?', token
    ? 'Check the link for typos. For a private repo, your token must have read access to it (fine-grained token: Contents + Metadata = Read-only, with this repo selected; classic token: the "repo" scope).'
    : 'Private repositories need a GitHub token so CodeCity can read them. Click "Add a GitHub token" below — it takes a minute. If the repo is public, check the link for typos.', 'token');
  if (r.status === 409) throw new UserError('This repository is empty', 'There are no commits to analyse yet.');
  if (r.status === 451) throw new UserError('Repository unavailable', 'GitHub has blocked access to this repository.');
  throw new UserError(`GitHub returned an error (${r.status})`, msg || 'Please try again in a moment.');
}

async function pool(items, n, fn) {
  const out = new Array(items.length); let i = 0;
  await Promise.all(Array.from({ length: n }, async () => {
    while (i < items.length) { const k = i++; out[k] = await fn(items[k], k); }
  }));
  return out;
}

async function loadRepo({ owner, repo, branch: wantBranch }, path, token, progress) {
  const key = `cc3:${owner}/${repo}:${wantBranch || ''}:${path}:${token ? 'T' : 'A'}`.toLowerCase();
  const cached = JSON.parse(localStorage.getItem(key) || 'null');
  if (cached && Date.now() - cached.at < DAY) { progress('Loaded from cache', 1); return cached.data; }

  progress(`Connecting to ${owner}/${repo}…`, 0.02);
  let info;
  try { info = await gh(`/repos/${owner}/${repo}`, token); }
  catch (e) { if (token && /not found/i.test(e.title)) throw await diagnoseNotFound(owner, repo, token); throw e; }
  const name = info.full_name || `${owner}/${repo}`;
  const branch = wantBranch || info.default_branch;
  progress(`Reading the file tree of ${branch}…`, 0.06);
  let tree;
  try { tree = await gh(`/repos/${name}/git/trees/${encodeURIComponent(branch)}?recursive=1`, token); }
  catch (e) { if (e.title === 'Repository not found') throw new UserError(`Branch "${branch}" not found`, `The repository exists, but it has no branch called "${branch}".`); throw e; }
  const prefix = path ? path.replace(/^\/|\/$/g, '') + '/' : '';
  const files = tree.tree.filter((t) => t.type === 'blob' && t.path.startsWith(prefix)).map((t) => ({ path: t.path, size: t.size || 0 }));
  if (!files.length) throw new UserError(prefix ? `No files in "${prefix}"` : 'No files found', prefix ? 'Check the sub-folder name (it is case-sensitive), or leave it empty.' : 'The repository appears to be empty.');

  const max = token ? MAX_COMMITS_TOKEN : MAX_COMMITS_ANON;
  const list = [];
  for (let page = 1; list.length < max; page++) {
    progress(`Listing commits (${list.length})…`, 0.1);
    const q = `per_page=100&page=${page}&sha=${encodeURIComponent(branch)}` + (prefix ? `&path=${encodeURIComponent(prefix.slice(0, -1))}` : '');
    const batch = await gh(`/repos/${name}/commits?${q}`, token);
    list.push(...batch);
    if (batch.length < 100) break;
  }
  const shas = list.slice(0, max);
  if (!shas.length) throw new UserError('No commits found', prefix ? `Nothing was ever committed under "${prefix}".` : 'This branch has no commits.');
  let done = 0, limited = null;
  const commits = (await pool(shas, 6, async (c) => {
    if (limited) return null;
    try {
      const d = await gh(`/repos/${name}/commits/${c.sha}`, token);
      progress(`Analysing commit ${++done} of ${shas.length}…`, 0.12 + 0.86 * (done / shas.length));
      return {
        sha: c.sha.slice(0, 7), author: d.author?.login || d.commit.author.name,
        date: Date.parse(d.commit.author.date), msg: d.commit.message.split('\n')[0].slice(0, 100),
        files: (d.files || []).map((f) => ({ path: f.filename, ch: f.changes || 0, st: f.status })),
      };
    } catch (e) { if (/limit/.test(e.title)) limited = e; return null; }
  })).filter(Boolean);
  if (!commits.length) throw limited || new UserError('Couldn’t read any commits', 'Please try again in a moment.');
  const data = { name, branch, prefix, files, commits, truncated: !!tree.truncated, partial: !!limited };
  try { localStorage.setItem(key, JSON.stringify({ at: Date.now(), data })); } catch {}
  return data;
}

function demoData() {
  let seed = 7; const rnd = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);
  const dirs = ['src/core', 'src/ui/components', 'src/ui/hooks', 'src/net', 'src/util', 'tests', 'docs', 'scripts'];
  const files = [];
  for (const d of dirs) for (let i = 0, n = 4 + (rnd() * 14 | 0); i < n; i++)
    files.push({ path: `${d}/file${i}.${d === 'docs' ? 'md' : 'ts'}`, size: (200 + rnd() ** 3 * 40000) | 0 });
  files.push({ path: 'README.md', size: 4200 }, { path: 'package.json', size: 1300 }, { path: 'CONTRIBUTING.md', size: 2600 }, { path: 'src/index.ts', size: 2400 });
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

let city = null, state = null, selected = -1, focus = null, tween = null;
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
  const lbl = { heat: ['quiet', 'just changed'], risk: ['low', 'high'], hotspot: ['cold', 'hot'], churn: ['0', `${state.analysis.maxChurn}`], age: ['recent', 'old'], owners: ['1 owner', '4+ owners'] }[by];
  const title = { heat: 'Recent activity', risk: 'Predicted bug risk', hotspot: 'Hotspot (churn × size)', churn: 'Commits', age: 'Last change', owners: 'Bus factor' }[by];
  $('legend').innerHTML = `<div class="t">${title}</div><div class="bar" style="background:linear-gradient(90deg,${ramps[by].join(',')})"></div><div class="ends"><span>${lbl[0]}</span><span>${lbl[1]}</span></div>`;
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
    if (focus && !live) { const fc = focus.get(f.path); if (fc) c.set(fc); else c.multiplyScalar(0.16); }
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

function flyTo(i) {
  const l = city.lots[i]; if (!l) return;
  const t1 = new THREE.Vector3(l.cx, l.base + l.ht / 2, l.cz);
  const dir = camera.position.clone().sub(controls.target).normalize();
  const dist = $("topDown").checked ? 800 : 160 + l.ht * 2;
  const p1 = $('topDown').checked ? new THREE.Vector3(l.cx, 800, l.cz + 0.01) : t1.clone().add(dir.multiplyScalar(dist));
  tween = { t: 0, t0: controls.target.clone(), t1, p0: camera.position.clone(), p1 };
  if ($('topDown').checked) { camera.zoom = 3; camera.updateProjectionMatrix(); }
}
function setFocus(map, label) {
  focus = map; $('focusBar').hidden = !map; $('focusLabel').textContent = label || ''; restyle();
}
$('clearFocus').onclick = () => setFocus(null);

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

const g = (term) => ` title="${esc(GLOSSARY[term] || '')}"`;
const lvl = (v, hi, mid) => (v >= hi ? 'hi' : v >= mid ? 'mid' : 'lo');
const ago = (t) => { if (!t) return '–'; const d = Math.round((Date.now() - t) / DAY); return d < 1 ? 'today' : (d < 60 ? d + 'd' : Math.round(d / 30) + 'mo') + ' ago'; };
function select(i, fly) {
  if (i === undefined) i = -1;
  selected = i; restyle();
  if (i < 0) {
    $('inspector').innerHTML = `<div class="empty"><b>◎</b>Click a building or search for a file<br>to see its risk, owners and history.</div>`;
    return;
  }
  if (fly) flyTo(i);
  showTab('city');
  const f = city.lots[i].f, a = state.analysis;
  const parts = f.path.split('/'), name = parts.pop();
  const coupled = a.coupling.filter((c) => c.a === f.path || c.b === f.path).slice(0, 5)
    .map((c) => `<li><span class="f" data-p="${esc(c.a === f.path ? c.b : c.a)}">${esc(c.a === f.path ? c.b : c.a)}</span><small>${c.n} commits together · ${(c.deg * 100).toFixed(0)}% of the time</small></li>`).join('');
  const recent = state.data.commits.filter((c) => c.files.some((x) => x.path === f.path)).sort((x, y) => y.date - x.date).slice(0, 5)
    .map((c) => `<li>${isFix(c) ? '<span style="color:var(--red)">● </span>' : ''}${esc(c.msg)}<small><code>${c.sha}</code> · ${esc(c.author)} · ${new Date(c.date).toISOString().slice(0, 10)}</small></li>`).join('');
  const adv = advice(f, a).map(([lv, t]) => `<li class="${lv}">${esc(t)}</li>`).join('');
  const tile = (k, v, cls, term) => `<div class="tile ${cls || ''}"${term ? g(term) : ''}><div class="v">${v}</div><div class="k">${k}</div></div>`;
  $('inspector').innerHTML = `
    <div class="file-head"><div class="name">${esc(name)}</div><div class="dir">${esc(parts.join('/') || '/')}</div></div>
    <div class="actions">
      <button id="bCode" class="btn">View code</button>
      <button id="bBlast" class="btn">Blast radius</button>
      <button id="bOwn" class="btn">Who to ask</button>
      <a class="btn" href="https://github.com/${state.data.name}/blob/${state.data.branch}/${f.path}" target="_blank" rel="noopener">Open on GitHub ↗</a>
    </div>
    <div class="tiles">
      ${tile('Bug risk', Math.round(f.risk * 100), lvl(f.risk, 0.7, 0.4), 'Predicted bug risk')}
      ${tile('Hotspot', Math.round(f.hotspot * 100), lvl(f.hotspot, 0.6, 0.3), 'Hotspot')}
      ${tile('Bus factor', f.churn ? f.bus : '–', f.churn >= 4 && f.bus === 1 ? 'hi' : '', 'Bus factor')}
      ${tile('Commits', f.churn, '', 'Churn')}
      ${tile('Bug fixes', f.fixes, f.fixes >= 3 ? 'mid' : '', 'Bug-fix commit')}
      ${tile('Last change', ago(f.last), '', 'Age')}
    </div>
    <h3>What this means for you</h3><ul class="adv">${adv}</ul>
    <div class="sub"><h3>Details</h3><table>
      <tr><td${g('Est. LOC')}>Size</td><td>${(f.size / 1024).toFixed(1)} KB · ~${f.loc} lines</td></tr>
      <tr><td>Lines changed</td><td>${f.lines.toLocaleString()}</td></tr>
      <tr><td>Top authors</td><td>${f.top.map(([n, c]) => `${esc(n)} (${c})`).join(', ') || '–'}</td></tr></table></div>
    ${coupled ? `<div class="sub"><h3${g('Coupling')}>Usually changes together with</h3><ul class="lst">${coupled}</ul></div>` : ''}
    ${recent ? `<div class="sub"><h3>Recent commits</h3><ul class="lst">${recent}</ul></div>` : ''}`;
  linkFiles($('inspector'));
  $('bCode').onclick = () => openCode(f.path);
  $('bBlast').onclick = () => runImpact([f.path], null, `Blast radius of ${name}`);
  $('bOwn').onclick = () => { showTab('people'); const top = f.top[0]?.[0]; if (top) focusAuthor(top); };
  $('inspector').parentElement.scrollTop = 0;
}
function linkFiles(root) {
  root.querySelectorAll('[data-p]').forEach((el) => (el.onclick = () => { const k = city.index.get(el.dataset.p); if (k !== undefined) select(k, true); }));
}
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

function showStats() {
  const { data, analysis: a } = state;
  const loc = a.files.reduce((s, f) => s + f.loc, 0);
  const days = data.commits.length ? Math.round((Date.now() - a.oldest) / DAY) : 0;
  const solo = a.files.filter((f) => f.churn >= 3 && f.bus === 1).length;
  $('stats').innerHTML = `<h3>Repository · ${esc(data.name)}${data.prefix ? ' / ' + esc(data.prefix) : ''}</h3><table>
    <tr><td>Files</td><td>${a.files.length}${data.truncated ? ' (tree truncated)' : ''}</td></tr>
    <tr><td>Est. LOC</td><td>${loc.toLocaleString()}</td></tr>
    <tr><td>Commits analysed</td><td>${data.commits.length} (last ${days} days)</td></tr>
    <tr><td>Authors</td><td>${a.authors.size}</td></tr>
    <tr><td>Coupled pairs</td><td>${a.coupling.length}</td></tr>
    <tr><td>Single-owner busy files</td><td>${solo}</td></tr></table>`;
  const top = [...a.files].filter((f) => f.churn).sort((x, y) => y.hotspot - x.hotspot).slice(0, 10);
  $('hotlist').innerHTML = `<h3>Top hotspots — refactor these first</h3><ul class="lst">${top.map((f) => `<li><div><span class="f" data-p="${esc(f.path)}">${esc(f.path)}</span><small>${f.churn} commits · ~${f.loc} lines</small></div></li>`).join('')}</ul>`;
  linkFiles($('hotlist'));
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
    html += `<h3 style="margin-top:16px">What drives risk</h3>` + m.weights.map(([n, w]) =>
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

// ---------------------------------------------------------------- tabs
function showTab(name) {
  document.querySelectorAll('#tabs button').forEach((b) => b.classList.toggle('on', b.dataset.tab === name));
  document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('on', t.id === 'tab-' + name));
}
document.querySelectorAll('#tabs button').forEach((b) => (b.onclick = () => showTab(b.dataset.tab)));

function showExtras() {
  const { data, analysis: a } = state;
  state.ob = onboarding(data, a); state.people = people(data, a);
  $('filelist').innerHTML = a.files.map((f) => `<option value="${esc(f.path)}">`).join('');
  showStart(); showPeople(); showReport(); $('prOut').innerHTML = '';
}

// ---------------------------------------------------------------- start here (beginners)
function showStart() {
  const { data, analysis: a, ob } = state;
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
    <ul class="lst">${ob.firsts.map((f) => `<li><span class="f" data-p="${esc(f.path)}">${esc(f.path)}</span><small>~${f.loc} lines · risk ${(f.risk * 100).toFixed(0)}/100 · ${f.owners} author(s)</small></li>`).join('') || '<li>Not enough history yet.</li>'}</ul></section>
  <section><h3>4 · Be careful here</h3><p class="hint">Highest predicted bug risk — ask a maintainer before changing.</p>
    <ul class="lst">${[...a.files].sort((x, y) => y.risk - x.risk).slice(0, 5).map((f) => `<li><span class="f" data-p="${esc(f.path)}">${esc(f.path)}</span><small>risk ${(f.risk * 100).toFixed(0)}/100 · ask ${esc(f.top[0]?.[0] || '–')}</small></li>`).join('')}</ul></section>
  <section><h3>Glossary</h3><dl class="gl">${Object.entries(GLOSSARY).map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join('')}</dl></section>`;
  linkFiles($('tab-start'));
  $('tour').onclick = tour;
}
async function tour() {
  const stops = [...state.ob.entries.slice(0, 3).map((e) => [e.path, e.why]),
    ...state.ob.districts.slice(0, 3).map((d) => { const f = state.analysis.files.filter((x) => x.path.slice(state.data.prefix.length).startsWith(d.name + '/')).sort((x, y) => y.loc - x.loc)[0]; return f && [f.path, `${d.name}/ — ${d.purpose}`]; }).filter(Boolean),
    ...state.ob.firsts.slice(0, 2).map((f) => [f.path, 'A good first file to read'])];
  for (const [p, why] of stops) {
    const k = city.index.get(p); if (k === undefined) continue;
    select(k, true); status(`Tour · ${why}`);
    await new Promise((r) => setTimeout(r, 2600));
  }
  status('Tour finished — click any building to explore on your own', false, true);
}

// ---------------------------------------------------------------- people / knowledge loss
function showPeople() {
  const { analysis: a } = state;
  const rows = state.people.slice(0, 25).map((p) => {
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
function focusAuthor(name) {
  const a = state.analysis, kl = knowledgeLoss(name, a);
  const m = new Map();
  for (const f of a.files) if (f.authors.has(name)) m.set(f.path, '#3fb950');
  for (const f of kl.files) m.set(f.path, '#ff2e4c');
  setFocus(m, `${name}: green = touched, red = would be orphaned`);
  $('personOut').innerHTML = `<h3>If ${esc(name)} left tomorrow</h3>
    <p class="big">${kl.files.length} files (${(kl.share * 100).toFixed(0)}% of active code) have no one else who knows them well.</p>
    <ul class="lst">${kl.files.sort((x, y) => y.loc - x.loc).slice(0, 10).map((f) => `<li><span class="f" data-p="${esc(f.path)}">${esc(f.path)}</span><small>~${f.loc} lines · ${f.authors.get(name)}/${f.churn} commits by ${esc(name)}</small></li>`).join('') || '<li>Nothing — knowledge is well shared.</li>'}</ul>`;
  linkFiles($('personOut'));
}

// ---------------------------------------------------------------- PR / change impact
$('prGo').onclick = async () => {
  const raw = $('prInput').value.trim(); if (!raw || !state) return;
  const num = raw.match(/^#?(\d+)$/) || raw.match(/\/pull\/(\d+)/);
  try {
    if (num) {
      if (state.data.name.startsWith('demo/')) throw new Error('PR lookup needs a real GitHub repo — in the demo, paste file paths instead.');
      $('prOut').innerHTML = '<em>Fetching pull request…</em>';
      const token = getToken();
      const pr = await gh(`/repos/${state.data.name}/pulls/${num[1]}`, token);
      const files = []; for (let pg = 1; pg <= 10; pg++) { const b = await gh(`/repos/${state.data.name}/pulls/${num[1]}/files?per_page=100&page=${pg}`, token); files.push(...b); if (b.length < 100) break; }
      runImpact(files.map((f) => f.filename), pr, `PR #${pr.number}: ${pr.title}`);
    } else runImpact(raw.split(/\s+/).filter(Boolean), null, 'Planned change');
  } catch (e) { $('prOut').innerHTML = `<p style="color:#ff7b72">${esc(e.message)}</p>`; }
};
function runImpact(paths, pr, label) {
  const a = state.analysis, r = changeImpact(paths, a, pr?.user?.login);
  const m = new Map(); r.known.forEach((p) => m.set(p, '#ffffff')); r.impacted.forEach(([p]) => m.set(p, '#c77dff'));
  setFocus(m, `${label}: white = changed, purple = likely affected`);
  showTab('pr');
  if (!pr) $('prInput').value = paths.join('\n');
  const li = (p, small) => `<li><span class="f" data-p="${esc(p)}">${esc(p)}</span>${small ? `<small>${small}</small>` : ''}</li>`;
  $('prOut').innerHTML = `<div class="risk-head"><div><div class="file-head" style="margin:0"><div class="name">${esc(label)}</div>
    ${pr ? `<div class="dir">by ${esc(pr.user.login)} · ${pr.changed_files} files · +${pr.additions}/−${pr.deletions} · <a target="_blank" rel="noopener" href="${esc(pr.html_url)}">open ↗</a></div>` : `<div class="dir">${r.known.length} file(s) · max file risk ${(r.maxRisk * 100).toFixed(0)}/100</div>`}</div></div>
    <span class="pill ${r.level}">${r.level} risk</span></div>
    <h3>Review checklist</h3><ul class="adv">
      ${r.impacted.length ? `<li class="high">${r.impacted.length} file(s) usually change together with these but are <b>not</b> in this change — check they don't need updating too.</li>` : '<li class="ok">No forgotten co-change partners detected.</li>'}
      ${r.missingTests.length ? `<li class="med">Tests exist for ${r.missingTests.length} changed file(s) but weren't updated: ${r.missingTests.map((p) => esc(p.split('/').pop())).join(', ')}.</li>` : ''}
      ${r.hotspots.length ? `<li class="med">Touches hotspot(s): ${r.hotspots.map((p) => esc(p.split('/').pop())).join(', ')} — ask for a second reviewer.</li>` : ''}
      ${r.reviewers.length ? `<li class="low">Suggested reviewers (know this code best): <b>${r.reviewers.map(([n]) => esc(n)).join(', ')}</b></li>` : ''}
      ${r.unknown.length ? `<li class="info">${r.unknown.length} new/unknown file(s) (not in the analysed tree).</li>` : ''}
    </ul>
    <div class="sub"><h3>Changed files (${r.known.length})</h3><ul class="lst">${r.known.map((p) => { const f = a.byPath.get(p); return li(p, `risk ${(f.risk * 100).toFixed(0)}/100 · ${f.churn} commits · ${f.fixes} past fixes`); }).join('')}</ul></div>
    <div class="sub"><h3>Blast radius — likely affected (${r.impacted.length})</h3><ul class="lst">${r.impacted.map(([p, v]) => li(p, `changed together with ${esc(v.via.split('/').pop())} in ${v.n} commits`)).join('') || '<li>None in sampled history.</li>'}</ul></div>
    <button id="cpChecklist" class="btn block">Copy checklist as PR comment</button>`;
  linkFiles($('prOut'));
  $('cpChecklist').onclick = () => {
    const md = [`### CodeCity review: ${label}`, `Risk: **${r.level}**`, '',
      ...r.impacted.map(([p, v]) => `- [ ] Check \`${p}\` (changed with \`${v.via}\` in ${v.n} past commits)`),
      ...r.missingTests.map((p) => `- [ ] Update tests for \`${p}\``),
      r.reviewers.length ? `\nSuggested reviewers: ${r.reviewers.map(([n]) => '@' + n).join(' ')}` : ''].join('\n');
    navigator.clipboard?.writeText(md); $('cpChecklist').textContent = '✓ Copied';
  };
}

// ---------------------------------------------------------------- report
function showReport() {
  state.report = reportMarkdown(state.data, state.analysis, state.ob, state.people);
  $('reportPre').textContent = state.report;
}
$('dlReport').onclick = () => {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([state.report], { type: 'text/markdown' }));
  a.download = `codecity-${state.data.name.replace('/', '-')}.md`; a.click();
};
$('cpReport').onclick = () => { navigator.clipboard?.writeText(state.report); $('cpReport').textContent = '✓ Copied'; };

// ---------------------------------------------------------------- code viewer with static analysis
async function openCode(path) {
  const f = state.analysis.byPath.get(path);
  $('modal').hidden = false; $('mTitle').textContent = path; $('mCode').innerHTML = ''; $('mStats').textContent = 'Loading…';
  $('mLinks').innerHTML = `<a target="_blank" rel="noopener" href="https://github.com/${state.data.name}/blob/${state.data.branch}/${path}">GitHub ↗</a> <a target="_blank" rel="noopener" href="https://github.com/${state.data.name}/commits/${state.data.branch}/${path}">History ↗</a>`;
  let text;
  try {
    if (state.data.name.startsWith('demo/')) text = demoSource(path);
    else if (f.size > 600000) throw new Error('File too large to preview (>600 KB).');
    else {
      const token = getToken(), enc = path.split('/').map(encodeURIComponent).join('/');
      const r = token
        ? await fetch(`https://api.github.com/repos/${state.data.name}/contents/${enc}?ref=${encodeURIComponent(state.data.branch)}`, { headers: { Accept: 'application/vnd.github.raw', Authorization: `Bearer ${token}` } })
        : await fetch(`https://raw.githubusercontent.com/${state.data.name}/${state.data.branch}/${enc}`);
      if (!r.ok) throw new Error(`Could not load file (${r.status}).`);
      text = await r.text();
    }
  } catch (e) { $('mStats').textContent = e.message; return; }
  if (/\u0000/.test(text.slice(0, 2000))) { $('mStats').textContent = 'Binary file — no preview.'; return; }
  const s = analyseSource(path, text);
  const resolved = s.imports.map((i) => [i, resolveImport(i, path, state.analysis.byPath)]);
  const cx = s.perFunc > 10 ? '#ff7b72' : s.perFunc > 5 ? '#e3b341' : '#3fb950';
  $('mStats').innerHTML = `<span>${s.lines} lines (${s.codeLines} code, ${s.comment} comment, ${s.blank} blank)</span>
    <span${g('Cyclomatic complexity')}>~${s.funcs} functions · complexity ${s.complexity} · <b style="color:${cx}">${s.perFunc.toFixed(1)} per function</b></span>
    <span>comment ratio ${(s.commentRatio * 100).toFixed(0)}%</span><span>${s.todos.length} TODO/FIXME</span>
    <span>predicted bug risk ${(f.risk * 100).toFixed(0)}/100</span>
    ${resolved.length ? `<div class="imp">Imports: ${resolved.map(([i, p]) => p ? `<span data-p="${esc(p)}">${esc(i)}</span>` : `<em>${esc(i)}</em>`).join('')}</div>` : ''}
    ${s.todos.length ? `<div class="imp">TODOs: ${s.todos.slice(0, 6).map((t) => `<em>L${t.line} ${t.tag}: ${esc(t.text)}</em>`).join('')}</div>` : ''}`;
  const todoLines = new Set(s.todos.map((t) => t.line));
  $('mCode').innerHTML = text.split('\n').slice(0, 5000).map((l, i) => `<span class="l${todoLines.has(i + 1) ? ' todo' : ''}">${esc(l) || ' '}</span>`).join('');
  $('mStats').querySelectorAll('[data-p]').forEach((el) => (el.onclick = () => { $('modal').hidden = true; select(city.index.get(el.dataset.p), true); }));
  // light up import graph in the city
  const m = new Map([[path, '#ffffff']]); resolved.forEach(([, p]) => p && m.set(p, '#58a6ff'));
  for (const g2 of state.analysis.files) if (g2.path !== path && g2.imports?.includes(path)) m.set(g2.path, '#f0883e');
  f.imports = resolved.map(([, p]) => p).filter(Boolean);
  if (m.size > 1) setFocus(m, `Imports of ${path.split('/').pop()} (blue)`);
}
$('mClose').onclick = () => ($('modal').hidden = true);
$('modal').onclick = (e) => { if (e.target.id === 'modal') $('modal').hidden = true; };
addEventListener('keydown', (e) => { if (e.key === 'Escape') $('modal').hidden = true; });
function demoSource(path) {
  const others = state.analysis.files.filter((x) => x.path !== path && /\.ts$/.test(x.path)).slice(0, 3);
  const rel = (p) => { const a = path.split('/').slice(0, -1), b = p.split('/'); let i = 0; while (a[i] === b[i]) i++; return ('../'.repeat(a.length - i) || './') + b.slice(i).join('/').replace(/\.ts$/, ''); };
  return `${others.map((o) => `import { helper } from '${rel(o.path)}';`).join('\n')}\n\n// Demo source for ${path}\n// TODO: split this function, it does too much\nexport function process(items, opts) {\n  if (!items || !items.length) return [];\n  const out = [];\n  for (const it of items) {\n    if (it.skip && !opts.force) continue;\n    out.push(it.ok ? helper(it) : null);\n  }\n  return out;\n}\n\nexport const ready = (x) => x?.ok || false;\n`;
}

// search
$('search').onkeydown = (e) => {
  if (e.key !== 'Enter' || !state) return;
  const raw = $('search').value.trim();
  if (/github\.com[/:]|^https?:\/\//i.test(raw)) { $('search').value = ''; $('repo').value = raw; $('path').value = ''; return run(raw, ''); }
  const q = raw.toLowerCase(); if (!q) return;
  const hit = state.analysis.files.find((f) => f.path.toLowerCase() === q) || state.analysis.files.find((f) => f.path.toLowerCase().includes(q));
  if (hit) select(city.index.get(hit.path), true); else status(`No file matching "${q}".`, true);
};

// ---------------------------------------------------------------- wiring
let statusTimer = 0;
function status(msg, err, done) {
  const el = $('status'); el.textContent = msg; el.className = 'glass pill' + (err ? ' err' : '');
  clearTimeout(statusTimer); if (done) statusTimer = setTimeout(() => el.classList.add('fade'), 3500);
}

let busy = false;
function showLoader(msg, frac) {
  $('loader').hidden = false; $('errorCard').hidden = true;
  $('loaderMsg').textContent = msg; $('loaderBar').style.width = Math.round((frac || 0) * 100) + '%';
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
async function run(repoStr, path, demo) {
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
    await new Promise((r) => setTimeout(r, 30));
    state = { data, analysis: analyse(data) }; selected = -1;
    focus = null; $('focusBar').hidden = true;
    setupTimeline(); buildCity(); showStats(); showModel(); select(-1); showExtras(); showTab('city');
    $('loader').hidden = true;
    status(`${data.name}: ${state.analysis.files.length} files, ${data.commits.length} commits${data.partial ? ' (stopped early — GitHub limit reached; add a token for more)' : ''}`, !!data.partial, !data.partial);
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
  if (tween) {
    tween.t = Math.min(1, tween.t + 0.04); const e = 1 - (1 - tween.t) ** 3;
    controls.target.lerpVectors(tween.t0, tween.t1, e); camera.position.lerpVectors(tween.p0, tween.p1, e);
    if (tween.t >= 1) tween = null;
  }
  controls.update(); renderer.render(scene, camera);
});
$('errRetry').onclick = () => $('form').requestSubmit();
$('errDemo').onclick = () => run('', '', true);
$('errToken').onclick = (e) => { e.stopPropagation(); $('errorCard').hidden = true; $('settings').open = true; setTimeout(() => $('token').focus(), 50); };
$('repo').addEventListener('paste', () => setTimeout(() => { if ($('repo').value.trim()) $('form').requestSubmit(); }, 0));
// token: kept for this tab, or remembered on this device if the user opts in
function getToken() {
  const v = $('token').value.trim();
  if (v) {
    sessionStorage.setItem('cc:token', v);
    if ($('remember').checked) localStorage.setItem('cc:token', v); else localStorage.removeItem('cc:token');
    return v;
  }
  return sessionStorage.getItem('cc:token') || localStorage.getItem('cc:token') || '';
}
function setTokenUser(login) { $('tokenUser').hidden = !login; $('tokenUser').innerHTML = login ? `Token belongs to <b>${esc(login)}</b>` : ''; }
function updateTokenState() { const on = !!$('token').value.trim(); $('settingsBtn').classList.toggle('has-token', on); $('tokenLabel').textContent = on ? 'Token added' : 'Add token'; }
(() => { const t = localStorage.getItem('cc:token') || sessionStorage.getItem('cc:token'); if (t) { $('token').value = t; $('remember').checked = !!localStorage.getItem('cc:token'); } updateTokenState(); })();
$('token').oninput = () => { updateTokenState(); setTokenUser(''); };
$('remember').onchange = () => { if (!$('remember').checked) localStorage.removeItem('cc:token'); else if ($('token').value.trim()) localStorage.setItem('cc:token', $('token').value.trim()); };
$('clearToken').onclick = () => { $('token').value = ''; sessionStorage.removeItem('cc:token'); localStorage.removeItem('cc:token'); $('remember').checked = false; updateTokenState(); };
$('tokenGo').onclick = () => { getToken(); $('settings').open = false; updateTokenState(); if ($('repo').value.trim()) $('form').requestSubmit(); };
const h = decodeURIComponent(location.hash.slice(1));
if (h) { const [r, p = ''] = h.split(':'); $('repo').value = r; $('path').value = p; run(r, p); }
else run('', '', true);
