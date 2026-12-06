import * as THREE from 'three';
import { OrbitControls } from './vendor/OrbitControls.js';
import { predictRisk, isFix, describe, auc } from './risk.js?v=5';
import { linkMetrics, isCode } from './codestats.js?v=5';
import { architecture } from './arch.js?v=5';
import { traceOrigin, summarize } from './szz.js?v=5';
import { prRisk, addedLines } from './prrisk.js?v=5';
import { astFindings, taintFindings, TAINT_SUPERSEDES, codePatternRule, scanPriority, scanRepo, parseManifests, checkVulnerabilities, ruleInfo, confidenceOf, cweUrl, SEV, langOf, isTestPath } from './scan.js?v=5';
import { advice, onboarding, people, knowledgeLoss, changeImpact, analyseSource, resolveImport, reportMarkdown, GLOSSARY, isTest } from './insights.js?v=5';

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
  const key = `cc4:${owner}/${repo}:${wantBranch || ''}:${path}:${token ? 'T' : 'A'}`.toLowerCase();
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
  const files = tree.tree.filter((t) => t.type === 'blob' && t.path.startsWith(prefix)).map((t) => ({ path: t.path, size: t.size || 0, sha: t.sha }));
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
  const data = { name, branch, prefix, files, commits, truncated: !!tree.truncated, partial: !!limited, private: !!info.private, allPaths: tree.tree.filter((t) => t.type === 'blob').map((t) => t.path) };
  try { localStorage.setItem(key, JSON.stringify({ at: Date.now(), data })); } catch {}
  return data;
}

function demoData() {
  let seed = 7; const rnd = () => ((seed = (seed * 16807) % 2147483647) / 2147483647);
  const dirs = ['src/core', 'src/ui/components', 'src/ui/hooks', 'src/net', 'src/util', 'tests', 'docs', 'scripts'];
  const files = [];
  for (const d of dirs) for (let i = 0, n = 4 + (rnd() * 14 | 0); i < n; i++)
    files.push({ path: `${d}/file${i}.${d === 'docs' ? 'md' : 'ts'}`, size: (200 + rnd() ** 3 * 40000) | 0 });
  files.push({ path: 'README.md', size: 4200 }, { path: 'package.json', size: 1300 }, { path: 'CONTRIBUTING.md', size: 2600 }, { path: 'src/index.ts', size: 2400 }, { path: '.env', size: 90 });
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
  const model = predictRisk(data.files, data.commits, PRETRAINED);
  for (const f of files) { f.risk = model.ok ? model.risk.get(f.path) ?? null : null; f.fixes = 0; f.issues = null; }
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
  const pairList = [...pairs.entries()].filter(([, n]) => n >= 2).map(([k, n]) => { const [a, b] = k.split('\u0000'); return { a, b, n }; });
  return { files, byPath, coupling, pairs: pairList, maxChurn, oldest, authors, model, timeline };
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
const ISSUE_COL = { none: '#2f7d5b', info: '#4c6a88', low: '#c9a227', medium: '#f0883e', high: '#ff2e4c', pending: '#3a4250' };
const NA_COL = '#3a4250';
const rampColor = (name, t) => {
  const r = ramps[name].map((c) => new THREE.Color(c)); t = Math.max(0, Math.min(1, t));
  return t < 0.5 ? r[0].clone().lerp(r[1], t * 2) : r[1].clone().lerp(r[2], (t - 0.5) * 2);
};
function metricT(f, by) {
  const a = state.analysis;
  if (by === 'risk') return f.risk ?? -1;
  if (by === 'hotspot') return f.hotspot;
  if (by === 'churn') return Math.log1p(f.churn) / Math.log1p(a.maxChurn);
  if (by === 'age') return f.last ? (Date.now() - f.last) / (Date.now() - a.oldest + 1) : 1;
  if (by === 'owners') return f.churn ? Math.min(1, (f.bus - 1) / 3) : 0.5;
}
const MODULE_COL = ['#4e79a7', '#f28e2b', '#59a14f', '#e15759', '#b07aa1', '#edc948', '#76b7b2', '#ff9da7', '#9c755f', '#bab0ac', '#86bcb6', '#d4a6c8'];
const modLabel = (m) => `${m.name.split('/').slice(-2).join('/')} · ${m.hub.startsWith(m.name + '/') ? m.hub.slice(m.name.length + 1) : m.hub.split('/').slice(-2).join('/')}`;
function legend(by) {
  if (by === 'module') {
    const A = state.analysis.arch;
    $('legend').innerHTML = !A ? `<div class="t">Modules</div><div class="na">Appears when the code scan finishes (it needs the imports).</div>`
      : `<div class="t">Modules found from imports + co-changes</div><div class="chips">${A.modules.slice(0, 8).map((m, i) => `<span><i style="background:${MODULE_COL[i % MODULE_COL.length]}"></i>${esc(modLabel(m))}</span>`).join('')}<span><i style="background:#2a313b"></i>not linked</span></div>`;
    return;
  }
  if (by === 'issues') {
    const sc = state.scan, done = sc && sc.done;
    $('legend').innerHTML = `<div class="t">Proven issues${done ? '' : ' · scanning…'}</div><div class="chips">${[['high', 'High'], ['medium', 'Medium'], ['low', 'Low'], ['info', 'Info'], ['none', 'None found'], ['pending', 'Not scanned']].map(([k, l]) => `<span><i style="background:${ISSUE_COL[k]}"></i>${l}</span>`).join('')}</div>`;
    return;
  }
  if (by === 'risk' && !state.analysis.model.ok) {
    $('legend').innerHTML = `<div class="t">Predicted bug risk</div><div class="na">No prediction — ${state.analysis.model.commits} commit${state.analysis.model.commits === 1 ? '' : 's'} is too little history. See “Proven issues”.</div>`;
    return;
  }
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
    let c;
    if (live) c = rampColor('heat', heat);
    else if (by === 'issues') c = new THREE.Color(ISSUE_COL[!f.issues ? 'pending' : f.issues.max || 'none']);
    else if (by === 'risk' && f.risk == null) c = new THREE.Color(NA_COL);
    else if (by === 'module') { const m = state.analysis.arch?.moduleOf.get(f.path); c = new THREE.Color(m == null ? '#2a313b' : MODULE_COL[m % MODULE_COL.length]); }
    else c = rampColor(by, metricT(f, by));
    // roof marker for files with high/medium proven issues
    const mk = !live && f.issues && (f.issues.high || f.issues.medium);
    m4.makeScale(mk ? Math.min(l.bw, l.bd) * 0.5 : 0.0001, mk ? 3 : 0.0001, mk ? Math.min(l.bw, l.bd) * 0.5 : 0.0001).setPosition(l.cx, l.base + l.ht + 0.6, l.cz);
    city.mk.setMatrixAt(i, m4);
    city.mk.setColorAt(i, new THREE.Color(f.issues?.high ? ISSUE_COL.high : ISSUE_COL.medium));
    if (focus && !live) { const fc = focus.get(f.path); if (fc) c.set(fc); else c.multiplyScalar(0.16); }
    if (i === selected) c.set('#ffffff');
    city.bm.setColorAt(i, c);
  });
  city.bm.instanceMatrix.needsUpdate = true; city.bm.instanceColor.needsUpdate = true;
  city.mk.instanceMatrix.needsUpdate = true; if (city.mk.instanceColor) city.mk.instanceColor.needsUpdate = true;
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
  const pl = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
  tip.innerHTML = `<b>${esc(f.path)}</b><br>~${f.loc} lines · ${pl(f.churn, 'commit')} · ${pl(f.owners, 'author')}${f.issues ? ` · <span style="color:${ISSUE_COL[f.issues.max || 'none']}">${f.issues.list.length ? pl(f.issues.list.length, 'issue') : 'no issues'}</span>` : ''}`;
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
      ${tile('Issues', f.issues ? f.issues.list.length : '…', f.issues?.high ? 'hi' : f.issues?.medium ? 'mid' : f.issues ? 'lo' : '', 'Proven issues')}
      ${tile('Bug risk', f.risk == null ? 'n/a' : Math.round(f.risk * 100), f.risk == null ? '' : lvl(f.risk, 0.7, 0.4), 'Predicted bug risk')}
      ${tile('Hotspot', Math.round(f.hotspot * 100), lvl(f.hotspot, 0.6, 0.3), 'Hotspot')}
      ${tile('Bus factor', f.churn ? f.bus : '–', f.churn >= 4 && f.bus === 1 ? 'hi' : '', 'Bus factor')}
      ${tile('Commits', f.churn, '', 'Churn')}
      ${tile('Bug fixes', f.fixes, f.fixes >= 3 ? 'mid' : '', 'Bug-fix commit')}
    </div>
    <div id="inspIssues">${inspectorIssuesHtml(f)}</div>
    <div class="sub"><h3>What this means for you</h3><ul class="adv">${adv}</ul></div>
    ${state.scan?.ast?.get(f.path)?.functions.length ? `<div class="sub"><h3>Most complex functions <small class="hint">parsed by Tree-sitter</small></h3>${functionsHtml(f.path, state.scan.ast.get(f.path).functions, 4)}</div>` : ''}
    ${riskExplainHtml(f)}
    <div class="sub"><h3>Details</h3><table>
      <tr><td${g('Est. LOC')}>Size</td><td>${(f.size / 1024).toFixed(1)} KB · ~${f.loc} lines</td></tr>
      <tr><td>Lines changed</td><td>${f.lines.toLocaleString()}</td></tr>
      <tr><td${g('Age')}>Last change</td><td>${ago(f.last)}</td></tr>
      <tr><td>Top authors</td><td>${f.top.map(([n, c]) => `${esc(n)} (${c})`).join(', ') || '–'}</td></tr></table></div>
    ${coupled ? `<div class="sub"><h3${g('Coupling')}>Usually changes together with</h3><ul class="lst">${coupled}</ul></div>` : ''}
    ${recent ? `<div class="sub"><h3>Recent commits</h3><ul class="lst">${recent}</ul></div>` : ''}`;
  linkFiles($('inspector'));
  $('bCode').onclick = () => openCode(f.path, f.issues?.list.slice().sort((a, b) => SEV[b.sev] - SEV[a.sev])[0]?.line);
  $('inspector').querySelectorAll('[data-goto]').forEach((li) => (li.onclick = () => openCode(f.path, +li.dataset.goto)));
  refreshInspectorIssues();
  $('bBlast').onclick = () => runImpact([f.path], null, `Blast radius of ${name}`);
  $('bOwn').onclick = () => { showTab('people'); const top = f.top[0]?.[0]; if (top) focusAuthor(top); };
  $('inspector').parentElement.scrollTop = 0;
}
function linkFiles(root) {
  root.querySelectorAll('[data-p]').forEach((el) => (el.onclick = () => { const k = city.index.get(el.dataset.p); if (k !== undefined) select(k, true); }));
}
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

/** Top-of-Explore summary of the deep analyses, each with a button to its full view. */
function showDeep() {
  const el = $('deepSec'); if (!el || !state?.analysis) return;
  const sc = state.scan, A = state.analysis.arch, fixes = state.data.commits.filter(isFix).length, demo = state.data.name.startsWith('demo/');
  const row = (icon, title, body, btn, id) => `<li><i class="di">${icon}</i><div><b>${title}</b><small>${body}</small></div>${btn ? `<button class="btn sm" id="${id}">${btn}</button>` : ''}</li>`;
  const scanning = !sc || !sc.done;
  el.innerHTML = `<h3>Deep analysis</h3><ul class="deep">
    ${row('⇢', 'Traced data flows', scanning ? 'Reading the code…' : sc.traced ? `<span class="bad">${sc.traced}</span> place${sc.traced === 1 ? '' : 's'} where user input reaches a dangerous call (SQL, shell, eval, files, HTML…), traced line by line` : 'No user input reaches a dangerous call ✓', !scanning && sc.traced ? 'See paths' : '', 'deepTaint')}
    ${row('◫', 'Architecture', !A ? 'Mapping imports after the scan…' : A.nodes < 4 ? 'Too few linked source files to map' : `${A.cycles.length ? `<span class="bad">${A.cycles.length}</span> import cycle${A.cycles.length === 1 ? '' : 's'}` : 'No import cycles ✓'} · ${A.modules.length} modules · modularity ${A.q.toFixed(2)} (folders ${A.folderQ.toFixed(2)})`, A && A.nodes >= 4 ? 'Show map' : '', 'deepArch')}
    ${row('⟵', 'Bug origins', !fixes ? 'No bug-fix commits in the analysed history' : !demo && !getToken() ? `${fixes} bug fixes found. Add a token to trace which commits introduced them` : szz?.summary && szz.repo === state.data.name ? `${szz.summary.traced} of ${szz.summary.fixes} fixes traced · bugs lived a median of ${days(szz.summary.medianDays).replace(' earlier', '')}` : `${fixes} bug fixes found: trace which commits introduced them`, fixes && (demo || getToken()) ? 'Trace' : '', 'deepSzz')}
  </ul>`;
  const go = (id, fn) => { const b = $(id); if (b) b.onclick = fn; };
  go('deepTaint', () => { issueFilter.q = 'traced'; showTab('issues'); showIssues(); });
  go('deepArch', () => { $('colorBy').value = 'module'; restyle(); $('archSec').scrollIntoView({ behavior: 'smooth', block: 'start' }); });
  go('deepSzz', () => { showTab('proof'); const s2 = $('szzSec'); s2?.scrollIntoView({ behavior: 'smooth', block: 'start' }); if (!szz || szz.repo !== state.data.name) $('szzRun')?.click(); });
}
function showArch() {
  const el = $('archSec'), A = state.analysis.arch; if (!el) return;
  if (!A) { el.innerHTML = `<h3>Architecture</h3><p class="hint">Mapped from the real imports once the code scan finishes.</p>`; return; }
  if (A.nodes < 4) { el.innerHTML = `<h3>Architecture</h3><p class="hint">Too few linked source files to map modules (${A.nodes}).</p>`; return; }
  const better = A.q - A.folderQ;
  el.innerHTML = `<h3>Architecture: how the code is really wired</h3>
    <p class="hint">Built from ${A.edges} links between ${A.nodes} source files: imports read from the code plus files that change together in git. Groups found by the Louvain method.</p>
    <table><tr><td${g('modularity')}>Modularity of real groups</td><td><b>${A.q.toFixed(2)}</b></td></tr>
      <tr><td>Same score for the folder layout</td><td>${A.folderQ.toFixed(2)} ${A.q < 0.3 ? '<span class="pill sev-low">no clear modules: everything is wired to everything</span>' : better > 0.1 ? '<span class="pill sev-medium">folders don\'t match the wiring</span>' : '<span class="pill sev-none">folders match</span>'}</td></tr>
      <tr><td>Import cycles</td><td>${A.cycles.length ? `<b class="bad">${A.cycles.length}</b>` : '0 ✓'}</td></tr></table>
    <button id="archColour" class="btn block">Colour the city by module</button>
    ${A.cycles.length ? `<h4>Import cycles <small class="hint">files that (indirectly) import each other: they can't be understood, tested or reused separately</small></h4>
    <ul class="lst arch">${A.cycles.slice(0, 6).map((c, i) => `<li><div><b>${c.files.length} files</b> <button class="btn sm" data-cycle="${i}">Show</button>
      <small class="loop">${c.loop.map((p) => `<span class="f" data-p="${esc(p)}">${esc(p.split('/').pop())}</span>`).join(' → ')}</small></div></li>`).join('')}</ul>` : ''}
    <h4>Modules <small class="hint">cohesion = share of each group's links that stay inside it</small></h4>
    <ul class="lst arch">${A.modules.slice(0, 8).map((m, i) => `<li><i class="sw" style="background:${MODULE_COL[i % MODULE_COL.length]}"></i><div><b>${esc(modLabel(m))}</b>
      <small>${m.files.length} files · cohesion ${Math.round(m.cohesion * 100)}% · spans ${m.spread} folder${m.spread === 1 ? '' : 's'}${m.spread > 1 ? `: ${m.folders.slice(0, 3).map(([d]) => esc(d)).join(', ')}` : ''}</small></div></li>`).join('')}</ul>
    ${A.misplaced.length ? `<h4>Possibly misplaced files <small class="hint">they live in one folder but are wired to another</small></h4>
    <ul class="lst arch">${A.misplaced.slice(0, 6).map((x) => `<li><div><span class="f" data-p="${esc(x.path)}">${esc(x.path)}</span>
      <small>${Math.round(x.share * 100)}% of its links go to <b>${esc(x.to)}/</b> (weight ${x.toW} vs ${x.homeW} in its own folder)</small></div></li>`).join('')}</ul>` : ''}`;
  linkFiles(el);
  $('archColour').onclick = () => { $('colorBy').value = 'module'; restyle(); };
  el.querySelectorAll('[data-cycle]').forEach((b) => (b.onclick = () => {
    const c = A.cycles[+b.dataset.cycle], m = new Map(c.files.map((p) => [p, '#d29922']));
    for (const p of c.loop) m.set(p, '#f85149');
    setFocus(m, `Import cycle: ${c.files.length} files · red = the shortest loop`);
  }));
}
function showStats() {
  queueMicrotask(showDeep);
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
  const pct = (v) => (v == null || isNaN(v) ? '–' : (v * 100).toFixed(0) + '%');
  const L = PRETRAINED?.loro;
  const src = m.source === 'pretrained' && PRETRAINED
    ? `Pre-trained on ${PRETRAINED.repos} public repositories (${(PRETRAINED.commits || 0).toLocaleString()} commits, ${PRETRAINED.date}).`
    : 'Fitted on this repository’s own history (no pre-trained model.json loaded).';
  const card = m.source === 'pretrained' && L ? `<details class="mcard"><summary>Model card · AUC ${L.auc.toFixed(2)} on unseen repos (commit-count baseline ${L.baseAuc.toFixed(2)})</summary>
    <p>${esc(PRETRAINED.method || '')}</p><p>Beats the commit-count baseline on ${L.beatsBaseline} of ${L.repos || PRETRAINED.repos} repositories. Top-10 hit rate ${pct(L.p10)} (baseline ${pct(L.baseP10)}).</p>
    ${PRETRAINED.labels ? `<p><b>What counts as a bug:</b> ${esc(PRETRAINED.labels.rule)}${PRETRAINED.labels.confirmedRepos ? ` ${PRETRAINED.labels.confirmedRepos} repositories also had GitHub bug labels, used as confirmed bugs.` : ''}</p>` : ''}
    ${PRETRAINED.eval?.conf300 ? `<p>Checked against <b>confirmed bugs only</b> (issues labelled “bug”): AUC ${PRETRAINED.eval.conf300.auc.toFixed(2)} vs baseline ${PRETRAINED.eval.conf300.baseAuc.toFixed(2)} on ${PRETRAINED.eval.conf300.repos} repositories.</p>` : ''}
    ${PRETRAINED.eval?.clean100 ? `<p>With only 100 commits of history (e.g. no token): AUC ${PRETRAINED.eval.clean100.auc.toFixed(2)} vs baseline ${PRETRAINED.eval.clean100.baseAuc.toFixed(2)}.</p>` : ''}
    <table class="loro"><tr><th>Held-out repo</th><th>AUC</th><th>Baseline</th></tr>${L.perRepo.map((r) =>
      `<tr><td><a href="https://github.com/${esc(r.repo)}" target="_blank" rel="noopener">${esc(r.repo)}</a></td><td class="${r.auc > r.baseAuc ? 'good' : 'bad'}">${r.auc.toFixed(2)}</td><td>${r.baseAuc.toFixed(2)}</td></tr>`).join('')}</table>
    <p>Limits: bug fixes are detected from commit messages, so repos that don't write "fix" in messages are under-counted. A high score means "statistically likely to need a fix", never "has a bug" — the Issues tab is for proven problems.</p></details>` : '';
  let html = `<h3>Bug-risk prediction</h3><table>
    <tr><td>History analysed</td><td>${m.commits} commit${m.commits === 1 ? '' : 's'}</td></tr>
    <tr><td>Bug-fix commits found</td><td title="Commits whose message reports a fix — typo, lint, docs-only and test-only commits are not counted">${m.fixCount}</td></tr>${m.codeTotal ? `
    <tr><td>Code read for signals</td><td>${m.codeRead} of ${m.codeTotal} code files</td></tr>` : ''}`;
  if (!m.ok) { el.innerHTML = html + `</table><p class="na-box">${esc(m.reason)}</p>`; return; }
  if (m.eval && !isNaN(m.eval.auc)) {
    const e = m.eval, win = e.auc > e.baseAuc + 0.02, weak = +e.auc.toFixed(2) < 0.6;
    html += `<tr><td title="${esc(GLOSSARY.AUC)}">Tested on this repo (AUC)</td><td class="${weak ? 'bad' : win ? 'good' : ''}">${e.auc.toFixed(2)}${weak ? ' · weak' : ''}</td></tr>
      <tr><td>Baseline: commit count only</td><td>${e.baseAuc.toFixed(2)}</td></tr>
      <tr><td>Top-10 hit rate (model)</td><td>${pct(e.p10)}</td></tr>
      <tr><td>Random pick would hit</td><td>${pct(e.prevalence)}</td></tr></table>
      <p>Test: the model scored files using only the older ${e.trainCommits + e.labelCommits} commits, then we checked which files really got bug fixes in the newest ${e.testCommits} commits (${e.positives} files did).${weak ? ' <b>Result is weak for this repo — treat the scores as a rough guide.</b>' : ''}</p>`;
  } else html += `</table><p>Not enough bug-fix history in this repo to test the model here (needs ≥${30} commits and ≥6 fixes).</p>`;
  const mx = Math.max(...m.weights.map((w) => Math.abs(w[1])));
  html += `<h3 style="margin-top:14px">What the model learned</h3>` + m.weights.map(([n, w]) =>
    `<div class="w"><span>${esc(n)}</span><i style="width:${(Math.abs(w) / mx) * 100}px;background:${w > 0 ? 'var(--red)' : 'var(--blue)'}"></i></div>`).join('');
  html += `<p>${src} Click any building to see exactly which of these facts drove its score, with links to the commits.</p>` + card;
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

// ---------------------------------------------------------------- evidence scan (proven issues)
let PRETRAINED = null;
const pretrainedReady = fetch('model.json').then((r) => (r.ok ? r.json() : null)).then((j) => (PRETRAINED = j && Array.isArray(j.w) ? j : null)).catch(() => null);
let astWorker = null, astSeq = 0;
const astCalls = new Map();
/** Parse a file with Tree-sitter in a worker. Resolves to {lang, functions, calls, commentOnly} or null (unsupported language). */
function astInWorker(path, text) {
  if (!astWorker) {
    astWorker = new Worker('ast.worker.js?v=5');
    const reset = () => { astWorker?.terminate(); astWorker = null; for (const cb of astCalls.values()) cb(null); astCalls.clear(); };
    astWorker.onmessage = (e) => { const cb = astCalls.get(e.data.id); astCalls.delete(e.data.id); cb?.(e.data.result); if (e.data.fatal) reset(); };
    astWorker.onerror = reset;
  }
  const id = ++astSeq;
  return new Promise((res) => { astCalls.set(id, res); astWorker.postMessage({ id, path, text }); setTimeout(() => { if (astCalls.delete(id)) res(null); }, 15000); });
}
let scanWorker = null, scanSeq = 0;
const workerCalls = new Map();
function scanInWorker(path, text) {
  if (!scanWorker) {
    scanWorker = new Worker(new URL('./scan.worker.js?v=5', import.meta.url), { type: 'module' });
    scanWorker.onmessage = (e) => { const cb = workerCalls.get(e.data.id); workerCalls.delete(e.data.id); cb?.(e.data); };
  }
  const id = ++scanSeq;
  return new Promise((res) => { workerCalls.set(id, res); scanWorker.postMessage({ id, path, text }); });
}
const textCache = new Map();
async function fetchText(path, size) {
  const k = state.data.name + '@' + state.data.branch + ':' + path;
  if (textCache.has(k)) return textCache.get(k);
  let text;
  if (state.data.name.startsWith('demo/')) text = demoText(path);
  else {
    const token = getToken(), enc = path.split('/').map(encodeURIComponent).join('/');
    // Public repos: raw.githubusercontent.com does not count against the API rate limit.
    const r = state.data.private
      ? await fetch(`https://api.github.com/repos/${state.data.name}/contents/${enc}?ref=${encodeURIComponent(state.data.branch)}`, { headers: { Accept: 'application/vnd.github.raw', ...(token ? { Authorization: `Bearer ${token}` } : {}) } })
      : await fetch(`https://raw.githubusercontent.com/${state.data.name}/${encodeURIComponent(state.data.branch)}/${enc}`);
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    text = await r.text();
  }
  if (textCache.size > 400) textCache.delete(textCache.keys().next().value);
  textCache.set(k, text);
  return text;
}

async function startScan() {
  const run = ++scanRun, data = state.data, a = state.analysis;
  const cands = data.files.map((f) => ({ f, p: scanPriority(f.path, f.size) })).filter((x) => x.p >= 0).sort((x, y) => y.p - x.p);
  const limit = data.private && !getToken() ? 0 : 2500;
  const todo = cands.slice(0, limit);
  const sc = state.scan = { run, total: todo.length, done: false, scanned: 0, failed: 0, skipped: cands.length - todo.length, findings: [], metrics: new Map(), ast: new Map(), commentDropped: 0, traced: 0, deps: { status: 'pending' } };
  // path-only checks (keys, node_modules) for every file, plus repo-level checks
  for (const f of data.allPaths || data.files.map((x) => x.path)) {
    if (/(^|\/)(id_rsa|id_dsa|id_ecdsa|id_ed25519)$|\.(pem|key|p12|pfx|keystore|jks)$/i.test(f)) sc.findings.push({ rule: 'key-file-committed', sev: 'high', conf: 'certain', file: f, line: 0, snippet: '' });
  }
  if ((data.allPaths || []).some((p) => /(^|\/)node_modules\//.test(p))) sc.findings.push({ rule: 'deps-committed', sev: 'medium', conf: 'certain', file: (data.allPaths.find((p) => /node_modules\//.test(p)).match(/^(.*?node_modules)\//) || [])[1] || 'node_modules', line: 0, snippet: '' });
  for (const f of scanRepo(data.allPaths || data.files.map((x) => x.path))) sc.findings.push({ ...f, conf: confidenceOf(f.rule) });
  updateScanUI();
  const manifests = [];
  let lastUi = 0;
  await pool(todo, 8, async ({ f }) => {
    if (run !== scanRun) return;
    try {
      const text = await fetchText(f.path, f.size);
      if (run !== scanRun) return;
      if (/(^|\/)(package(-lock)?\.json|requirements[^/]*\.txt|go\.mod|pubspec\.lock|Gemfile\.lock|composer\.lock|Cargo\.lock|pom\.xml)$/.test(f.path)) manifests.push({ path: f.path, text });
      const [res, ast] = await Promise.all([scanInWorker(f.path, text), astInWorker(f.path, text)]);
      if (res.metrics) sc.metrics.set(f.path, res.metrics);
      let found = res.findings.filter((x) => x.rule !== 'key-file-committed' && x.rule !== 'deps-committed');
      if (ast) { // real parse: drop code-pattern matches that sit in comments; exact structure findings
        sc.ast.set(f.path, { lang: ast.lang, functions: ast.functions, calls: ast.calls });
        const cmt = new Set(ast.commentOnly);
        const before = found.length;
        found = found.filter((x) => !(cmt.has(x.line) && codePatternRule(x.rule)) && x.rule !== 'deep-nesting' && x.rule !== 'long-function');
        sc.commentDropped += before - found.length - res.findings.filter((x) => x.rule === 'deep-nesting' || x.rule === 'long-function').length;
        found.push(...astFindings(f.path, ast, text));
        const tf = taintFindings(f.path, ast.taint); // traced flows replace the plain pattern match on the same line
        if (tf.length) {
          const drop = new Set(tf.flatMap((t) => (TAINT_SUPERSEDES[t.rule] || []).flatMap((r) => t.flow.map((st) => r + ':' + st.line))));
          found = found.filter((x) => !drop.has(x.rule + ':' + x.line));
          found.push(...tf); sc.traced += tf.length;
        }
      }
      sc.findings.push(...found);
    } catch { sc.failed++; }
    sc.scanned++;
    if (performance.now() - lastUi > 400) { lastUi = performance.now(); applyFindings(); updateScanUI(); }
  });
  if (run !== scanRun) return;
  buildCallIndex(sc);
  recomputeRisk(sc);
  // dependency vulnerabilities (OSV.dev)
  const deps = parseManifests(manifests);
  sc.deps = { status: deps.length ? 'checking' : 'none', count: deps.length };
  updateScanUI();
  if (deps.length && !data.name.startsWith('demo/')) {
    try { const v = await checkVulnerabilities(deps); sc.findings.push(...v.map((x) => ({ ...x, conf: 'certain' }))); sc.deps = { status: 'ok', count: deps.length, vulns: v.length }; }
    catch (e) { sc.deps = { status: 'error', count: deps.length, error: e.message }; }
  } else if (deps.length) sc.deps = { status: 'demo', count: deps.length };
  if (run !== scanRun) return;
  sc.done = true;
  applyFindings(); updateScanUI(); showReport(); showDeep();
  status(`Scan complete: ${countBy(visibleFindings()).total} proven issue${countBy(visibleFindings()).total === 1 ? '' : 's'} in ${sc.scanned} files`, false, true);
}
let scanRun = 0;

/** Name-based call graph across every parsed file: name -> {calls, files}. */
function buildCallIndex(sc) {
  const idx = new Map();
  for (const [path, a] of sc.ast) for (const [name, n] of Object.entries(a.calls)) {
    const e = idx.get(name) || { calls: 0, files: new Set() }; e.calls += n; e.files.add(path); idx.set(name, e);
  }
  sc.callIndex = idx;
}
const calledFrom = (name) => state.scan?.callIndex?.get(name) || null;
function functionsHtml(path, fns, limit = 8) {
  if (!fns?.length) return '';
  const rows = [...fns].filter((f) => f.name !== '(anonymous)' || f.complexity > 5).sort((a, b) => b.complexity - a.complexity).slice(0, limit);
  const col = (c) => (c >= 30 ? 'var(--red)' : c >= 15 ? 'var(--amber)' : c >= 8 ? 'var(--text)' : 'var(--dim)');
  return `<ul class="fnlist">${rows.map((f) => { const cf = calledFrom(f.name);
    return `<li data-goto="${f.line}"><span class="fn">${esc(f.name)}</span><span class="cx" style="color:${col(f.complexity)}" title="Cyclomatic complexity: independent paths through the function">${f.complexity}</span>
      <small>lines ${f.line}–${f.endLine} · ${f.params} param${f.params === 1 ? '' : 's'} · nesting ${f.nesting}${cf ? ` · called ${cf.calls}× in ${cf.files.size} file${cf.files.size === 1 ? '' : 's'} (by name)` : ''}</small></li>`; }).join('')}</ul>`;
}

/** Re-score bug risk once the code has been read: adds code signals (size in LOC, complexity, fan-in, tests…). */
function recomputeRisk(sc) {
  const data = state.data, a = state.analysis;
  const code = linkMetrics(sc.metrics, data.files.map((f) => f.path));
  const model = predictRisk(data.files, data.commits, PRETRAINED, code);
  model.codeRead = sc.metrics.size; model.codeTotal = [...code.values()].filter((c) => c.code).length;
  a.model = model;
  for (const f of a.files) f.risk = model.ok ? model.risk.get(f.path) ?? null : null;
  const deps = new Map(); for (const [p, c] of code) if (c.deps) deps.set(p, c.deps);
  a.arch = architecture({ paths: data.files.map((f) => f.path), deps, pairs: a.pairs, include: (p) => isCode(p) && !isTestPath(p) });
  showArch(); showDeep();
  restyle(); showModel();
  if (selected >= 0) select(selected, false);
}

const dismissKey = () => 'cc:dismiss:' + state.data.name;
const dismissed = () => new Set(JSON.parse(localStorage.getItem(dismissKey()) || '[]'));
const fid = (x) => `${x.rule}|${x.file}|${x.line}|${x.advisory || ''}`;
function visibleFindings() {
  const d = dismissed();
  return (state.scan?.findings || []).filter((x) => !d.has(fid(x)));
}
const countBy = (xs) => { const c = { high: 0, medium: 0, low: 0, info: 0, total: xs.length }; for (const x of xs) c[x.sev]++; return c; };

/** attach per-file issue counts to buildings */
function applyFindings() {
  const a = state.analysis, sc = state.scan; if (!sc) return;
  const scannedPaths = new Set();
  for (const f of a.files) f.issues = null;
  const fileSet = new Set(a.files.map((f) => f.path));
  for (const x of visibleFindings()) {
    const f = a.byPath.get(x.file); if (!f) continue;
    f.issues ||= { high: 0, medium: 0, low: 0, info: 0, list: [], max: null };
    f.issues[x.sev]++; f.issues.list.push(x);
    if (!f.issues.max || SEV[x.sev] > SEV[f.issues.max]) f.issues.max = x.sev;
  }
  // mark scanned files without findings as clean
  const done = new Set(sc.findings.map((x) => x.file));
  if (sc.done) for (const f of a.files) if (!f.issues && scanPriority(f.path, f.size) >= 0) f.issues = { high: 0, medium: 0, low: 0, info: 0, list: [], max: 'none' };
  restyle();
  if (selected >= 0) refreshInspectorIssues();
}

function updateScanUI() { showIssues(); }

// ---------------------------------------------------------------- Issues tab
const SEV_LABEL = { high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
const CONF_LABEL = { certain: 'Certain', likely: 'Likely', check: 'Needs review' };
const CONF_HINT = {
  certain: 'The matched code is itself the problem (e.g. a committed key, a parse error, an empty catch).',
  likely: 'A known-dangerous pattern; almost always a real problem, but check the context.',
  check: 'Worth a human look; the pattern can be safe depending on where the value comes from.',
};
const issueFilter = { sev: new Set(['high', 'medium', 'low']), conf: 'all', q: '' };
function showIssues() {
  const el = $('tab-issues'); if (!el || !state?.scan) return;
  const sc = state.scan, all = visibleFindings();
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
    <h3>Proven issues · ${esc(state.data.name)}</h3>
    <div class="tiles four">
      ${['high', 'medium', 'low', 'info'].map((k) => `<button class="tile sevtile ${k} ${issueFilter.sev.has(k) ? 'on' : ''}" data-sev="${k}"><div class="v">${c[k]}</div><div class="k">${SEV_LABEL[k]}</div></button>`).join('')}
    </div>
    ${sc.done ? `<p class="hint">Scanned ${sc.scanned} file${sc.scanned === 1 ? '' : 's'}${sc.failed ? ` (${sc.failed} could not be read)` : ''}${sc.skipped ? ` · ${sc.skipped} skipped (binary/vendored or over limit)` : ''}. Every item below shows the exact line and the public rule (CWE) it breaks.${sc.ast?.size ? ` ${sc.ast.size} files were fully parsed with Tree-sitter${sc.commentDropped ? `; ${sc.commentDropped} pattern match${sc.commentDropped === 1 ? ' was' : 'es were'} dropped because the parser confirmed ${sc.commentDropped === 1 ? 'it was' : 'they were'} inside comments` : ''}.${sc.traced ? ` ${sc.traced} issue${sc.traced === 1 ? ' was' : 's were'} confirmed by tracing user input step by step to a dangerous call (taint tracking).` : ''}` : ''}</p>`
      : sc.total ? `<div class="prog"><i style="width:${pct}%"></i></div><p class="hint">Scanning ${sc.scanned} / ${sc.total} files…</p>` : `<p class="hint">${state.data.private && !getToken() ? 'Add a token to scan this private repo.' : 'Nothing to scan.'}</p>`}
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
  el.querySelectorAll('[data-open]').forEach((s2) => (s2.onclick = () => { const k = city.index.get(s2.dataset.open); if (k !== undefined) { selected = k; restyle(); flyTo(k); } openCode(s2.dataset.open, +s2.dataset.line); }));
  el.querySelectorAll('[data-dismiss]').forEach((b) => (b.onclick = () => { const d = dismissed(); d.add(b.dataset.dismiss); localStorage.setItem(dismissKey(), JSON.stringify([...d])); applyFindings(); showIssues(); }));
  if ($('undismiss')) $('undismiss').onclick = () => { localStorage.removeItem(dismissKey()); applyFindings(); showIssues(); };
  $('issuesColor').onclick = () => { $('colorBy').value = 'issues'; restyle(); };
  $('issuesCopy').onclick = () => {
    const md = [`## CodeCity proven issues — ${state.data.name}`, '', ...ordered.flatMap(([rid, xs]) => {
      const r = ruleInfo(rid); return [`### ${SEV_LABEL[xs[0].sev]}: ${r.title} (${xs.length})`, `${r.why} **Fix:** ${r.fix}${r.cwe ? ` ([CWE-${r.cwe}](${cweUrl(r.cwe)}))` : ''}`, '',
        ...xs.map((x) => `- [ ] \`${x.file}${x.line ? ':' + x.line : ''}\`${x.detail ? ' — ' + x.detail : ''}${x.flow ? '\n' + x.flow.map((st) => `  - line ${st.line}: ${st.note}`).join('\n') : ''}`), ''];
    })].join('\n');
    navigator.clipboard?.writeText(md); $('issuesCopy').textContent = '✓ Copied';
  };
  // tab badge
  const b = document.querySelector('#tabs [data-tab=issues] .badge');
  if (b) { const hi = c.high + c.medium; b.textContent = hi || ''; b.hidden = !hi; }
}

function refreshInspectorIssues() {
  const box = $('inspIssues'); if (!box) return;
  const f = city.lots[selected]?.f; if (!f) return;
  box.innerHTML = inspectorIssuesHtml(f);
  box.querySelectorAll('[data-open]').forEach((s2) => (s2.onclick = () => openCode(s2.dataset.open, +s2.dataset.line)));
}
/** A traced data flow: where the untrusted value enters, each place it is copied, and the dangerous call. */
function flowHtml(x) {
  return `<ol class="flow">${x.flow.map((s, i) => `<li class="${i === 0 ? 'src' : i === x.flow.length - 1 ? 'sink' : ''}">
    <span class="f" data-open="${esc(x.file)}" data-line="${s.line}">line ${s.line}</span> <small>${esc(s.note)}</small><code class="snip">${esc(s.code)}</code></li>`).join('')}</ol>`;
}
function inspectorIssuesHtml(f) {
  if (!state.scan) return '';
  if (!f.issues) return `<h3>Proven issues</h3><p class="hint">${state.scan.done ? 'This file was not scanned (binary, vendored or too large).' : 'Scanning…'}</p>`;
  const xs = [...f.issues.list].sort((a, b) => SEV[b.sev] - SEV[a.sev] || a.line - b.line);
  if (!xs.length) return `<h3>Proven issues</h3><p class="hint ok">✓ No rule violations found in this file.</p>`;
  return `<h3>Proven issues (${xs.length})</h3><ul class="occ">${xs.slice(0, 12).map((x) => `<li>
    <div class="loc"><span class="pill sev-${x.sev}">${SEV_LABEL[x.sev]}</span> <span class="f" data-open="${esc(x.file)}" data-line="${x.line}">${esc(ruleInfo(x.rule)?.title || x.rule)}${x.line ? ' · line ' + x.line : ''}</span></div>
    ${x.flow ? flowHtml(x) : `${x.snippet ? `<code class="snip">${esc(x.snippet)}</code>` : ''}${x.detail ? `<small>${esc(x.detail)}</small>` : ''}`}</li>`).join('')}</ul>
    ${xs.length > 12 ? `<p class="hint">+${xs.length - 12} more in the Issues tab.</p>` : ''}`;
}

function riskExplainHtml(f) {
  const m = state.analysis.model;
  if (!m.ok) return `<div class="sub"><h3>Predicted bug risk</h3><p class="hint">${esc(m.reason)}</p></div>`;
  const parts = m.contrib.get(f.path) || [], st = m.stats.get(f.path);
  const mx = Math.max(1e-9, ...parts.map((p) => Math.abs(p.c)));
  const fixes = st.fixes.slice().sort((a, b) => b.date - a.date);
  return `<div class="sub"><h3 title="${esc(GLOSSARY['Predicted bug risk'])}">Why the risk score is ${Math.round(f.risk * 100)}</h3>
    <p class="hint">Each bar is one measured fact about this file compared with the rest of this repo. Red pushes risk up, blue pulls it down.</p>
    ${parts.slice(0, 6).map((p) => `<div class="why-row"><span>${esc(describe(p.key, st))}</span><i style="width:${(Math.abs(p.c) / mx) * 90}px;background:${p.c > 0 ? 'var(--red)' : 'var(--blue)'}"></i></div>`).join('')}
    ${fixes.length ? `<h3 style="margin-top:12px">Evidence: bug-fix commits on this file</h3><ul class="lst">${fixes.slice(0, 6).map((c) => `<li><a target="_blank" rel="noopener" href="https://github.com/${esc(state.data.name)}/commit/${esc(c.sha)}">${esc(c.msg)} ↗</a><small><code>${esc(c.sha)}</code> · ${esc(c.author)} · ${new Date(c.date).toISOString().slice(0, 10)} <button class="btn sm" data-origin="${esc(c.sha)}" title="Find the commit that introduced the lines this fix repaired (SZZ)">Where did this bug come from?</button></small><div class="origin" data-origin-out="${esc(c.sha)}">${originCache.has(c.sha) ? originHtml(originCache.get(c.sha)) : ''}</div></li>`).join('')}</ul>` : ''}
  </div>`;
}

// ---------------------------------------------------------------- bug origins (SZZ)
// For a bug-fix commit: blame the lines it repaired on the commit before it -> the commits that wrote them.
const originCache = new Map();
const BLAME_Q = `query($owner:String!,$repo:String!,$ref:String!,$path:String!){repository(owner:$owner,name:$repo){object(expression:$ref){...on Commit{blame(path:$path){ranges{startingLine endingLine commit{oid committedDate messageHeadline additions deletions parents(first:2){totalCount}}}}}}}}`;
function szzIO() {
  const name = state.data.name, token = getToken();
  if (name.startsWith('demo/')) return demoSZZ();
  return {
    getCommit: async (sha) => { const d = await gh(`/repos/${name}/commits/${sha}`, token);
      return { sha: d.sha, date: Date.parse(d.commit.author.date), msg: d.commit.message.split('\n')[0], parents: (d.parents || []).map((p) => p.sha), files: d.files || [] }; },
    blame: async (path, ref) => {
      if (!token) throw new Error('needs a GitHub token');
      const [owner, repo] = name.split('/');
      const r = await fetch('https://api.github.com/graphql', { method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ query: BLAME_Q, variables: { owner, repo, ref, path } }) });
      const j = await r.json().catch(() => ({}));
      if (!r.ok || j.errors) throw new Error(j.errors?.[0]?.message || j.message || `GitHub ${r.status}`);
      const ranges = j.data?.repository?.object?.blame?.ranges; if (!ranges) throw new Error('file not found at that commit');
      return ranges.map((x) => ({ start: x.startingLine, end: x.endingLine, sha: x.commit.oid, date: Date.parse(x.commit.committedDate), msg: x.commit.messageHeadline, size: x.commit.additions + x.commit.deletions, merge: x.commit.parents.totalCount > 1 }));
    },
  };
}
/** Offline demo: synthetic diffs, blamed on the earlier demo commits that really touched the same file. */
function demoSZZ() {
  const cs = sortedCommits();
  return {
    getCommit: async (sha) => { const i = cs.findIndex((c) => c.sha === sha), c = cs[i];
      return { sha, date: c.date, msg: c.msg, parents: i > 0 ? [cs[i - 1].sha] : [], files: c.files.filter((f) => isCode(f.path)).slice(0, 2).map((f) => ({ filename: f.path, status: 'modified', patch: '@@ -3,3 +3,3 @@\n-  if (value > limit) return cache[key];\n-  total = total + item.size;\n+  if (value >= limit) return cache.get(key);\n+  total += item.size ?? 0;\n   return total;' })) }; },
    blame: async (path, ref) => { const at = cs.find((c) => c.sha === ref)?.date ?? Date.now();
      const prev = cs.filter((c) => c.date <= at && c.files.some((f) => f.path === path));
      const a = prev.at(-1), b = prev.at(-Math.min(3, prev.length)) || a; if (!a) throw new Error('no history');
      const size = (c) => c.files.reduce((s2, f) => s2 + (f.ch || 0), 0);
      return [{ start: 1, end: 3, sha: b.sha, date: b.date, msg: b.msg, size: size(b) }, { start: 4, end: 99, sha: a.sha, date: a.date, msg: a.msg, size: size(a) }]; },
  };
}
const days = (d) => (d < 1 ? 'the same day' : d < 60 ? `${Math.round(d)} day${Math.round(d) === 1 ? '' : 's'} earlier` : d < 730 ? `${Math.round(d / 30)} months earlier` : `${(d / 365).toFixed(1)} years earlier`);
const commitLink = (sha, text) => `<a target="_blank" rel="noopener" href="https://github.com/${esc(state.data.name)}/commit/${esc(sha)}">${text}</a>`;
function originHtml(r) {
  if (r.error) return `<p class="hint">${esc(r.error)}</p>`;
  if (!r.origins.length) return `<p class="hint">Couldn't trace: ${esc(r.reason || 'no lines to blame')}.${r.files.some((f) => f.skipped) ? ' ' + esc(r.files.filter((f) => f.skipped).map((f) => `${f.path.split('/').pop()}: ${f.skipped}`).join('; ')) : ''}</p>`;
  const o = r.origins[0];
  return `<div class="og"><b>Most likely introduced by</b> ${commitLink(o.sha, `<code>${esc(o.sha.slice(0, 7))}</code> ${esc((o.msg || '').slice(0, 80))} ↗`)}
    <small>${days(o.days)} · wrote ${o.lines} of the ${r.lines} line${r.lines === 1 ? '' : 's'} this fix repaired${o.size != null ? ` · that commit changed ${o.size} lines` : ''}</small>
    ${o.sample.map((x) => `<code class="snip" title="${esc(x.path)}:${x.line} before the fix">${esc(x.text)}</code>`).join('')}
    ${r.origins.length > 1 ? `<small>Also: ${r.origins.slice(1, 4).map((x) => `${commitLink(x.sha, `<code>${esc(x.sha.slice(0, 7))}</code>`)} (${x.lines} line${x.lines === 1 ? '' : 's'})`).join(', ')}</small>` : ''}</div>`;
}
document.addEventListener('click', async (e) => {
  const b = e.target.closest?.('[data-origin]'); if (!b) return;
  const sha = b.dataset.origin, out = document.querySelector(`[data-origin-out="${CSS.escape(sha)}"]`);
  if (!state.data.name.startsWith('demo/') && !getToken()) { out.innerHTML = `<p class="hint">Tracing needs a GitHub token: line-by-line blame is only available in GitHub's GraphQL API, which requires sign-in. Click "Add token" (top right).</p>`; return; }
  b.disabled = true; out.innerHTML = '<p class="hint">Blaming the repaired lines…</p>';
  let r; try { r = await traceOrigin(sha, szzIO()); } catch (err) { r = { error: err.message || String(err) }; }
  if (!r.error) originCache.set(sha, r);
  out.innerHTML = originHtml(r); b.disabled = false;
});
// Repo-wide: trace the most recent bug fixes and summarise where bugs come from (never who).
let szz = null;
function szzHtml() {
  const fixes = sortedCommits().filter(isFix).reverse(), N = Math.min(12, fixes.length), demo = state.data.name.startsWith('demo/');
  const head = `<h3>Where do bugs come from?</h3><p class="hint">For each recent bug fix, CodeCity takes the lines it changed or deleted and asks git who last wrote them, on the commit just before the fix (the SZZ algorithm, refined: blank lines, comments, braces, tests and docs are ignored). That finds the change that most likely introduced the bug.</p>`;
  if (!N) return `<section id="szzSec">${head}<p class="na-box">No bug-fix commits in the analysed history.</p></section>`;
  if (!szz || szz.repo !== state.data.name) return `<section id="szzSec">${head}
    ${!demo && !getToken() ? '<p class="na-box">Needs a GitHub token: blame is only in GitHub\'s GraphQL API. Click "Add token".</p>' : `<button id="szzRun" class="btn block">Trace the last ${N} bug fixes</button><p class="hint">${demo ? 'Demo: the diffs are synthetic; blame uses the demo history.' : `About ${N * 4} API requests.`}</p>`}</section>`;
  if (szz.running) return `<section id="szzSec">${head}<p class="hint">Tracing fix ${szz.done} of ${szz.total}…</p></section>`;
  const S = szz.summary, pct = (x) => (isNaN(x) ? '–' : Math.round(x * 100) + '%');
  if (!S.traced) return `<section id="szzSec">${head}<p class="na-box">None of the ${S.fixes} fixes could be traced (they only added code, or blame failed).</p></section>`;
  return `<section id="szzSec">${head}
    <div class="proof-score">
      <div><b>${days(S.medianDays).replace(' earlier', '')}</b><small>median time a bug lived before its fix</small></div>
      <div class="${S.medianSize > S.baselineSize * 1.5 ? 'win' : ''}"><b>${isNaN(S.medianSize) ? '–' : S.medianSize}</b><small>lines changed by the median bug-introducing commit (typical commit here: ${isNaN(S.baselineSize) ? '–' : S.baselineSize})</small></div>
      <div><b>${S.fixInduced}/${S.traced}</b><small>bugs introduced by an earlier fix</small></div>
    </div>
    <p class="hint">${S.traced} of ${S.fixes} fixes traced. ${pct(S.bigShare)} of the bug-introducing commits changed over 200 lines, vs ${pct(S.bigBaseline)} of all analysed commits. ${S.within30} bug${S.within30 === 1 ? '' : 's'} were fixed within a month; ${S.overYear} lived over a year. This looks at commits, sizes and time, never at people.</p>
    <ul class="proof-list">${szz.traces.filter((t) => t.origins.length).map((t) => { const o = t.origins[0]; return `<li><div>${commitLink(t.fix.sha, esc(t.fix.msg.slice(0, 70)))}
      <small>⟵ ${commitLink(o.sha, `<code>${esc(o.sha.slice(0, 7))}</code> ${esc((o.msg || '').slice(0, 60))}`)} · ${days(o.days)}${o.size != null ? ` · ${o.size} lines` : ''}</small>
      ${o.sample[0] ? `<code class="snip">${esc(o.sample[0].text)}</code>` : ''}</div><span class="no" title="lines blamed">${o.lines}/${t.lines}</span></li>`; }).join('')}</ul>
    ${S.untraced.length ? `<p class="hint">Not traced: ${S.untraced.map((u) => `${commitLink(u.sha, esc(u.msg.slice(0, 40)))} (${esc(u.reason || '')})`).join(' · ')}</p>` : ''}
  </section>`;
}
document.addEventListener('click', async (e) => {
  if (e.target.id !== 'szzRun') return;
  const fixes = sortedCommits().filter(isFix).reverse().slice(0, 12), io = szzIO(), repo = state.data.name;
  szz = { repo, running: true, done: 0, total: fixes.length, traces: [] }; showProof();
  for (const c of fixes) {
    if (state.data.name !== repo) return;
    try { szz.traces.push(await traceOrigin(c.sha, io, { maxFiles: 4 })); } catch (err) { szz.traces.push({ fix: { sha: c.sha, msg: c.msg }, origins: [], files: [], lines: 0, reason: err.message || String(err) }); if (/limit/i.test(err.title || err.message)) break; }
    szz.done++; if ($('tab-proof').classList.contains('on')) showProof();
  }
  szz.running = false; szz.summary = summarize(szz.traces, state.data.commits, isFix); showProof(); showDeep();
});

// ---------------------------------------------------------------- proof (time machine)
// Rewind to a past date, predict with ONLY the history before it, then compare with what really happened after.
const PROOF_COL = { hit: '#3fb950', miss: '#6e7681', missed: '#d29922' };
let proofIdx = null;
const sortedCommits = () => [...state.data.commits].sort((a, b) => a.date - b.date);
function proofRun(cut) {
  const data = state.data, cs = sortedCommits();
  const before = cs.slice(0, cut), after = cs.slice(cut);
  // judge only files that already existed at the cutoff (touched before it, or never touched in the analysed history)
  const seenBefore = new Set(before.flatMap((c) => c.files.map((f) => f.path)));
  const touchedAfter = new Set(after.flatMap((c) => c.files.map((f) => f.path)));
  const files = data.files.filter((f) => seenBefore.has(f.path) || !touchedAfter.has(f.path));
  const model = predictRisk(files, before, PRETRAINED);
  if (!model.ok) return { before, after, error: model.reason };
  const broke = new Map();
  for (const c of after) if (isFix(c)) for (const f of c.files) { if (!broke.has(f.path)) broke.set(f.path, []); broke.get(f.path).push(c); }
  const rows = files.map((f) => ({ path: f.path, p: model.risk.get(f.path), churn: model.stats.get(f.path).churn, fixes: broke.get(f.path) || null }));
  const y = rows.map((r) => (r.fixes ? 1 : 0)), pos = y.reduce((a, b) => a + b, 0), N = Math.min(10, rows.length);
  const top = [...rows].sort((a, b) => b.p - a.p).slice(0, N), topChurn = [...rows].sort((a, b) => b.churn - a.churn).slice(0, N);
  return { before, after, rows, top, N, pos, hits: top.filter((r) => r.fixes).length, churnHits: topChurn.filter((r) => r.fixes).length,
    random: (pos / rows.length) * N, auc: auc(rows.map((r) => r.p), y), churnAuc: auc(rows.map((r) => r.churn), y),
    missed: rows.filter((r) => r.fixes && !top.includes(r)).sort((a, b) => b.p - a.p) };
}
function showProof() { showProofMain(); $('tab-proof').insertAdjacentHTML('beforeend', szzHtml()); linkFiles($('tab-proof')); }
function showProofMain() {
  const el = $('tab-proof'), cs = state.data.commits, n = cs.length, fixes = cs.filter(isFix).length;
  const head = `<h3>Proof: would CodeCity have predicted it?</h3>
    <p class="hint">We rewind to a past date, give the model <b>only the history before it</b>, and ask which files will need bug fixes. Then we check against what really happened afterwards. Nothing after the date is used to predict.</p>`;
  if (n < 30 || fixes < 4) {
    el.innerHTML = `<section>${head}<p class="na-box">This needs at least 30 commits and a few bug-fix commits in the analysed history (found ${n} commit${n === 1 ? '' : 's'}, ${fixes} bug fix${fixes === 1 ? '' : 'es'}). ${getToken() ? '' : 'Add a token to analyse up to 300 commits.'}</p></section>`;
    return;
  }
  const sorted = sortedCommits(), lo = Math.max(20, Math.floor(n * 0.4)), hi = Math.floor(n * 0.85);
  if (proofIdx == null || proofIdx < lo || proofIdx > hi) { // default: 6 months ago if inside the range, else 70% through history
    const i = sorted.findIndex((c) => c.date >= Date.now() - 182 * DAY);
    proofIdx = i >= lo && i <= hi ? i : Math.floor(n * 0.7);
  }
  const R = proofRun(proofIdx), when = new Date(sorted[proofIdx].date).toISOString().slice(0, 10);
  const link = (c) => `<a target="_blank" rel="noopener" href="https://github.com/${esc(state.data.name)}/commit/${esc(c.sha)}">${esc(c.sha)}</a> ${esc(c.msg.slice(0, 70))} · ${new Date(c.date).toISOString().slice(0, 10)}`;
  let html = `<section>${head}
    <div class="proof-cut"><span>Rewind to</span><input type="range" id="proofCut" min="${lo}" max="${hi}" value="${proofIdx}"><b>${when}</b></div>
    <p class="hint">${R.before.length} commits before → ${R.after.length} commits after this date.</p>`;
  if (R.error) { el.innerHTML = html + `<p class="na-box">${esc(R.error)}</p></section>`; bindProof(); return; }
  if (!R.pos) { el.innerHTML = html + `<p class="na-box">No bug-fix commits after ${when} touched these files, so there is nothing to check against. Move the date earlier.</p></section>`; bindProof(); return; }
  const win = R.hits > Math.max(R.random, R.churnHits);
  html += `<div class="proof-score">
      <div class="${win ? 'win' : ''}"><b>${R.hits}/${R.N}</b><small>of CodeCity's top ${R.N} really needed bug fixes</small></div>
      <div><b>${R.random.toFixed(1)}/${R.N}</b><small>expected picking files at random</small></div>
      <div><b>${R.churnHits}/${R.N}</b><small>picking the ${R.N} most-edited files</small></div>
    </div>
    <p class="hint">Across all ${R.rows.length} files: ranking quality (AUC) <b>${isNaN(R.auc) ? '–' : R.auc.toFixed(2)}</b> vs ${isNaN(R.churnAuc) ? '–' : R.churnAuc.toFixed(2)} for “most edited”. ${R.pos} file${R.pos === 1 ? '' : 's'} actually got bug fixes after ${when}.</p>
    <div class="proof-key"><span><i style="background:${PROOF_COL.hit}"></i>predicted &amp; broke</span><span><i style="background:${PROOF_COL.miss}"></i>predicted, stayed fine</span><span><i style="background:${PROOF_COL.missed}"></i>broke, not in top ${R.N}</span></div>
    <button id="proofShow" class="btn block">Show on the city</button></section>
    <section><h3>CodeCity's top ${R.N} as of ${when}</h3><ul class="proof-list">${R.top.map((r, i) => `<li><span class="rk">${i + 1}</span><div><span class="f" data-p="${esc(r.path)}">${esc(r.path)}</span>
      ${r.fixes ? `<small>Needed ${r.fixes.length} fix${r.fixes.length === 1 ? '' : 'es'} afterwards: ${link(r.fixes[0])}</small>` : '<small>No bug fix afterwards.</small>'}</div>
      <span class="${r.fixes ? 'ok' : 'no'}" title="predicted risk">${r.fixes ? '✓' : '–'} ${Math.round(r.p * 100)}</span></li>`).join('')}</ul></section>
    ${R.missed.length ? `<section><h3>Missed: broke but not in the top ${R.N} (${R.missed.length})</h3><p class="hint">Shown for honesty: these needed fixes that the model did not rank in its top ${R.N}.</p><ul class="proof-list">${R.missed.slice(0, 8).map((r) => `<li><span class="rk">#${R.rows.filter((x) => x.p > r.p).length + 1}</span><div><span class="f" data-p="${esc(r.path)}">${esc(r.path)}</span><small>${link(r.fixes[0])}</small></div><span class="no">${Math.round(r.p * 100)}</span></li>`).join('')}</ul></section>` : ''}`;
  el.innerHTML = html;
  linkFiles(el); bindProof();
  $('proofShow').onclick = () => {
    const m = new Map();
    for (const r of R.missed) m.set(r.path, PROOF_COL.missed);
    for (const r of R.top) m.set(r.path, r.fixes ? PROOF_COL.hit : PROOF_COL.miss);
    setFocus(m, `Proof as of ${when}: green = predicted & broke · grey = predicted, fine · amber = missed`);
  };
}
function bindProof() {
  const r = $('proofCut'); if (!r) return;
  r.oninput = () => { r.nextElementSibling.textContent = new Date(sortedCommits()[+r.value].date).toISOString().slice(0, 10); };
  r.onchange = () => { proofIdx = +r.value; showProof(); };
}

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
  proofIdx = null; showStart(); showPeople(); showReport(); showProof(); $('prOut').innerHTML = '';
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
    <ul class="lst">${ob.firsts.map((f) => `<li><span class="f" data-p="${esc(f.path)}">${esc(f.path)}</span><small>~${f.loc} lines${f.risk == null ? '' : ` · risk ${Math.round(f.risk * 100)}/100`} · ${f.owners} author${f.owners === 1 ? '' : 's'}</small></li>`).join('') || '<li>Not enough history yet.</li>'}</ul></section>
  <section><h3>4 · Be careful here</h3><p class="hint">Highest predicted bug risk — ask a maintainer before changing.</p>
    <ul class="lst">${[...a.files].sort((x, y) => (y.risk ?? 0) - (x.risk ?? 0) || y.hotspot - x.hotspot).slice(0, 5).map((f) => `<li><span class="f" data-p="${esc(f.path)}">${esc(f.path)}</span><small>${f.risk == null ? `${f.churn} commit${f.churn === 1 ? '' : 's'}` : `risk ${Math.round(f.risk * 100)}/100`} · ask ${esc(f.top[0]?.[0] || '–')}</small></li>`).join('')}</ul>
    <p class="hint">See the Issues tab for problems proven line-by-line.</p></section>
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
      runImpact(files.map((f) => f.filename), pr, `PR #${pr.number}: ${pr.title}`, files);
    } else runImpact(raw.split(/\s+/).filter(Boolean), null, 'Planned change');
  } catch (e) { $('prOut').innerHTML = `<p style="color:#ff7b72">${esc(e.message)}</p>`; }
};

/** Scan the PR's version of each changed file; keep only findings on lines the PR adds. */
async function scanPrHead(pr, prFiles) {
  const token = getToken(), out = []; let scanned = 0;
  const todo = prFiles.filter((f) => f.status !== 'removed' && f.patch && scanPriority(f.filename, 0) >= 0).slice(0, 30);
  await pool(todo, 6, async (f) => {
    try {
      const enc = f.filename.split('/').map(encodeURIComponent).join('/'), repo = pr.head.repo?.full_name || state.data.name;
      const r = state.data.private
        ? await fetch(`https://api.github.com/repos/${repo}/contents/${enc}?ref=${pr.head.sha}`, { headers: { Accept: 'application/vnd.github.raw', ...(token ? { Authorization: `Bearer ${token}` } : {}) } })
        : await fetch(`https://raw.githubusercontent.com/${repo}/${pr.head.sha}/${enc}`);
      if (!r.ok) return;
      const text = await r.text(), added = addedLines(f.patch);
      const [{ findings }, ast] = await Promise.all([scanInWorker(f.filename, text), astInWorker(f.filename, text)]);
      scanned++;
      // a traced flow counts if the PR adds ANY line on its path (the input, a copy, or the dangerous call)
      const tf = taintFindings(f.filename, ast?.taint).filter((t) => t.flow.some((st) => added.has(st.line)));
      const inFlow = new Set(tf.flatMap((t) => (TAINT_SUPERSEDES[t.rule] || []).flatMap((r) => t.flow.map((st) => r + ':' + st.line))));
      for (const x of [...findings.filter((x) => !inFlow.has(x.rule + ':' + x.line) && added.has(x.line)), ...tf])
        if (x.sev === 'high' || x.sev === 'medium') out.push({ ...x, title: ruleInfo(x.rule)?.title || x.rule });
    } catch { /* unreadable file: skip */ }
  });
  out.scanned = scanned;
  return out;
}

function prFactorsHtml(R, pr) {
  const ev = (e) => `<div class="ev">${e.sha ? `<a target="_blank" rel="noopener" href="https://github.com/${esc(state.data.name)}/commit/${esc(e.sha)}">${esc(e.text)} ↗</a>`
    : e.line && pr ? `<a target="_blank" rel="noopener" href="${esc(pr.html_url)}/files">${esc(e.text)} ↗</a>` : e.file ? `<span class="f" data-p="${esc(e.file)}">${esc(e.text)}</span>` : esc(e.text)}${e.code ? `<code class="snip">${esc(e.code)}</code>` : ''}</div>`;
  return `<ul class="adv pr-factors">${R.factors.map((f) => `<li class="${f.sev}"><b>${esc(f.title)}</b>${f.pts ? `<span class="pts">+${f.pts}</span>` : ''}${f.evidence.filter((e) => e.text).map(ev).join('')}</li>`).join('')}</ul>`;
}

function runImpact(paths, pr, label, prFiles = null) {
  const a = state.analysis, r = changeImpact(paths, a, pr?.user?.login);
  const why = (p) => { const m = a.model; const c = m.ok && m.contrib.get(p)?.find((x) => x.c > 0); return c ? describe(c.key, m.stats.get(p)) : ''; };
  const score = (introduced) => prRisk({ paths, a, commits: state.data.commits, pr, impact: r, introduced, contrib: why });
  let R = score(prFiles ? Object.assign([], { pending: true }) : []);
  const m = new Map(); r.known.forEach((p) => m.set(p, '#ffffff')); r.impacted.forEach(([p]) => m.set(p, '#c77dff'));
  setFocus(m, `${label}: white = changed, purple = likely affected`);
  showTab('pr');
  if (!pr) $('prInput').value = paths.join('\n');
  const li = (p, small) => `<li><span class="f" data-p="${esc(p)}">${esc(p)}</span>${small ? `<small>${small}</small>` : ''}</li>`;
  $('prOut').innerHTML = `<div class="risk-head"><div><div class="file-head" style="margin:0"><div class="name">${esc(label)}</div>
    ${pr ? `<div class="dir">by ${esc(pr.user.login)} · ${pr.changed_files} files · +${pr.additions}/−${pr.deletions} · <a target="_blank" rel="noopener" href="${esc(pr.html_url)}">open ↗</a></div>` : `<div class="dir">${r.known.length} file(s) · max file risk ${(r.maxRisk * 100).toFixed(0)}/100</div>`}</div></div>
    <span class="pill ${R.level}" id="prLevel">${R.level} risk</span></div>
    <h3>Why this risk level <small class="hint" id="prScore">score ${R.score}${prFiles ? ' · scanning the PR’s new code…' : ''}</small></h3>
    <div id="prFactors">${prFactorsHtml(R, pr)}</div>
    <h3 style="margin-top:14px">Review checklist</h3><ul class="adv">
      ${r.impacted.length ? `<li class="high">${r.impacted.length} file(s) usually change together with these but are <b>not</b> in this change — check they don't need updating too.</li>` : '<li class="ok">No forgotten co-change partners detected.</li>'}
      ${r.missingTests.length ? `<li class="med">Tests exist for ${r.missingTests.length} changed file(s) but weren't updated: ${r.missingTests.map((p) => esc(p.split('/').pop())).join(', ')}.</li>` : ''}
      ${r.proven.length ? `<li class="high">${r.proven.length} proven issue(s) in the changed files (${[...new Set(r.proven.map((x) => ruleInfo(x.rule)?.title))].slice(0, 3).map(esc).join(', ')}) — fix before merging. See the Issues tab.</li>` : ''}
      ${r.hotspots.length ? `<li class="med">Touches hotspot(s): ${r.hotspots.map((p) => esc(p.split('/').pop())).join(', ')} — ask for a second reviewer.</li>` : ''}
      ${r.reviewers.length ? `<li class="low">Suggested reviewers (know this code best): <b>${r.reviewers.map(([n]) => esc(n)).join(', ')}</b></li>` : ''}
      ${r.unknown.length ? `<li class="info">${r.unknown.length} new/unknown file(s) (not in the analysed tree).</li>` : ''}
    </ul>
    <div class="sub"><h3>Changed files (${r.known.length})</h3><ul class="lst">${r.known.map((p) => { const f = a.byPath.get(p); return li(p, `${f.risk == null ? '' : `risk ${Math.round(f.risk * 100)}/100 · `}${f.issues?.list.length ? `${f.issues.list.length} proven issue(s) · ` : ''}${f.churn} commits · ${f.fixes} past fixes`); }).join('')}</ul></div>
    <div class="sub"><h3>Blast radius — likely affected (${r.impacted.length})</h3><ul class="lst">${r.impacted.map(([p, v]) => li(p, `changed together with ${esc(v.via.split('/').pop())} in ${v.n} commits`)).join('') || '<li>None in sampled history.</li>'}</ul></div>
    <button id="cpChecklist" class="btn block">Copy checklist as PR comment</button>`;
  linkFiles($('prOut'));
  $('cpChecklist').onclick = () => {
    const md = [`### CodeCity review: ${label}`, `Risk: **${R.level}** (score ${R.score})`, '',
      ...R.factors.filter((f) => f.pts).map((f) => `- ${f.title}${f.evidence.length ? ': ' + f.evidence.slice(0, 3).map((e) => e.text).join('; ') : ''}`), '',
      ...r.impacted.map(([p, v]) => `- [ ] Check \`${p}\` (changed with \`${v.via}\` in ${v.n} past commits)`),
      ...r.missingTests.map((p) => `- [ ] Update tests for \`${p}\``),
      r.reviewers.length ? `\nSuggested reviewers: ${r.reviewers.map(([n]) => '@' + n).join(' ')}` : ''].join('\n');
    navigator.clipboard?.writeText(md); $('cpChecklist').textContent = '✓ Copied';
  };
  if (prFiles) scanPrHead(pr, prFiles).then((introduced) => {
    if (!$('prFactors')) return;
    R = score(introduced);
    $('prFactors').innerHTML = prFactorsHtml(R, pr); linkFiles($('prFactors'));
    $('prLevel').className = `pill ${R.level}`; $('prLevel').textContent = `${R.level} risk`;
    $('prScore').textContent = `score ${R.score} · scanned ${introduced.scanned} changed file${introduced.scanned === 1 ? '' : 's'}`;
  });
}

// ---------------------------------------------------------------- report
function showReport() {
  state.report = reportMarkdown(state.data, state.analysis, state.ob, state.people);
  const xs = visibleFindings();
  if (state.scan) {
    const c = countBy(xs), L = ['', '## Proven issues (line-level evidence)', '', state.scan.done ? `${c.high} high · ${c.medium} medium · ${c.low} low · ${c.info} info, from ${state.scan.scanned} scanned files.` : 'Scan still running…', ''];
    for (const x of xs.filter((x) => x.sev === 'high' || x.sev === 'medium').sort((a, b) => SEV[b.sev] - SEV[a.sev]).slice(0, 40)) {
      const r = ruleInfo(x.rule); L.push(`- **${SEV_LABEL[x.sev]}** \`${x.file}${x.line ? ':' + x.line : ''}\` — ${r.title}${x.detail ? ` (${x.detail})` : ''}${r.cwe ? ` [CWE-${r.cwe}](${cweUrl(r.cwe)})` : ''}`);
    }
    state.report = state.report.replace('## Top 10 refactoring targets', L.join('\n') + '\n\n## Top 10 refactoring targets');
  }
  $('reportPre').textContent = state.report;
}
$('dlReport').onclick = () => {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([state.report], { type: 'text/markdown' }));
  a.download = `codecity-${state.data.name.replace('/', '-')}.md`; a.click();
};
$('cpReport').onclick = () => { navigator.clipboard?.writeText(state.report); $('cpReport').textContent = '✓ Copied'; };

// ---------------------------------------------------------------- code viewer with static analysis
async function openCode(path, gotoLine) {
  const f = state.analysis.byPath.get(path);
  $('modal').hidden = false; $('mTitle').textContent = path; $('mCode').innerHTML = ''; $('mStats').textContent = 'Loading…';
  const gh2 = `https://github.com/${esc(state.data.name)}`;
  $('mLinks').innerHTML = `<a target="_blank" rel="noopener" href="${gh2}/blob/${esc(state.data.branch)}/${esc(path)}${gotoLine ? '#L' + gotoLine : ''}">GitHub ↗</a> <a target="_blank" rel="noopener" href="${gh2}/commits/${esc(state.data.branch)}/${esc(path)}">History ↗</a>`;
  let text;
  try {
    if (f.size > 600000) throw new Error('File too large to preview (>600 KB).');
    else {
      try { text = await fetchText(path, f.size); } catch (e) { throw new Error(`Could not load file (${e.message}).`); }
    }
  } catch (e) { $('mStats').textContent = e.message; return; }
  if (/\u0000/.test(text.slice(0, 2000))) { $('mStats').textContent = 'Binary file — no preview.'; return; }
  const s = analyseSource(path, text);
  const resolved = s.imports.map((i) => [i, resolveImport(i, path, state.analysis.byPath)]);
  let ast = state.scan?.ast?.get(path);
  if (!ast) { const r = await astInWorker(path, text); if (r) ast = { lang: r.lang, functions: r.functions, calls: r.calls }; }
  const cx = s.perFunc > 10 ? '#ff7b72' : s.perFunc > 5 ? '#e3b341' : '#3fb950';
  $('mStats').innerHTML = `<span>${s.lines} lines (${s.codeLines} code, ${s.comment} comment, ${s.blank} blank)</span>
    ${ast?.functions.length ? (() => { const mx = ast.functions.reduce((m2, x) => (x.complexity > m2.complexity ? x : m2)); const c2 = mx.complexity >= 30 ? '#ff7b72' : mx.complexity >= 15 ? '#e3b341' : '#3fb950';
      return `<span${g('Cyclomatic complexity')}>${ast.functions.length} function${ast.functions.length === 1 ? '' : 's'} · most complex: <b style="color:${c2}">${esc(mx.name)} (${mx.complexity})</b></span>`; })()
      : `<span${g('Cyclomatic complexity')}>~${s.funcs} functions · complexity ${s.complexity} · <b style="color:${cx}">${s.perFunc.toFixed(1)} per function</b></span>`}
    <span>comment ratio ${(s.commentRatio * 100).toFixed(0)}%</span><span>${s.todos.length} TODO/FIXME</span>
    <span>${f.issues ? `<b style="color:${ISSUE_COL[f.issues.max || 'none']}">${f.issues.list.length} proven issue${f.issues.list.length === 1 ? '' : 's'}</b>` : ''}</span>
    ${resolved.length ? `<div class="imp">Imports: ${resolved.map(([i, p]) => p ? `<span data-p="${esc(p)}">${esc(i)}</span>` : `<em>${esc(i)}</em>`).join('')}</div>` : ''}
    ${s.todos.length ? `<div class="imp">TODOs: ${s.todos.slice(0, 6).map((t) => `<em>L${t.line} ${t.tag}: ${esc(t.text)}</em>`).join('')}</div>` : ''}`;
  if (ast?.functions.length) {
    const div = document.createElement('div'); div.className = 'imp outline';
    div.innerHTML = `<b>Functions (parsed by Tree-sitter, ${ast.functions.length}) — most complex first:</b>${functionsHtml(path, ast.functions, 12)}`;
    $('mStats').appendChild(div);
    div.querySelectorAll('[data-goto]').forEach((li) => (li.onclick = () => { const ln = $('L' + li.dataset.goto); document.querySelectorAll('#mCode .goto').forEach((x) => x.classList.remove('goto')); if (ln) { ln.classList.add('goto'); ln.scrollIntoView({ block: 'center' }); } }));
  }
  const todoLines = new Set(s.todos.map((t) => t.line));
  const byLine = new Map(); for (const x of f.issues?.list || []) if (x.line) { const a2 = byLine.get(x.line) || []; a2.push(x); byLine.set(x.line, a2); }
  $('mCode').innerHTML = text.split('\n').slice(0, 5000).map((l, i) => {
    const xs = byLine.get(i + 1);
    const cls = xs ? ' hit hit-' + xs.reduce((m2, x) => (SEV[x.sev] > SEV[m2] ? x.sev : m2), 'info') : todoLines.has(i + 1) ? ' todo' : '';
    const note = xs ? `<span class="note">${xs.map((x) => esc(ruleInfo(x.rule)?.title || x.rule)).join(' · ')}</span>` : '';
    return `<span class="l${cls}" id="L${i + 1}">${esc(l) || ' '}${note}</span>`;
  }).join('');
  if (gotoLine) { const ln = $('L' + gotoLine); if (ln) { ln.classList.add('goto'); ln.scrollIntoView({ block: 'center' }); } }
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
function demoText(path) {
  if (path === '.env') return 'PORT=3000\nDATABASE_URL=postgres://admin:Pa55w0rd!@db.internal:5432/app\n';
  if (path === 'package.json') return JSON.stringify({ name: 'demo', dependencies: { lodash: '4.17.15', express: '4.16.0' } }, null, 2);
  if (path === 'src/core/file0.ts') return `import { db } from '../net/file1';\n\n// FIXME: this grew too big\nexport async function findUser(req) {\n  const sql = "SELECT * FROM users WHERE id = " + req.params.id;\n  try {\n    return await db.query(sql);\n  } catch (e) {}\n}\n\nexport function render(el, user) {\n  el.innerHTML = \`<h1>\${user.name}</h1>\`;\n}\n`;
  if (path === 'src/net/file1.ts') return `import { render } from '../core/file0';\nimport { exec } from 'child_process';\nconst API_KEY = "sk_demo_93hf83hf9a2k";\nexport const resetToken = () => Math.random().toString(36).slice(2);\nexport function check(a, b) { return a == b; }\nexport function ping(req, res) {\n  const host = req.query.host;\n  exec('ping -c 1 ' + host, (e, out) => res.send(out));\n}\n`;
  if (path === 'src/util/file3.ts') return 'export function f(x) {\n' + '  if (x) {\n'.repeat(6) + '    return 1;\n' + '  }\n'.repeat(6) + '}\n';
  if (/\.md$/.test(path)) return '# Demo\n\nSample documentation.\n';
  return demoSource(path);
}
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
    await pretrainedReady;
    await new Promise((r) => setTimeout(r, 30));
    state = { data, analysis: analyse(data) }; selected = -1;
    focus = null; $('focusBar').hidden = true;
    state.scan = null; scanRun++;
    setupTimeline(); buildCity(); showStats(); showArch(); showModel(); select(-1); showExtras(); showTab('city');
    startScan();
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
