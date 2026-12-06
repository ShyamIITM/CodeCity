// Reading a repository from the GitHub REST API: tree, commit history, rate-limit and access errors.
import { DAY } from '../ui/dom.js';
import { setTokenUser } from './token.js';

export const MAX_COMMITS_ANON = 40, MAX_COMMITS_TOKEN = 300;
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
export class UserError extends Error { constructor(title, detail, kind, link) { super(title); this.title = title; this.detail = detail; this.kind = kind; this.link = link; } }
export const CLASSIC_URL = 'https://github.com/settings/tokens/new?scopes=repo&description=CodeCity';
export const FINE_URL = 'https://github.com/settings/personal-access-tokens/new';
/** A token was sent but the repo came back 404: work out why, so the user gets a fix, not a guess. */
export async function diagnoseNotFound(owner, repo, token) {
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
export async function gh(url, token) {
  const headers = { Accept: 'application/vnd.github+json' };
  if (token) headers.Authorization = `Bearer ${token}`;
  let r;
  try { r = await fetch('https://api.github.com' + url, { headers }); }
  catch { throw new UserError('Couldn’t reach GitHub', 'Check your internet connection. Some ad-blockers or office networks block api.github.com.'); }
  if (r.ok) return r.json();
  let msg = ''; try { msg = (await r.json()).message || ''; } catch { /* not JSON: keep the status text */ }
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
export async function pool(items, n, fn) {
  const out = new Array(items.length); let i = 0;
  await Promise.all(Array.from({ length: n }, async () => {
    while (i < items.length) { const k = i++; out[k] = await fn(items[k], k); }
  }));
  return out;
}
export async function loadRepo({ owner, repo, branch: wantBranch }, path, token, progress) {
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
  try { localStorage.setItem(key, JSON.stringify({ at: Date.now(), data })); } catch { /* storage full or disabled: caching is optional */ }
  return data;
}
