// Confirmed bug labels: issue/PR numbers that carry a "bug"-type label on GitHub.
// Needs GITHUB_TOKEN (the Action has one). Cached in train/issues-cache.json so re-runs cost nothing.
import { existsSync, readFileSync, writeFileSync } from 'node:fs';

export const BUG_LABEL = /bug|defect|regression|crash/i;
export const refs = (msg) => [...msg.matchAll(/#(\d+)\b/g)].map((m) => +m[1]);
/** true if the commit message references a confirmed bug issue/PR. */
export const isConfirmedFix = (c, bugSet) => !!bugSet && refs(c.msg).some((n) => bugSet.has(n)) && !/^(merge|revert)\b/i.test(c.msg);

export async function bugNumbers(repo, cacheFile, token = process.env.GITHUB_TOKEN) {
  const cache = existsSync(cacheFile) ? JSON.parse(readFileSync(cacheFile, 'utf8')) : {};
  if (cache[repo]) return cache[repo].numbers.length ? new Set(cache[repo].numbers) : null;
  if (!token) return null;
  const gh = async (url) => {
    const r = await fetch('https://api.github.com' + url, { headers: { Authorization: `Bearer ${token}`, Accept: 'application/vnd.github+json', 'User-Agent': 'codecity-trainer' } });
    if (!r.ok) throw new Error(`${r.status} ${url}`);
    return r.json();
  };
  try {
    const labels = [];
    for (let page = 1; page <= 3; page++) { const l = await gh(`/repos/${repo}/labels?per_page=100&page=${page}`); labels.push(...l); if (l.length < 100) break; }
    const bugLabels = labels.map((l) => l.name).filter((n) => BUG_LABEL.test(n));
    const numbers = new Set();
    for (const name of bugLabels.slice(0, 2)) for (let page = 1; page <= 4; page++) {
      const items = await gh(`/repos/${repo}/issues?state=closed&labels=${encodeURIComponent(name)}&per_page=100&page=${page}`);
      for (const it of items) numbers.add(it.number);
      if (items.length < 100) break;
    }
    cache[repo] = { labels: bugLabels, numbers: [...numbers].sort((a, b) => a - b), date: new Date().toISOString().slice(0, 10) };
    writeFileSync(cacheFile, JSON.stringify(cache));
    return numbers.size ? numbers : null;
  } catch (e) { console.log(`  issues ${repo}: ${e.message}`); return null; }
}
