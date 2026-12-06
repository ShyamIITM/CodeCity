// History analysis: per-file churn, owners, bus factor, hotspots, co-change coupling and the risk prediction.
import { isFix, predictRisk } from '../core/risk.js';
import { PRETRAINED } from './scan.js';

export function analyse(data) {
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
