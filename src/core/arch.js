// Architecture map: what the code's real structure is, as opposed to what the folders claim.
// Input: the import graph (from the scanned source) and the co-change graph (from git history).
//  - Import cycles: strongly connected components (Tarjan), each with one concrete loop as evidence.
//  - Modules: Louvain community detection on imports + co-changes, with Newman's modularity Q.
//  - Misplaced files: files that live in one folder but mostly depend on / change with another.
//  - Module health: how much of each module's wiring stays inside it (cohesion).

const dirOf = (p) => p.split('/').slice(0, -1).join('/') || '(root)';

/** Strongly connected components of a directed graph (iterative Tarjan). adj: Map(node -> iterable of nodes). */
export function scc(nodes, adj) {
  let index = 0; const idx = new Map(), low = new Map(), on = new Set(), stack = [], out = [];
  for (const root of nodes) {
    if (idx.has(root)) continue;
    const work = [[root, [...(adj.get(root) || [])], 0]];
    idx.set(root, index); low.set(root, index); index++; stack.push(root); on.add(root);
    while (work.length) {
      const fr = work[work.length - 1], [v, nb] = fr;
      if (fr[2] < nb.length) {
        const w = nb[fr[2]++];
        if (!idx.has(w)) { idx.set(w, index); low.set(w, index); index++; stack.push(w); on.add(w); work.push([w, [...(adj.get(w) || [])], 0]); }
        else if (on.has(w)) low.set(v, Math.min(low.get(v), idx.get(w)));
      } else {
        work.pop();
        if (work.length) { const u = work[work.length - 1][0]; low.set(u, Math.min(low.get(u), low.get(v))); }
        if (low.get(v) === idx.get(v)) { const comp = []; let w; do { w = stack.pop(); on.delete(w); comp.push(w); } while (w !== v); out.push(comp); }
      }
    }
  }
  return out;
}

/** One shortest loop inside a strongly connected component, starting at `start` (BFS). */
export function shortestCycle(start, adj, inside) {
  const prev = new Map([[start, null]]), q = [start];
  while (q.length) {
    const v = q.shift();
    for (const w of adj.get(v) || []) {
      if (!inside.has(w)) continue;
      if (w === start) { const path = [start]; for (let u = v; u !== start; u = prev.get(u)) path.splice(1, 0, u); path.push(start); return path; }
      if (!prev.has(w)) { prev.set(w, v); q.push(w); }
    }
  }
  return null;
}

/**
 * Louvain community detection (Blondel et al. 2008) on an undirected weighted graph.
 * edges: [[a, b, w]] over node ids 0..n-1. Deterministic (fixed visiting order).
 * @returns {{ community: Int32Array, q: number }}
 */
export function louvain(n, edges, maxLevels = 10) {
  let community = Int32Array.from({ length: n }, (_, i) => i); // original node -> final community
  let N = n, E = edges;
  for (let level = 0; level < maxLevels; level++) {
    const adj = Array.from({ length: N }, () => new Map()), k = new Float64Array(N); let m2 = 0;
    for (const [a, b, w] of E) {
      if (a === b) { adj[a].set(a, (adj[a].get(a) || 0) + 2 * w); k[a] += 2 * w; m2 += 2 * w; continue; }
      adj[a].set(b, (adj[a].get(b) || 0) + w); adj[b].set(a, (adj[b].get(a) || 0) + w); k[a] += w; k[b] += w; m2 += 2 * w;
    }
    if (!m2) break;
    const c = Int32Array.from({ length: N }, (_, i) => i), tot = Float64Array.from(k);
    let moved = true, any = false, rounds = 0;
    while (moved && rounds++ < 50) {
      moved = false;
      for (let i = 0; i < N; i++) {
        const ci = c[i], links = new Map();
        for (const [j, w] of adj[i]) if (j !== i) links.set(c[j], (links.get(c[j]) || 0) + w);
        tot[ci] -= k[i];
        let best = ci, gain = (links.get(ci) || 0) - (tot[ci] * k[i]) / m2;
        for (const [cj, w] of links) { const g = w - (tot[cj] * k[i]) / m2; if (g > gain + 1e-12) { gain = g; best = cj; } }
        tot[best] += k[i];
        if (best !== ci) { c[i] = best; moved = true; any = true; }
      }
    }
    if (!any) break;
    const ids = new Map(); for (let i = 0; i < N; i++) if (!ids.has(c[i])) ids.set(c[i], ids.size);
    community = community.map((x) => ids.get(c[x]));
    const agg = new Map();
    for (const [a, b, w] of E) { const A = ids.get(c[a]), B = ids.get(c[b]), key = A < B ? A + ',' + B : B + ',' + A; agg.set(key, (agg.get(key) || 0) + w); }
    E = [...agg].map(([key, w]) => { const [a, b] = key.split(',').map(Number); return [a, b, w]; });
    N = ids.size;
  }
  return { community, q: modularity(n, edges, community) };
}

/** Newman modularity Q of a partition: how much more weight stays inside communities than chance predicts. */
export function modularity(n, edges, community) {
  let m = 0; const tot = new Map(), inside = new Map();
  for (const [a, b, w] of edges) {
    m += w;
    tot.set(community[a], (tot.get(community[a]) || 0) + w); tot.set(community[b], (tot.get(community[b]) || 0) + w);
    if (community[a] === community[b]) inside.set(community[a], (inside.get(community[a]) || 0) + w);
  }
  if (!m) return 0;
  let q = 0; for (const [cId, t] of tot) q += (inside.get(cId) || 0) / m - (t / (2 * m)) ** 2;
  return q;
}

/**
 * @param o.paths    all file paths
 * @param o.deps     Map(path -> [imported paths]) from the scanned source
 * @param o.pairs    [{a, b, n}] files changed together in n commits
 * @returns {{ cycles, modules, misplaced, q, folderQ, nodes, edges, moduleOf }}
 */
export function architecture({ paths, deps, pairs = [], include = () => true }) {
  // ---- import cycles (only among the files we model: by default, non-test source code)
  const adj = new Map();
  for (const [p, ts] of deps) if (include(p)) adj.set(p, ts.filter((t) => t !== p && include(t)));
  const comps = scc([...adj.keys()], adj).filter((c) => c.length > 1).sort((a, b) => b.length - a.length);
  const cycles = comps.map((comp) => {
    const inside = new Set(comp), start = [...comp].sort((a, b) => (adj.get(b)?.length || 0) - (adj.get(a)?.length || 0) || a.localeCompare(b))[0];
    return { files: comp.sort(), loop: shortestCycle(start, adj, inside) };
  });

  // ---- graph for modules: imports (weight 1) + co-changes (weight grows with how often, capped)
  const nodeIds = new Map(), names = [];
  const id = (p) => { if (!nodeIds.has(p)) { nodeIds.set(p, names.length); names.push(p); } return nodeIds.get(p); };
  const wmap = new Map();
  const addW = (a, b, w, kind) => {
    if (a === b) return; const [x, y] = a < b ? [a, b] : [b, a], key = x + '\u0000' + y;
    const e = wmap.get(key) || { a: x, b: y, w: 0, imports: 0, cochange: 0 }; e.w += w; e[kind] += kind === 'imports' ? 1 : w; wmap.set(key, e);
  };
  for (const [p, ts] of adj) for (const t of ts) addW(p, t, 1, 'imports');
  for (const { a, b, n } of pairs) if (n >= 2 && include(a) && include(b)) addW(a, b, Math.min(3, n / 3), 'cochange');
  for (const e of wmap.values()) { id(e.a); id(e.b); }
  const E = [...wmap.values()].map((e) => [nodeIds.get(e.a), nodeIds.get(e.b), e.w]);
  const { community, q } = louvain(names.length, E);
  // compare: how good is the partition the folders give?
  const folderIds = new Map(), byFolder = Int32Array.from(names, (p) => { const d = dirOf(p); if (!folderIds.has(d)) folderIds.set(d, folderIds.size); return folderIds.get(d); });
  const folderQ = modularity(names.length, E, byFolder);

  // ---- describe modules
  const degree = new Map(); for (const e of wmap.values()) { degree.set(e.a, (degree.get(e.a) || 0) + e.w); degree.set(e.b, (degree.get(e.b) || 0) + e.w); }
  const groups = new Map();
  names.forEach((p, i) => { const c = community[i]; if (!groups.has(c)) groups.set(c, []); groups.get(c).push(p); });
  const internal = new Map(), external = new Map();
  for (const [a, b, w] of E) {
    const ca = community[a], cb = community[b];
    if (ca === cb) internal.set(ca, (internal.get(ca) || 0) + w);
    else { external.set(ca, (external.get(ca) || 0) + w); external.set(cb, (external.get(cb) || 0) + w); }
  }
  let modules = [...groups].filter(([, fs]) => fs.length >= 2).map(([c, files]) => {
    const fc = new Map(); for (const f of files) fc.set(dirOf(f), (fc.get(dirOf(f)) || 0) + 1);
    const folders = [...fc].sort((a, b) => b[1] - a[1]);
    const inW = internal.get(c) || 0, outW = external.get(c) || 0;
    const hub = [...files].sort((x, y) => (degree.get(y) || 0) - (degree.get(x) || 0) || x.localeCompare(y))[0];
    return { id: c, files: files.sort(), folders, name: folders[0][0], hub, prefix: commonPrefix(files), cohesion: inW / (inW + outW || 1), spread: folders.length };
  }).sort((a, b) => b.files.length - a.files.length);
  modules.forEach((m, i) => (m.index = i));
  const moduleOf = new Map(); for (const m of modules) for (const f of m.files) moduleOf.set(f, m.index);

  // ---- misplaced files: lives in folder D, but its links go mostly to one other folder E
  const linkW = new Map(); // path -> Map(folder -> weight)
  for (const e of wmap.values()) for (const [x, y] of [[e.a, e.b], [e.b, e.a]]) {
    if (!linkW.has(x)) linkW.set(x, new Map()); const m = linkW.get(x); m.set(dirOf(y), (m.get(dirOf(y)) || 0) + e.w);
  }
  const folderSize = new Map(); for (const p of paths.filter(include)) folderSize.set(dirOf(p), (folderSize.get(dirOf(p)) || 0) + 1);
  const misplaced = [];
  for (const [p, m] of linkW) {
    const home = dirOf(p), homeW = m.get(home) || 0, total = [...m.values()].reduce((s, w) => s + w, 0);
    const [best, bestW] = [...m].filter(([d]) => d !== home).sort((a, b) => b[1] - a[1])[0] || [];
    if (!best || bestW < 3 || bestW < 2 * homeW || bestW / total < 0.5) continue;
    if ((folderSize.get(best) || 0) < 2 || (folderSize.get(home) || 0) < 2) continue; // single-file folders are their own thing
    if (home === '(root)') continue; // entry points at the top naturally reach into everything
    if (best.startsWith(home + '/') || home.startsWith(best + '/')) continue; // a sub-package using its parent (or the reverse) is normal
    misplaced.push({ path: p, home, to: best, toW: +bestW.toFixed(1), homeW: +homeW.toFixed(1), share: bestW / total });
  }
  misplaced.sort((a, b) => b.toW - a.toW);
  return { cycles, modules, misplaced, q, folderQ, nodes: names.length, edges: E.length, moduleOf };
}

function commonPrefix(files) {
  const parts = files.map((f) => f.split('/').slice(0, -1));
  const out = [];
  for (let i = 0; ; i++) { const s = parts[0][i]; if (s == null || parts.some((p) => p[i] !== s)) break; out.push(s); }
  return out.join('/');
}
