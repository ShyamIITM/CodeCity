// Squarified treemap layout: folders become districts, files become building lots.


export function buildTree(files, prefix) {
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
export const wt = (f) => Math.pow(f.loc, 0.6) + 2;
export function squarify(items, x, y, w, h, out) {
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
export function layRow(row, x, y, w, h, scale, out) {
  const s = row.reduce((a, i) => a + i.w * scale, 0);
  if (w >= h) { const cw = s / h; let cy = y; for (const i of row) { const ch = (i.w * scale) / cw; out.push([i, x, cy, cw, ch]); cy += ch; } return [x + cw, y, w - cw, h]; }
  const rh = s / w; let cx = x; for (const i of row) { const cw2 = (i.w * scale) / rh; out.push([i, cx, y, cw2, rh]); cx += cw2; } return [x, y + rh, w, h - rh];
}
export function layout(node, x, y, w, h, depth, plots, lots) {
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
