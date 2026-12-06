// The offline demo repository: generated history and sample source files.
import { DAY } from '../ui/dom.js';
import { ctx } from '../ui/state.js';

export function demoData() {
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
export function demoText(path) {
  if (path === '.env') return 'PORT=3000\nDATABASE_URL=postgres://admin:Pa55w0rd!@db.internal:5432/app\n';
  if (path === 'package.json') return JSON.stringify({ name: 'demo', dependencies: { lodash: '4.17.15', express: '4.16.0' } }, null, 2);
  if (path === 'src/core/file0.ts') return `import { db } from '../net/file1';\n\n// FIXME: this grew too big\nexport async function findUser(req) {\n  const sql = "SELECT * FROM users WHERE id = " + req.params.id;\n  try {\n    return await db.query(sql);\n  } catch (e) {}\n}\n\nexport function render(el, user) {\n  el.innerHTML = \`<h1>\${user.name}</h1>\`;\n}\n`;
  if (path === 'src/net/file1.ts') return `import { render } from '../core/file0';\nimport { exec } from 'child_process';\nconst API_KEY = "sk_demo_93hf83hf9a2k";\nexport const resetToken = () => Math.random().toString(36).slice(2);\nexport function check(a, b) { return a == b; }\nexport function ping(req, res) {\n  const host = req.query.host;\n  exec('ping -c 1 ' + host, (e, out) => res.send(out));\n}\n`;
  if (path === 'src/util/file3.ts') return 'export function f(x) {\n' + '  if (x) {\n'.repeat(6) + '    return 1;\n' + '  }\n'.repeat(6) + '}\n';
  if (/\.md$/.test(path)) return '# Demo\n\nSample documentation.\n';
  return demoSource(path);
}
export function demoSource(path) {
  const others = ctx.state.analysis.files.filter((x) => x.path !== path && /\.ts$/.test(x.path)).slice(0, 3);
  const rel = (p) => { const a = path.split('/').slice(0, -1), b = p.split('/'); let i = 0; while (a[i] === b[i]) i++; return ('../'.repeat(a.length - i) || './') + b.slice(i).join('/').replace(/\.ts$/, ''); };
  return `${others.map((o) => `import { helper } from '${rel(o.path)}';`).join('\n')}\n\n// Demo source for ${path}\n// TODO: split this function, it does too much\nexport function process(items, opts) {\n  if (!items || !items.length) return [];\n  const out = [];\n  for (const it of items) {\n    if (it.skip && !opts.force) continue;\n    out.push(it.ok ? helper(it) : null);\n  }\n  return out;\n}\n\nexport const ready = (x) => x?.ok || false;\n`;
}
