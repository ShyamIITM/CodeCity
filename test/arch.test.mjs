// Run: node test/arch.test.mjs
import { scc, shortestCycle, louvain, modularity, architecture } from '../src/core/arch.js';

let pass = 0, fail = 0;
const ok = (c, name, info) => { if (c) pass++; else { fail++; console.log('FAIL', name, info !== undefined ? JSON.stringify(info) : ''); } };

// ---- Tarjan SCC
{
  const adj = new Map([['a', ['b']], ['b', ['c']], ['c', ['a', 'd']], ['d', ['e']], ['e', []], ['x', ['y']], ['y', ['x']]]);
  const comps = scc([...adj.keys()], adj).filter((c) => c.length > 1).map((c) => c.sort().join(''));
  ok(comps.length === 2 && comps.includes('abc') && comps.includes('xy'), 'scc finds both cycles', comps);
  ok(scc(['p', 'q'], new Map([['p', ['q']], ['q', []]])).every((c) => c.length === 1), 'acyclic graph has no cycles');
  const loop = shortestCycle('a', adj, new Set(['a', 'b', 'c']));
  ok(loop && loop.join('>') === 'a>b>c>a', 'shortest loop is concrete', loop);
  // long chain: iterative, no stack overflow
  const big = new Map(); for (let i = 0; i < 20000; i++) big.set('n' + i, ['n' + (i + 1)]); big.set('n20000', ['n0']);
  const r = scc([...big.keys()], big); ok(r.length === 1 && r[0].length === 20001, '20k-node cycle without recursion', r.length);
}

// ---- Louvain: two cliques joined by one edge must split into two communities
{
  const E = [];
  for (let i = 0; i < 5; i++) for (let j = i + 1; j < 5; j++) { E.push([i, j, 1]); E.push([i + 5, j + 5, 1]); }
  E.push([0, 5, 1]);
  const { community, q } = louvain(10, E);
  const A = new Set([...community.slice(0, 5)]), B = new Set([...community.slice(5)]);
  ok(A.size === 1 && B.size === 1 && [...A][0] !== [...B][0], 'two cliques -> two modules', [...community]);
  ok(q > 0.4, 'modularity is high for clear split', q);
  ok(Math.abs(modularity(10, E, new Int32Array(10)) - 0) < 1e-9, 'one big community has Q = 0');
  // ring of 4 cliques (classic)
  const R = []; for (let c = 0; c < 4; c++) { const o = c * 4; for (let i = 0; i < 4; i++) for (let j = i + 1; j < 4; j++) R.push([o + i, o + j, 1]); R.push([o + 3, ((c + 1) % 4) * 4, 1]); }
  const r = louvain(16, R); ok(new Set(r.community).size === 4, 'ring of cliques -> 4 modules', [...r.community]);
  ok(louvain(3, []).q === 0, 'empty graph');
}

// ---- architecture(): cycles, modules, misplaced files, folder comparison
{
  const paths = ['src/db/pool.js', 'src/db/query.js', 'src/db/models.js', 'src/ui/app.js', 'src/ui/button.js', 'src/ui/form.js', 'src/ui/sqlHelpers.js', 'README.md'];
  const deps = new Map([
    ['src/db/query.js', ['src/db/pool.js', 'src/db/models.js']],
    ['src/db/models.js', ['src/db/pool.js', 'src/db/query.js']], // cycle query <-> models
    ['src/db/pool.js', []],
    ['src/ui/app.js', ['src/ui/button.js', 'src/ui/form.js']],
    ['src/ui/form.js', ['src/ui/button.js', 'src/ui/sqlHelpers.js']],
    ['src/ui/button.js', []],
    ['src/ui/sqlHelpers.js', ['src/db/pool.js', 'src/db/query.js', 'src/db/models.js']], // lives in ui, talks to db
  ]);
  const pairs = [{ a: 'src/ui/sqlHelpers.js', b: 'src/db/query.js', n: 9 }];
  const A = architecture({ paths, deps, pairs });
  ok(A.cycles.length === 1 && A.cycles[0].files.join(',') === 'src/db/models.js,src/db/query.js', 'detects the db cycle', A.cycles);
  ok(A.cycles[0].loop.length === 3 && A.cycles[0].loop[0] === A.cycles[0].loop[2], 'cycle evidence is a closed loop', A.cycles[0].loop);
  ok(A.modules.length === 2, 'two modules', A.modules.map((m) => m.files));
  ok(A.moduleOf.get('src/ui/sqlHelpers.js') === A.moduleOf.get('src/db/query.js'), 'sqlHelpers belongs with db', [...A.moduleOf]);
  ok(A.misplaced.length === 1 && A.misplaced[0].path === 'src/ui/sqlHelpers.js' && A.misplaced[0].to === 'src/db', 'sqlHelpers flagged as misplaced', A.misplaced);
  ok(A.q >= A.folderQ, 'detected modules fit at least as well as folders', [A.q, A.folderQ]);
  ok(A.modules.every((m) => m.cohesion > 0.5 && m.cohesion <= 1), 'cohesion in range', A.modules.map((m) => m.cohesion));
  ok(A.modules.some((m) => m.name === 'src/db'), 'module named after its folder', A.modules.map((m) => m.name));
}
{
  const A = architecture({ paths: ['a.js'], deps: new Map([['a.js', ['a.js']]]) });
  ok(A.cycles.length === 0 && A.modules.length === 0 && A.misplaced.length === 0, 'self import is not a cycle; no data -> empty');
}

console.log(`${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
