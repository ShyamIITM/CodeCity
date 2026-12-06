// Runs every test/*.test.mjs file and reports a total. Exit code 1 if any check fails.
import { readdirSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const dir = dirname(fileURLToPath(import.meta.url));
let pass = 0, fail = 0, broken = 0;
for (const f of readdirSync(dir).filter((x) => x.endsWith('.test.mjs')).sort()) {
  const r = spawnSync(process.execPath, [join(dir, f)], { encoding: 'utf8' });
  const m = r.stdout.match(/(\d+) passed, (\d+) failed/);
  if (m) { pass += +m[1]; fail += +m[2]; } else broken++;
  const ok = r.status === 0 && m;
  console.log(`${ok ? '✓' : '✗'} ${f.padEnd(20)} ${m ? `${m[1]} passed${+m[2] ? `, ${m[2]} failed` : ''}` : 'did not run'}`);
  if (!ok) process.stdout.write((r.stdout + r.stderr).split('\n').filter((l) => /FAIL|Error/.test(l)).slice(0, 20).map((l) => '    ' + l).join('\n') + '\n');
}
console.log(`\n${pass} checks passed, ${fail} failed${broken ? `, ${broken} suite(s) crashed` : ''}`);
process.exit(fail || broken ? 1 : 0);
