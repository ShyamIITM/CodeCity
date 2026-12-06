// Code viewer: file source with line numbers, function outline and per-line findings.
import { analyseSource, resolveImport } from '../core/insights.js';
import { SEV, ruleInfo } from '../core/scan.js';
import { emit, on } from './bus.js';
import { ISSUE_COL, setFocus } from './city.js';
import { $, esc, g } from './dom.js';
import { functionsHtml } from './fragments.js';
import { icon } from './icons.js';
import { astInWorker, fetchText } from './scan.js';
import { ctx } from './state.js';

export async function openCode(path, gotoLine) {
  const f = ctx.state.analysis.byPath.get(path);
  $('modal').hidden = false; $('mTitle').textContent = path; $('mCode').innerHTML = ''; $('mStats').textContent = 'Loading…';
  const gh2 = `https://github.com/${esc(ctx.state.data.name)}`;
  $('mLinks').innerHTML = ctx.state.data.name.startsWith('demo/') ? '' : `<a target="_blank" rel="noopener" href="${gh2}/blob/${esc(ctx.state.data.branch)}/${esc(path)}${gotoLine ? '#L' + gotoLine : ''}">${icon('github')}GitHub</a> <a target="_blank" rel="noopener" href="${gh2}/commits/${esc(ctx.state.data.branch)}/${esc(path)}">${icon('origin')}History</a>`;
  let text;
  try {
    if (f.size > 600000) throw new Error('File too large to preview (>600 KB).');
    else {
      try { text = await fetchText(path, f.size); } catch (e) { throw new Error(`Could not load file (${e.message}).`); }
    }
  } catch (e) { $('mStats').textContent = e.message; return; }
  if (/\u0000/.test(text.slice(0, 2000))) { $('mStats').textContent = 'Binary file — no preview.'; return; }
  const s = analyseSource(path, text);
  const resolved = s.imports.map((i) => [i, resolveImport(i, path, ctx.state.analysis.byPath)]);
  let ast = ctx.state.scan?.ast?.get(path);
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
  $('mStats').querySelectorAll('[data-p]').forEach((el) => (el.onclick = () => { $('modal').hidden = true; emit('selectPath', el.dataset.p); }));
  // light up import graph in the city
  const m = new Map([[path, '#ffffff']]); resolved.forEach(([, p]) => p && m.set(p, '#58a6ff'));
  for (const g2 of ctx.state.analysis.files) if (g2.path !== path && g2.imports?.includes(path)) m.set(g2.path, '#f0883e');
  f.imports = resolved.map(([, p]) => p).filter(Boolean);
  if (m.size > 1) setFocus(m, `Imports of ${path.split('/').pop()} (blue)`);
}
$('mClose').onclick = () => ($('modal').hidden = true);
$('modal').onclick = (e) => { if (e.target.id === 'modal') $('modal').hidden = true; };
addEventListener('keydown', (e) => { if (e.key === 'Escape') $('modal').hidden = true; });
on('openCode', (path, line) => openCode(path, line));
