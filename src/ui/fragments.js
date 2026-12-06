// Small HTML building blocks shared by several views (issues, inspector, code viewer, overview).
import { suggestFix } from '../core/fixes.js';
import { esc } from './dom.js';
import { icon } from './icons.js';
import { ctx } from './state.js';

export const SEV_LABEL = { high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
export const CONF_LABEL = { certain: 'Certain', likely: 'Likely', check: 'Needs review' };
export const CONF_HINT = {
  certain: 'The matched code is itself the problem (e.g. a committed key, a parse error, an empty catch).',
  likely: 'A known-dangerous pattern; almost always a real problem, but check the context.',
  check: 'Worth a human look; the pattern can be safe depending on where the value comes from.',
};

/** A traced data flow: where the untrusted value enters, each place it is copied, and the dangerous call. */
export function flowHtml(x) {
  // steps on the same line are shown once, with their notes joined
  const steps = [];
  for (const [i, s] of x.flow.entries()) {
    const last = steps.at(-1), cls = i === 0 ? 'src' : i === x.flow.length - 1 ? 'sink' : '';
    if (last && last.line === s.line) { last.notes.push(s.note); if (cls) last.cls = last.cls === 'src' ? 'src sink' : cls; }
    else steps.push({ line: s.line, code: s.code, notes: [s.note], cls });
  }
  return `<ol class="flow">${steps.map((s) => `<li class="${s.cls}">
    <span class="f" data-open="${esc(x.file)}" data-line="${s.line}">line ${s.line}</span> <small>${s.notes.map(esc).join(' → ')}</small><code class="snip">${esc(s.code)}</code></li>`).join('')}</ol>`;
}

/** Suggested fix for a finding as a small diff with a Copy button, or '' when there is no safe mechanical fix. */
export function fixHtml(x) {
  const f = suggestFix(x); if (!f) return '';
  return `<div class="fix"><div class="fix-head">${icon('sparkle')}<span>Suggested fix: <b>${esc(f.title)}</b></span>
    <button class="btn sm" data-copy="${esc(f.after.join('\n'))}" title="Copy the fixed code">${icon('copy')}Copy</button></div>
    <pre class="diff">${f.before.map((l) => `<span class="del">- ${esc(l)}</span>`).join('')}${f.after.map((l) => `<span class="add">+ ${esc(l)}</span>`).join('')}</pre>
    ${f.note ? `<small>${esc(f.note)}</small>` : ''}</div>`;
}

export const calledFrom = (name) => ctx.state.scan?.callIndex?.get(name) || null;
/** Function outline from the parser, most complex first. Rows carry data-goto="line". */
export function functionsHtml(path, fns, limit = 8) {
  if (!fns?.length) return '';
  const rows = [...fns].filter((f) => f.name !== '(anonymous)' || f.complexity > 5).sort((a, b) => b.complexity - a.complexity).slice(0, limit);
  const col = (c) => (c >= 30 ? 'var(--red)' : c >= 15 ? 'var(--amber)' : c >= 8 ? 'var(--text)' : 'var(--dim)');
  return `<ul class="fnlist">${rows.map((f) => { const cf = calledFrom(f.name);
    return `<li data-goto="${f.line}"><span class="fn">${esc(f.name)}</span><span class="cx" style="color:${col(f.complexity)}" title="Complexity: independent paths through the function">${f.complexity}</span>
      <small>lines ${f.line}–${f.endLine} · ${f.params} param${f.params === 1 ? '' : 's'} · nesting ${f.nesting}${cf ? ` · called ${cf.calls}× in ${cf.files.size} file${cf.files.size === 1 ? '' : 's'} (by name)` : ''}</small></li>`; }).join('')}</ul>`;
}

/** Copy buttons anywhere on the page: <button data-copy="text">. */
document.addEventListener('click', (e) => {
  const b = e.target.closest?.('[data-copy]'); if (!b) return;
  navigator.clipboard?.writeText(b.dataset.copy);
  const old = b.innerHTML; b.innerHTML = `${icon('check')}Copied`; b.classList.add('done');
  setTimeout(() => { b.innerHTML = old; b.classList.remove('done'); }, 1500);
});
