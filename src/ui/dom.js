// Small DOM and formatting helpers shared by every view.
import { GLOSSARY } from '../core/insights.js';
import { emit } from './bus.js';
import { ctx } from './state.js';

export const $ = (id) => document.getElementById(id);
export const DAY = 86400000;
export const g = (term) => ` title="${esc(GLOSSARY[term] || '')}"`;
export const lvl = (v, hi, mid) => (v >= hi ? 'hi' : v >= mid ? 'mid' : 'lo');
export const ago = (t) => { if (!t) return '–'; const d = Math.round((Date.now() - t) / DAY); return d < 1 ? 'today' : (d < 60 ? d + 'd' : Math.round(d / 30) + 'mo') + ' ago'; };
export const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
export const days = (d) => (d < 1 ? 'the same day' : d < 60 ? `${Math.round(d)} day${Math.round(d) === 1 ? '' : 's'} earlier` : d < 730 ? `${Math.round(d / 30)} months earlier` : `${(d / 365).toFixed(1)} years earlier`);
export const commitLink = (sha, text) => `<a target="_blank" rel="noopener" href="https://github.com/${esc(ctx.state.data.name)}/commit/${esc(sha)}">${text}</a>`;
export const sortedCommits = () => [...ctx.state.data.commits].sort((a, b) => a.date - b.date);
export let statusTimer = 0;
export function status(msg, err, done) {
  const el = $('status'); el.textContent = msg; el.className = 'glass pill' + (err ? ' err' : '');
  clearTimeout(statusTimer); if (done) statusTimer = setTimeout(() => el.classList.add('fade'), 3500);
}
export function showLoader(msg, frac) {
  $('loader').hidden = false; $('errorCard').hidden = true;
  $('loaderMsg').textContent = msg; $('loaderBar').style.width = Math.round((frac || 0) * 100) + '%';
}
/** Make every [data-p] path inside `root` select that building. */
export function linkFiles(root) {
  root.querySelectorAll('[data-p]').forEach((el) => (el.onclick = () => emit('selectPath', el.dataset.p)));
}
/** Switch the side-panel tab. */
export function showTab(name) {
  document.querySelectorAll('#tabs button').forEach((b) => b.classList.toggle('on', b.dataset.tab === name));
  document.querySelectorAll('.tab').forEach((t) => t.classList.toggle('on', t.id === 'tab-' + name));
}
/** Save text as a file download. */
export function download(name, text, type = 'text/plain') {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([text], { type })); a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 5000);
}
