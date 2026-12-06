// Small DOM and formatting helpers shared by every view.
import { GLOSSARY } from '../core/insights.js';
import { getToken } from '../data/token.js';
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
export function showError(e) {
  $('loader').hidden = true;
  $('errTitle').textContent = e.title || 'Something went wrong';
  $('errDetail').textContent = e.detail || e.message || '';
  const lk = $('errLink'); lk.hidden = !e.link; if (e.link) { lk.href = e.link[0]; lk.textContent = e.link[1] + ' ↗'; }
  $('errToken').hidden = e.kind !== 'token' && !/limit|private/i.test(e.title || '');
  $('errToken').textContent = getToken() ? 'Change token' : 'Add a GitHub token';
  $('errorCard').hidden = false;
}
