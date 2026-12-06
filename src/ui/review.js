// Review tab: pull-request risk check and change impact.
import { changeImpact } from '../core/insights.js';
import { addedLines, prRisk } from '../core/prrisk.js';
import { describe } from '../core/risk.js';
import { TAINT_SUPERSEDES, ruleInfo, scanPriority, taintFindings } from '../core/scan.js';
import { gh, pool } from '../data/github.js';
import { getToken } from '../data/token.js';
import { on } from './bus.js';
import { setFocus } from './city.js';
import { $, esc, linkFiles, showTab } from './dom.js';
import { icon } from './icons.js';
import { astInWorker, scanInWorker } from './scan.js';
import { ctx } from './state.js';

$('prGo').onclick = async () => {
  const raw = $('prInput').value.trim(); if (!raw || !ctx.state) return;
  const num = raw.match(/^#?(\d+)$/) || raw.match(/\/pull\/(\d+)/);
  try {
    if (num) {
      if (ctx.state.data.name.startsWith('demo/')) throw new Error('Pull-request lookup needs a real GitHub repository. In the demo, paste file paths instead.');
      $('prOut').innerHTML = '<em>Fetching pull request…</em>';
      const token = getToken();
      const pr = await gh(`/repos/${ctx.state.data.name}/pulls/${num[1]}`, token);
      const files = []; for (let pg = 1; pg <= 10; pg++) { const b = await gh(`/repos/${ctx.state.data.name}/pulls/${num[1]}/files?per_page=100&page=${pg}`, token); files.push(...b); if (b.length < 100) break; }
      runImpact(files.map((f) => f.filename), pr, `PR #${pr.number}: ${pr.title}`, files);
    } else runImpact(raw.split(/\s+/).filter(Boolean), null, 'Planned change');
  } catch (e) { $('prOut').innerHTML = `<p style="color:#ff7b72">${esc(e.message)}</p>`; }
};
/** Scan the PR's version of each changed file; keep only findings on lines the PR adds. */
export async function scanPrHead(pr, prFiles) {
  const token = getToken(), out = []; let scanned = 0;
  const todo = prFiles.filter((f) => f.status !== 'removed' && f.patch && scanPriority(f.filename, 0) >= 0).slice(0, 30);
  await pool(todo, 6, async (f) => {
    try {
      const enc = f.filename.split('/').map(encodeURIComponent).join('/'), repo = pr.head.repo?.full_name || ctx.state.data.name;
      const r = ctx.state.data.private
        ? await fetch(`https://api.github.com/repos/${repo}/contents/${enc}?ref=${pr.head.sha}`, { headers: { Accept: 'application/vnd.github.raw', ...(token ? { Authorization: `Bearer ${token}` } : {}) } })
        : await fetch(`https://raw.githubusercontent.com/${repo}/${pr.head.sha}/${enc}`);
      if (!r.ok) return;
      const text = await r.text(), added = addedLines(f.patch);
      const [{ findings }, ast] = await Promise.all([scanInWorker(f.filename, text), astInWorker(f.filename, text)]);
      scanned++;
      // a traced flow counts if the PR adds ANY line on its path (the input, a copy, or the dangerous call)
      const tf = taintFindings(f.filename, ast?.taint).filter((t) => t.flow.some((st) => added.has(st.line)));
      const inFlow = new Set(tf.flatMap((t) => (TAINT_SUPERSEDES[t.rule] || []).flatMap((r) => t.flow.map((st) => r + ':' + st.line))));
      for (const x of [...findings.filter((x) => !inFlow.has(x.rule + ':' + x.line) && added.has(x.line)), ...tf])
        if (x.sev === 'high' || x.sev === 'medium') out.push({ ...x, title: ruleInfo(x.rule)?.title || x.rule });
    } catch { /* unreadable file: skip */ }
  });
  out.scanned = scanned;
  return out;
}
export function prFactorsHtml(R, pr) {
  const ev = (e) => `<div class="ev">${e.sha ? `<a target="_blank" rel="noopener" href="https://github.com/${esc(ctx.state.data.name)}/commit/${esc(e.sha)}">${esc(e.text)} ↗</a>`
    : e.line && pr ? `<a target="_blank" rel="noopener" href="${esc(pr.html_url)}/files">${esc(e.text)} ↗</a>` : e.file ? `<span class="f" data-p="${esc(e.file)}">${esc(e.text)}</span>` : esc(e.text)}${e.code ? `<code class="snip">${esc(e.code)}</code>` : ''}</div>`;
  return `<ul class="adv pr-factors">${R.factors.map((f) => `<li class="${f.sev}"><b>${esc(f.title)}</b>${f.pts ? `<span class="pts">+${f.pts}</span>` : ''}${f.evidence.filter((e) => e.text).map(ev).join('')}</li>`).join('')}</ul>`;
}
export function runImpact(paths, pr, label, prFiles = null) {
  const a = ctx.state.analysis, r = changeImpact(paths, a, pr?.user?.login);
  const why = (p) => { const m = a.model; const c = m.ok && m.contrib.get(p)?.find((x) => x.c > 0); return c ? describe(c.key, m.stats.get(p)) : ''; };
  const score = (introduced) => prRisk({ paths, a, commits: ctx.state.data.commits, pr, impact: r, introduced, contrib: why });
  let R = score(prFiles ? Object.assign([], { pending: true }) : []);
  const m = new Map(); r.known.forEach((p) => m.set(p, '#ffffff')); r.impacted.forEach(([p]) => m.set(p, '#c77dff'));
  setFocus(m, `${label}: white = changed, purple = likely affected`);
  showTab('review');
  if (!pr) $('prInput').value = paths.join('\n');
  const li = (p, small) => `<li><span class="f" data-p="${esc(p)}">${esc(p)}</span>${small ? `<small>${small}</small>` : ''}</li>`;
  $('prOut').innerHTML = `<div class="risk-head"><div><div class="file-head" style="margin:0"><div class="name">${esc(label)}</div>
    ${pr ? `<div class="dir">by ${esc(pr.user.login)} · ${pr.changed_files} files · +${pr.additions}/−${pr.deletions} · <a target="_blank" rel="noopener" href="${esc(pr.html_url)}">open ↗</a></div>` : `<div class="dir">${r.known.length} file(s) · max file risk ${(r.maxRisk * 100).toFixed(0)}/100</div>`}</div></div>
    <span class="pill ${R.level}" id="prLevel">${R.level} risk</span></div>
    <h3>Why this risk level <small class="hint" id="prScore">score ${R.score}${prFiles ? ' · scanning the PR’s new code…' : ''}</small></h3>
    <div id="prFactors">${prFactorsHtml(R, pr)}</div>
    <h3 style="margin-top:14px">Review checklist</h3><ul class="adv">
      ${r.impacted.length ? `<li class="high">${r.impacted.length} file(s) usually change together with these but are <b>not</b> in this change: check they don't need updating too.</li>` : '<li class="ok">No forgotten co-change partners detected.</li>'}
      ${r.missingTests.length ? `<li class="med">Tests exist for ${r.missingTests.length} changed file(s) but weren't updated: ${r.missingTests.map((p) => esc(p.split('/').pop())).join(', ')}.</li>` : ''}
      ${r.proven.length ? `<li class="high">${r.proven.length} proven issue(s) in the changed files (${[...new Set(r.proven.map((x) => ruleInfo(x.rule)?.title))].slice(0, 3).map(esc).join(', ')}): fix before merging. See the Issues tab.</li>` : ''}
      ${r.hotspots.length ? `<li class="med">Touches hotspot(s): ${r.hotspots.map((p) => esc(p.split('/').pop())).join(', ')}: ask for a second reviewer.</li>` : ''}
      ${r.reviewers.length ? `<li class="low">Suggested reviewers (know this code best): <b>${r.reviewers.map(([n]) => esc(n)).join(', ')}</b></li>` : ''}
      ${r.unknown.length ? `<li class="info">${r.unknown.length} new/unknown file(s) (not in the analysed tree).</li>` : ''}
    </ul>
    <div class="sub"><h3>Changed files (${r.known.length})</h3><ul class="lst">${r.known.map((p) => { const f = a.byPath.get(p); return li(p, `${f.risk == null ? '' : `risk ${Math.round(f.risk * 100)}/100 · `}${f.issues?.list.length ? `${f.issues.list.length} proven issue(s) · ` : ''}${f.churn} commits · ${f.fixes} past fixes`); }).join('')}</ul></div>
    <div class="sub"><h3>Likely affected (${r.impacted.length})</h3><ul class="lst">${r.impacted.map(([p, v]) => li(p, `changed together with ${esc(v.via.split('/').pop())} in ${v.n} commits`)).join('') || '<li>None in sampled history.</li>'}</ul></div>
    <button id="cpChecklist" class="btn block">${icon('copy')}Copy as a PR comment</button>`;
  linkFiles($('prOut'));
  $('cpChecklist').onclick = () => {
    const md = [`### CodeCity review: ${label}`, `Risk: **${R.level}** (score ${R.score})`, '',
      ...R.factors.filter((f) => f.pts).map((f) => `- ${f.title}${f.evidence.length ? ': ' + f.evidence.slice(0, 3).map((e) => e.text).join('; ') : ''}`), '',
      ...r.impacted.map(([p, v]) => `- [ ] Check \`${p}\` (changed with \`${v.via}\` in ${v.n} past commits)`),
      ...r.missingTests.map((p) => `- [ ] Update tests for \`${p}\``),
      r.reviewers.length ? `\nSuggested reviewers: ${r.reviewers.map(([n]) => '@' + n).join(' ')}` : ''].join('\n');
    navigator.clipboard?.writeText(md); $('cpChecklist').innerHTML = `${icon('check')}Copied`;
  };
  if (prFiles) scanPrHead(pr, prFiles).then((introduced) => {
    if (!$('prFactors')) return;
    R = score(introduced);
    $('prFactors').innerHTML = prFactorsHtml(R, pr); linkFiles($('prFactors'));
    $('prLevel').className = `pill ${R.level}`; $('prLevel').textContent = `${R.level} risk`;
    $('prScore').textContent = `score ${R.score} · scanned ${introduced.scanned} changed file${introduced.scanned === 1 ? '' : 's'}`;
  });
}
on('impact', (paths, pr, label) => runImpact(paths, pr, label));
