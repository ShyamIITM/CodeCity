// Export menu (header): Markdown report, action-plan checklist, SARIF for code scanning, JSON with everything.
import { suggestFix } from '../core/fixes.js';
import { reportMarkdown } from '../core/insights.js';
import { toSarif } from '../core/sarif.js';
import { SEV, cweUrl, ruleInfo } from '../core/scan.js';
import { $, download, status } from './dom.js';
import { SEV_LABEL } from './fragments.js';
import { computePlan, planMarkdown } from './overview.js';
import { countBy, visibleFindings } from './scan.js';
import { ctx, VERSION } from './state.js';

const slug = () => ctx.state.data.name.replace(/[^\w.-]+/g, '-');

export function reportText() {
  const { data, analysis, ob, people } = ctx.state;
  let md = reportMarkdown(data, analysis, ob, people);
  const xs = visibleFindings(), sc = ctx.state.scan;
  if (sc) {
    const c = countBy(xs), plan = ctx.state.plan || computePlan() || [];
    const L = ['', '## What to fix first', '', ...plan.slice(0, 10).map((p, i) => `${i + 1}. **${p.title}** (\`${p.file}${p.line ? ':' + p.line : ''}\`, ${p.sev}, effort ${p.effort}): ${p.action}`),
      '', '## Proven issues (line-level evidence)', '', sc.done ? `${c.high} high · ${c.medium} medium · ${c.low} low · ${c.info} info, from ${sc.scanned} scanned files.` : 'Scan still running…', ''];
    for (const x of xs.filter((x) => x.sev === 'high' || x.sev === 'medium').sort((a, b) => SEV[b.sev] - SEV[a.sev]).slice(0, 40)) {
      const r = ruleInfo(x.rule) || { title: x.rule }; L.push(`- **${SEV_LABEL[x.sev]}** \`${x.file}${x.line ? ':' + x.line : ''}\`: ${r.title}${x.detail ? ` (${x.detail})` : ''}${r.cwe ? ` [CWE-${r.cwe}](${cweUrl(r.cwe)})` : ''}`);
    }
    md = md.replace('## Top 10 refactoring targets', L.join('\n') + '\n\n## Top 10 refactoring targets');
  }
  return md;
}

export function exportJson() {
  const { data, analysis: a } = ctx.state;
  return JSON.stringify({
    tool: 'CodeCity', version: VERSION, repository: data.name, branch: data.branch, folder: data.prefix || undefined, commits: data.commits.length,
    summary: countBy(visibleFindings()),
    findings: visibleFindings().map((x) => ({ ...x, title: ruleInfo(x.rule)?.title, fix: suggestFix(x) || undefined })),
    plan: (ctx.state.plan || computePlan() || []).map(({ evidence, ...p }) => p),
    risk: a.model.ok ? a.files.filter((f) => f.risk != null).sort((x, y) => y.risk - x.risk).slice(0, 100).map((f) => ({ path: f.path, risk: +f.risk.toFixed(3) })) : null,
    architecture: a.arch ? { cycles: a.arch.cycles, modules: a.arch.modules.map((m) => ({ name: m.name, files: m.files })), moduleClarity: +a.arch.q.toFixed(3) } : null,
  }, null, 2);
}

document.querySelectorAll('[data-export]').forEach((b) => (b.onclick = () => {
  $('exportMenu').open = false;
  if (!ctx.state) return;
  const kind = b.dataset.export, scanning = ctx.state.scan && !ctx.state.scan.done;
  if (kind === 'md') download(`codecity-${slug()}.md`, reportText(), 'text/markdown');
  else if (kind === 'plan') { navigator.clipboard?.writeText(planMarkdown()); status('Action plan copied as a GitHub checklist', false, true); return; }
  else if (kind === 'sarif') download(`codecity-${slug()}.sarif`, JSON.stringify(toSarif(visibleFindings(), { version: String(VERSION), fixFor: suggestFix }), null, 2), 'application/json');
  else if (kind === 'json') download(`codecity-${slug()}.json`, exportJson(), 'application/json');
  status(scanning ? 'Exported. The scan is still running, so the file has partial results.' : 'Exported', !!scanning, true);
}));
document.addEventListener('click', (e) => { if (!$('exportMenu').contains(e.target)) $('exportMenu').open = false; });
