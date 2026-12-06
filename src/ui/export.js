// Report tab: a Markdown summary of the whole analysis.
import { reportMarkdown } from '../core/insights.js';
import { SEV, cweUrl, ruleInfo } from '../core/scan.js';
import { $ } from './dom.js';
import { SEV_LABEL } from './issues.js';
import { countBy, visibleFindings } from './scan.js';
import { ctx } from './state.js';

export function showReport() {
  ctx.state.report = reportMarkdown(ctx.state.data, ctx.state.analysis, ctx.state.ob, ctx.state.people);
  const xs = visibleFindings();
  if (ctx.state.scan) {
    const c = countBy(xs), L = ['', '## Proven issues (line-level evidence)', '', ctx.state.scan.done ? `${c.high} high · ${c.medium} medium · ${c.low} low · ${c.info} info, from ${ctx.state.scan.scanned} scanned files.` : 'Scan still running…', ''];
    for (const x of xs.filter((x) => x.sev === 'high' || x.sev === 'medium').sort((a, b) => SEV[b.sev] - SEV[a.sev]).slice(0, 40)) {
      const r = ruleInfo(x.rule); L.push(`- **${SEV_LABEL[x.sev]}** \`${x.file}${x.line ? ':' + x.line : ''}\` — ${r.title}${x.detail ? ` (${x.detail})` : ''}${r.cwe ? ` [CWE-${r.cwe}](${cweUrl(r.cwe)})` : ''}`);
    }
    ctx.state.report = ctx.state.report.replace('## Top 10 refactoring targets', L.join('\n') + '\n\n## Top 10 refactoring targets');
  }
  $('reportPre').textContent = ctx.state.report;
}
$('dlReport').onclick = () => {
  const a = document.createElement('a');
  a.href = URL.createObjectURL(new Blob([ctx.state.report], { type: 'text/markdown' }));
  a.download = `codecity-${ctx.state.data.name.replace('/', '-')}.md`; a.click();
};
$('cpReport').onclick = () => { navigator.clipboard?.writeText(ctx.state.report); $('cpReport').textContent = '✓ Copied'; };
