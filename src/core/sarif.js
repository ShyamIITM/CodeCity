// SARIF 2.1.0 export: the standard format GitHub code scanning, VS Code (SARIF Viewer) and most CI
// dashboards read. Each finding becomes a result; traced taint findings carry their source-to-sink
// path as a codeFlow, so GitHub shows every step of the flow on the pull request.
import { ruleInfo } from './scan.js';
import { isSecurityRule } from './plan.js';

const LEVEL = { high: 'error', medium: 'warning', low: 'note', info: 'note' };
// GitHub uses properties["security-severity"] (CVSS-like 0-10) to rank security alerts
const SECSEV = { high: '8.0', medium: '5.0', low: '3.0', info: '1.0' };
const PREC = { certain: 'very-high', likely: 'high', check: 'medium' };

const uri = (p) => p.split('/').map(encodeURIComponent).join('/');
const region = (line, snippet) => ({ startLine: Math.max(1, line || 1), ...(snippet ? { snippet: { text: snippet } } : {}) });
const loc = (file, line, snippet, message) => ({
  physicalLocation: { artifactLocation: { uri: uri(file), uriBaseId: '%SRCROOT%' }, region: region(line, snippet) },
  ...(message ? { message: { text: message } } : {}),
});

/**
 * @param findings  [{rule, sev, conf, file, line, snippet?, detail?, flow?, advisory?}]
 * @param opts      { version, fixFor?: (finding) => {title, after[]} | null }
 * @returns a SARIF log object (JSON.stringify it to save)
 */
export function toSarif(findings, { version = '1.0.0', fixFor = null } = {}) {
  const ids = [...new Set(findings.map((x) => x.rule))].sort();
  const index = new Map(ids.map((id, i) => [id, i]));
  const rules = ids.map((id) => {
    const r = ruleInfo(id) || {}, sev = r.sev || findings.find((x) => x.rule === id).sev;
    const sec = isSecurityRule(id), tags = [sec ? 'security' : 'correctness', ...(r.cwe ? [`external/cwe/cwe-${r.cwe}`] : [])];
    return {
      id, name: id.replace(/(^|-)(\w)/g, (_, d, c) => c.toUpperCase()),
      shortDescription: { text: r.title || id },
      fullDescription: { text: r.why || r.title || id },
      help: { text: r.fix || 'See the finding details.', markdown: `**Why:** ${r.why || ''}\n\n**Fix:** ${r.fix || ''}` },
      defaultConfiguration: { level: LEVEL[sev] || 'warning' },
      properties: { tags, precision: PREC[id.startsWith('taint-') ? 'likely' : 'certain'], ...(sec ? { 'security-severity': SECSEV[sev] } : {}) },
    };
  });
  const results = findings.map((x) => {
    const r = ruleInfo(x.rule) || {};
    const res = {
      ruleId: x.rule, ruleIndex: index.get(x.rule), level: LEVEL[x.sev] || 'warning',
      message: { text: [r.title || x.rule, x.detail].filter(Boolean).join(': ') },
      locations: [loc(x.file, x.line, x.snippet)],
      // stable across runs (and line shifts) so GitHub can match alerts: rule + file + trimmed line text
      partialFingerprints: { 'codecity/v1': hash(`${x.rule}|${x.file}|${(x.snippet || '').trim()}|${x.advisory || ''}`) },
      properties: { confidence: x.conf || 'certain', ...(x.advisory ? { advisory: x.advisory } : {}) },
    };
    if (x.flow?.length) res.codeFlows = [{ threadFlows: [{ locations: x.flow.map((s) => ({ location: loc(x.file, s.line, s.code?.trim(), s.note) })) }] }];
    const fix = fixFor?.(x);
    if (fix) {
      res.fixes = [{ description: { text: fix.title } }];
      res.properties.suggestedFix = fix.after.join('\n');
    }
    return res;
  });
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json', version: '2.1.0',
    runs: [{
      tool: { driver: { name: 'CodeCity', version, informationUri: 'https://github.com/ShyamIITM/CodeCity', rules } },
      originalUriBaseIds: { '%SRCROOT%': { uri: 'file:///' } },
      results,
    }],
  };
}

/** Small stable string hash (FNV-1a, 32-bit, hex). */
export function hash(s) {
  let h = 0x811c9dc5;
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 0x01000193); }
  return (h >>> 0).toString(16).padStart(8, '0');
}
