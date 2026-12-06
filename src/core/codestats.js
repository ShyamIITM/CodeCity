// Code signals for the risk model, computed from file contents.
// Shared by the browser (scan worker + app) and the offline trainer, so both measure files the same way.
import { analyseSource, resolveImport } from './insights.js';
import { isTestPath } from './scan.js';

const CODE_EXT = /\.(js|jsx|mjs|cjs|ts|tsx|vue|svelte|py|java|kt|kts|scala|go|rs|c|h|cc|cpp|hpp|cxx|cs|php|rb|swift|m|mm|dart|lua|sh|bash|pl|r|ex|exs|erl|hs|clj|fs|ml)$/i;
export const isCode = (p) => CODE_EXT.test(p);

/** Per-file metrics from its text (+ findings from scanFile). Only for source-code files. */
export function fileMetrics(path, text, findings = []) {
  if (!isCode(path) || text.length > 300000) return null;
  const a = analyseSource(path, text);
  return { loc: a.codeLines, branches: a.branches, perFunc: a.perFunc, longest: a.longest, commentRatio: a.commentRatio,
    imports: a.imports, issues: findings.filter((f) => f.sev === 'high' || f.sev === 'medium').length };
}

/** Adds fanIn / fanOut / hasTest. `metrics`: Map path -> fileMetrics (files read so far). `paths`: all repo files. */
export function linkMetrics(metrics, paths) {
  const byPath = new Map(paths.map((p) => [p, true])), fanIn = new Map();
  // index for Python absolute imports (resolveImport scans every key otherwise)
  const pyIdx = new Map();
  for (const p of paths) if (p.endsWith('.py')) { const k = p.replace(/(\/__init__)?\.py$/, ''); const parts = k.split('/'); for (let i = 0; i < parts.length; i++) pyIdx.set(parts.slice(i).join('/'), p); }
  // JVM: com.acme.pkg.Type lives at <source root>/com/acme/pkg/Type.java
  const jvmIdx = new Map();
  for (const p of paths) if (/\.(java|kt|scala|php)$/.test(p)) { const parts = p.replace(/\.\w+$/, '').split('/'); for (let i = 0; i < parts.length; i++) jvmIdx.set(parts.slice(i).join('/'), p); }
  const jvm = (spec) => { const s = spec.split('.'); return jvmIdx.get(s.join('/')) || jvmIdx.get(s.slice(0, -1).join('/')) || null; }; // Type, or Type.member
  for (const [p, m] of metrics) {
    if (!m) continue;
    const seen = new Set();
    for (const spec of m.imports) {
      let t = null;
      if (!spec.startsWith('.') && /^[\w.]+$/.test(spec) && spec.includes('.') && !/\.(h|js|ts)$/.test(spec)) t = pyIdx.get(spec.split('.').join('/')) || (/\.(java|kt|kts|scala|php)$/.test(p) ? jvm(spec) : null);
      else t = resolveImport(spec, p, byPath);
      if (t && t !== p && !seen.has(t)) { seen.add(t); fanIn.set(t, (fanIn.get(t) || 0) + 1); }
    }
    m.fanOut = seen.size; m.deps = [...seen];
  }
  const testNames = new Set();
  for (const p of paths) if (isTestPath(p)) {
    // foo.test.js, test_foo.py, foo_test.go, and CamelCase: FooTest.java, FooTests.cs, FooSpec.kt, FooIT.java, TestFoo.java
    const b = p.split('/').pop().replace(/\.[^.]+$/, '').replace(/([._-](test|spec)s?$)|(^test_)|(_test$)/i, '').replace(/(?<=[a-z0-9])(Tests?|Spec|IT)$|^Test(?=[A-Z])/, '').toLowerCase();
    if (b) testNames.add(b);
  }
  const out = new Map();
  for (const p of paths) {
    const m = metrics.get(p), base = p.split('/').pop().replace(/\.[^.]+$/, '').toLowerCase();
    out.set(p, { ...(m || {}), known: !!m, code: isCode(p), fanIn: fanIn.get(p) || 0, hasTest: isCode(p) && !isTestPath(p) && testNames.has(base) ? 1 : 0 });
  }
  return out;
}
