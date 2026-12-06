// Per-file and repo-level merging of everything the scanners report, shared by the web app and the CLI,
// so both give exactly the same findings for the same code.
import { astFindings, taintFindings, TAINT_SUPERSEDES, codePatternRule, scanRepo, confidenceOf, ruleInfo } from './scan.js';

export const MANIFEST = /(^|\/)(package(-lock)?\.json|requirements[^/]*\.txt|go\.mod|pubspec\.lock|Gemfile\.lock|composer\.lock|Cargo\.lock|pom\.xml)$/;
const KEY_FILE = /(^|\/)(id_rsa|id_dsa|id_ecdsa|id_ed25519)$|\.(pem|key|p12|pfx|keystore|jks)$/i;

/** Findings that depend only on which paths exist (key files, committed node_modules, missing .gitignore…). */
export function pathFindings(paths) {
  const out = [];
  for (const f of paths) if (KEY_FILE.test(f)) out.push({ rule: 'key-file-committed', sev: 'high', conf: 'certain', file: f, line: 0, snippet: '' });
  const nm = paths.find((p) => /(^|\/)node_modules\//.test(p));
  if (nm) out.push({ rule: 'deps-committed', sev: 'medium', conf: 'certain', file: (nm.match(/^(.*?node_modules)\//) || [])[1] || 'node_modules', line: 0, snippet: '' });
  for (const f of scanRepo(paths)) out.push({ ...f, conf: confidenceOf(f.rule) });
  return out;
}

/**
 * .codecityignore: one entry per line, `<path pattern> [rule-id …]`, # for comments.
 * Patterns work like .gitignore: `test/` = that folder, `*.min.js` = any file with that name anywhere,
 * `/build` = only at the root, `**` = any number of folders. With rule ids only those rules are hidden there.
 * @returns [{ pattern, re, rules: Set | null }]
 */
export function parseIgnore(text) {
  const out = [];
  for (const raw of (text || '').split('\n')) {
    const line = raw.replace(/(^|\s)#.*$/, '').trim(); if (!line) continue;
    const [pattern, ...ids] = line.split(/\s+/);
    out.push({ pattern, re: globRe(pattern), rules: ids.length ? new Set(ids.flatMap((x) => x.split(',')).filter(Boolean)) : null });
  }
  return out;
}
function globRe(pat) {
  let p = pat.replace(/^\.\//, ''); const anchored = p.startsWith('/') || p.slice(0, -1).includes('/'), dir = p.endsWith('/');
  p = p.replace(/^\//, '').replace(/\/$/, '');
  const body = p.split('**').map((part) => part.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '[^/]*').replace(/\?/g, '[^/]')).join('.*').replace(/\.\*\//g, '(?:.*/)?');
  return new RegExp(`${anchored ? '^' : '(^|/)'}${body}${dir ? '/' : '(/|$)'}`);
}
/** Is the whole file skipped (an entry without rule ids)? */
export const fileIgnored = (list, path) => list.some((e) => !e.rules && e.re.test(path));
/** Is this finding hidden by .codecityignore? */
export const findingIgnored = (list, x) => list.some((e) => e.re.test(x.file) && (!e.rules || e.rules.has(x.rule)));

/**
 * Inline suppressions: a comment containing `codecity-ignore` on the line (or the line above) hides findings there;
 * `codecity-ignore rule-a, rule-b` hides only those rules (words after it that are not rule ids are a free-text reason).
 * Returns the kept findings and how many were suppressed.
 */
export function suppress(text, findings) {
  if (!text.includes('codecity-ignore')) return { kept: findings, suppressed: 0 };
  const lines = text.split('\n'), rulesAt = (n) => {
    const m = (lines[n - 1] || '').match(/codecity-ignore\b(.*)/); if (!m) return null;
    const ids = (m[1].match(/[\w-]+/g) || []).filter((w) => ruleInfo(w));
    return ids.length ? new Set(ids) : 'all';
  };
  const hit = (x, n) => { const r = rulesAt(n); return r === 'all' || (r && r.has(x.rule)); };
  const kept = findings.filter((x) => !(x.line > 0 && (hit(x, x.line) || hit(x, x.line - 1))));
  return { kept, suppressed: findings.length - kept.length };
}

/**
 * Combine the rule scanner's findings for one file with the parser's results.
 * With a parse: pattern matches inside comments are dropped, the exact complexity/nesting/length findings replace
 * the text-based guesses, and traced taint flows replace the plain pattern match anywhere on their path.
 * @param scanned  scanFile() findings for the file
 * @param ast      parser result {lang, functions, calls, commentOnly, taint} or null
 * @returns {{ findings, commentDropped, traced }}
 */
export function mergeFile(path, text, scanned, ast) {
  let found = scanned.filter((x) => x.rule !== 'key-file-committed' && x.rule !== 'deps-committed');
  let commentDropped = 0, traced = 0;
  if (ast) {
    const cmt = new Set(ast.commentOnly), structural = (x) => x.rule === 'deep-nesting' || x.rule === 'long-function';
    const before = found.length, guesses = found.filter(structural).length;
    found = found.filter((x) => !(cmt.has(x.line) && codePatternRule(x.rule)) && !structural(x));
    commentDropped = before - found.length - guesses;
    found.push(...astFindings(path, ast, text));
    const tf = taintFindings(path, ast.taint);
    if (tf.length) {
      const drop = new Set(tf.flatMap((t) => (TAINT_SUPERSEDES[t.rule] || []).flatMap((r) => t.flow.map((st) => r + ':' + st.line))));
      found = found.filter((x) => !drop.has(x.rule + ':' + x.line));
      found.push(...tf); traced = tf.length;
    }
  }
  const { kept, suppressed } = suppress(text, found);
  return { findings: kept, commentDropped, traced, suppressed };
}
