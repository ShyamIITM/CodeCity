// Runs the rule engine + code metrics off the main thread so the 3D city stays smooth while large repos are scanned.
import { scanFile } from './scan.js?v=5';
import { fileMetrics } from './codestats.js?v=5';

self.onmessage = (e) => {
  const { id, path, text } = e.data;
  let findings = [], metrics = null;
  try { findings = scanFile({ path, text }); } catch { findings = []; }
  try { metrics = fileMetrics(path, text, findings); } catch { metrics = null; }
  self.postMessage({ id, findings, metrics });
};
