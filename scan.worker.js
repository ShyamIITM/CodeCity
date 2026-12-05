// Runs the rule engine off the main thread so the 3D city stays smooth while large repos are scanned.
import { scanFile } from './scan.js';

self.onmessage = (e) => {
  const { id, path, text } = e.data;
  let findings = [];
  try { findings = scanFile({ path, text }); } catch (err) { findings = []; }
  self.postMessage({ id, findings });
};
