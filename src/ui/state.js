// Shared, mutable app state. Every module reads and writes it through `ctx` (ES module bindings are read-only elsewhere).
export const ctx = {
  state: null,    // { data, analysis, scan, ob, people, plan } for the loaded repository
  selected: -1,   // index of the selected building
  focus: null,    // highlighted set of files (Map path -> colour)
  tween: null,    // camera animation
  scanRun: 0,     // increases on every new scan, so stale async work can stop
  proofIdx: null, // Proof tab: commit index of the rewind date
  szz: null,      // bug-origin tracing results for the loaded repository
};

/** Release number: bump it when shipping so browsers fetch fresh worker scripts. */
export const VERSION = 10;
