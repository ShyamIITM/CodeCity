// Shared, mutable app state. Every module reads and writes it through `ctx` (ES module bindings are read-only elsewhere).
export const ctx = {
  state: null,
  selected: -1,
  focus: null,
  tween: null,
  scanRun: 0,
  proofIdx: null,
};

/** Release number: bump it when shipping so browsers fetch fresh worker scripts. */
export const VERSION = 6;
