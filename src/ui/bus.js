// A tiny event bus. Views talk to each other through it instead of importing each other, which keeps the
// UI modules free of import cycles (CodeCity's own architecture check flags those).
//   select (index, fly)      select a building          selectPath (path)     select by path
//   openCode (path, line)    open the code viewer        impact (paths, pr, label)  review a change
//   author (name)            show one person's files     issuesFilter (q)      filter the Issues tab
//   scan:progress, scan:done, risk, szz                 analysis results changed
const subs = new Map();
export const on = (ev, fn) => { if (!subs.has(ev)) subs.set(ev, []); subs.get(ev).push(fn); };
export const emit = (ev, ...args) => { for (const fn of subs.get(ev) || []) fn(...args); };
