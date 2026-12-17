/** The ticked rows after a click on `id`. With an anchor (shift-click) the
 *  whole stretch between the two follows what happens to the clicked row.
 *  `ids` are the rows that may be ticked, in the order of the table. */
export function pick<T>(picked: Set<T>, ids: T[], id: T, anchor: T | null): Set<T> {
  const next = new Set(picked);
  const on = !picked.has(id);
  const i = anchor === null ? -1 : ids.indexOf(anchor), j = ids.indexOf(id);
  const hit = i < 0 || j < 0 ? [id] : ids.slice(Math.min(i, j), Math.max(i, j) + 1);
  for (const x of hit) (on ? next.add(x) : next.delete(x));
  return next;
}
