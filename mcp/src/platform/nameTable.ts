/**
 * A table looked up by a name that comes from outside — a word of a command, a
 * package, a file, a rule id — with nothing in it but its own rows.
 *
 * A plain object literal also answers to what every object inherits:
 * `TABLE['constructor']` is a function, not `undefined`. In the command guard
 * that threw half-way through, and everything after the word `constructor`
 * went unjudged (3.26.0); in a counter it starts the count at a function's
 * source. A test holds every such table of `src/` to this.
 */
export function nameTable<T>(rows: Readonly<Record<string, T>> = {}): Record<string, T> {
  return Object.assign(Object.create(null) as Record<string, T>, rows);
}
