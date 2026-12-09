import { useMemo, useState, type KeyboardEvent, type ReactNode, type UIEvent } from 'react';

interface WindowedProps<T> {
  rows: readonly T[];
  /**
   * The height of a row in px: one height for every row, or a height per row. The slice is
   * computed from it, so a row's content must fit the height it is given.
   */
  rowHeight: number | ((row: T, index: number) => number);
  render: (row: T, index: number) => ReactNode;
  /** Stable identity of a row, so focus follows the row when the list changes. Defaults to the index. */
  rowKey?: (row: T, index: number) => string | number;
  /** Maximum viewport height in px; a shorter list shrinks to its rows. */
  height?: number;
  /** Rows rendered beyond each edge of the viewport. */
  overscan?: number;
  label: string;
}

/** The top of every row and, last, the total height. */
function offsetsOf<T>(rows: readonly T[], rowHeight: number | ((row: T, index: number) => number)): number[] {
  const tops = new Array<number>(rows.length + 1);
  let at = 0;
  for (let i = 0; i < rows.length; i++) {
    tops[i] = at;
    at += typeof rowHeight === 'number' ? rowHeight : rowHeight(rows[i] as T, i);
  }
  tops[rows.length] = at;
  return tops;
}

/** The index of the row that holds `y` (binary search over the row tops). */
function rowAt(tops: readonly number[], count: number, y: number): number {
  let lo = 0;
  let hi = count - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if ((tops[mid] ?? 0) <= y) lo = mid;
    else hi = mid - 1;
  }
  return Math.max(0, lo);
}

/**
 * A list of fixed-height rows that renders only the visible slice plus overscan, so a queue of
 * thousands of rows costs a screenful of DOM (P-02). When the rows do not fit, the viewport is
 * focusable and scrolls from the keyboard; a list that fits is no extra tab stop.
 */
export function Windowed<T>({
  rows,
  rowHeight,
  render,
  rowKey,
  height: maxHeight = 480,
  overscan = 5,
  label,
}: WindowedProps<T>) {
  const tops = useMemo(() => offsetsOf(rows, rowHeight), [rows, rowHeight]);
  const total = tops[rows.length] ?? 0;
  const smallest = rows.length === 0 ? 0 : typeof rowHeight === 'number' ? rowHeight : (tops[1] ?? 0);
  // A short list is only as tall as its rows, so a near-empty queue leaves no blank box.
  const height = Math.min(maxHeight, Math.max(smallest, total));
  const scrolls = total > height;
  const [top, setTop] = useState(0);
  const first = Math.max(0, rowAt(tops, rows.length, top) - overscan);
  const last = Math.min(rows.length, rowAt(tops, rows.length, top + height) + 1 + overscan);
  const slice = rows.slice(first, last);
  const step = typeof rowHeight === 'number' ? rowHeight : Math.max(1, total / Math.max(1, rows.length));

  const onScroll = (e: UIEvent<HTMLDivElement>) => setTop(e.currentTarget.scrollTop);

  const onKeyDown = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.target !== e.currentTarget) return;
    const el = e.currentTarget;
    const max = Math.max(0, total - height);
    const page = Math.max(step, height - step);
    const next = {
      ArrowDown: top + step,
      ArrowUp: top - step,
      PageDown: top + page,
      PageUp: top - page,
      Home: 0,
      End: max,
    }[e.key];
    if (next === undefined) return;
    e.preventDefault();
    const clamped = Math.min(max, Math.max(0, next));
    el.scrollTop = clamped;
    setTop(clamped);
  };

  return (
    <div
      className={scrolls ? 'windowed windowed-scrolls' : 'windowed'}
      style={{ height, overflowY: 'auto', position: 'relative' }}
      tabIndex={scrolls ? 0 : undefined}
      role="list"
      aria-label={label}
      onScroll={onScroll}
      onKeyDown={onKeyDown}
    >
      <div style={{ height: total, position: 'relative' }}>
        {slice.map((row, i) => {
          const at = first + i;
          return (
            <div
              key={rowKey ? rowKey(row, at) : at}
              role="listitem"
              className="windowed-row"
              style={{
                position: 'absolute',
                top: tops[at],
                height: (tops[at + 1] ?? 0) - (tops[at] ?? 0),
                left: 0,
                right: 0,
              }}
            >
              {render(row, at)}
            </div>
          );
        })}
      </div>
    </div>
  );
}
