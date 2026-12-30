import { useCallback, useLayoutEffect, useState } from "react";

/** Space the middle (results) column always keeps, so the panes can't swallow it. */
const MIN_CENTER_WIDTH = 320;

/** Marks a pane root; panes sharing a container split its width between them. */
const PANE_ATTR = "data-resizable-pane";
const PREFERRED_ATTR = "data-pane-preferred";
const MIN_ATTR = "data-pane-min";

function clampRange(width: number, min: number, max: number): number {
  return Math.round(Math.max(min, Math.min(width, max)));
}

/**
 * The stored width for `key`, validated and clamped to `[min, max]`, or
 * `fallback` when nothing usable is stored. Safe when storage is unavailable.
 */
export function readStoredWidth(key: string, fallback: number, min: number, max: number): number {
  let stored: number | null = null;
  try {
    const value = Number(localStorage.getItem(key));
    if (Number.isFinite(value) && value > 0) stored = value;
  } catch {
    // Storage unavailable — fall back to the default.
  }
  return clampRange(stored ?? fallback, min, max);
}

function panesOf(container: HTMLElement): HTMLElement[] {
  return Array.from(container.children).filter(
    (c): c is HTMLElement => c instanceof HTMLElement && c.hasAttribute(PANE_ATTR),
  );
}

/**
 * Width `node` gets when its container is shared with other resizable panes.
 *
 * The container's width minus the center column's reserve is the budget. Panes
 * are served in DOM order: each gets its preferred width, limited so that every
 * pane after it can still have its minimum. Only preferred/minimum widths (read
 * from attributes) and the container width go in — never the panes' rendered
 * widths — so every pane computes the same split and nothing oscillates.
 */
function solveWidth(node: HTMLElement): number {
  const container = node.parentElement;
  if (!container) return Infinity;
  const panes = panesOf(container).map((el) => ({
    el,
    preferred: Number(el.getAttribute(PREFERRED_ATTR)) || 0,
    min: Number(el.getAttribute(MIN_ATTR)) || 0,
  }));
  let remaining = container.clientWidth - MIN_CENTER_WIDTH;
  for (let i = 0; i < panes.length; i++) {
    const laterMins = panes.slice(i + 1).reduce((sum, p) => sum + p.min, 0);
    const width = Math.max(panes[i].min, Math.min(panes[i].preferred, remaining - laterMins));
    if (panes[i].el === node) return width;
    remaining -= width;
  }
  return Infinity;
}

/** Space `node` may grow into while dragging: the budget minus the other panes as rendered. */
function dragLimit(node: HTMLElement): number {
  const container = node.parentElement;
  if (!container) return Infinity;
  const others = panesOf(container)
    .filter((p) => p !== node)
    .reduce((sum, p) => sum + p.getBoundingClientRect().width, 0);
  return container.clientWidth - MIN_CENTER_WIDTH - others;
}

/**
 * Pane width that the user can drag, remembered across launches under
 * `storageKey`. `reset` returns it to `defaultWidth`.
 *
 * The dragged width is kept as a preference. The rendered `width` is that
 * preference fitted into the space the pane's container actually has (see
 * `solveWidth`), recomputed when the container or window resizes and when a
 * sibling pane is opened, closed or dragged. Shrinking the window narrows the
 * panes without forgetting the chosen widths; growing it restores them.
 *
 * Spread `paneProps` (which carries the ref) onto the pane's root element, a
 * direct child of the flex row it shares with the center column.
 */
export function useResizableWidth(
  storageKey: string,
  defaultWidth: number,
  min: number,
  max: number,
) {
  const [preferred, setPreferred] = useState(() =>
    readStoredWidth(storageKey, defaultWidth, min, max),
  );
  const [fitted, setFitted] = useState<number | null>(null);
  // Element held in state so measuring restarts when the pane mounts late
  // (EventDetail renders nothing until a record is selected).
  const [node, setNode] = useState<HTMLElement | null>(null);

  useLayoutEffect(() => {
    const container = node?.parentElement;
    if (!node || !container) return;

    const update = () => setFitted(solveWidth(node));
    const resizeObserver = new ResizeObserver(update);
    resizeObserver.observe(container);
    // Panes mounting/unmounting, and any pane's preference changing.
    const mutationObserver = new MutationObserver(update);
    mutationObserver.observe(container, {
      childList: true,
      subtree: true,
      attributeFilter: [PREFERRED_ATTR],
    });
    update();

    return () => {
      resizeObserver.disconnect();
      mutationObserver.disconnect();
    };
  }, [node]);

  const width = Math.round(Math.max(min, Math.min(preferred, fitted ?? Infinity)));

  const setWidth = useCallback(
    (next: number) => {
      const limit = node ? Math.min(max, dragLimit(node)) : max;
      const clamped = clampRange(next, min, limit);
      setPreferred(clamped);
      // The drag limit already leaves the other panes as they are, so the
      // fitted width is the dragged width — apply it now, not a frame later.
      setFitted(clamped);
      try {
        localStorage.setItem(storageKey, String(clamped));
      } catch {
        // Storage unavailable — width still applies for this session.
      }
    },
    [node, storageKey, min, max],
  );

  const reset = useCallback(() => setWidth(defaultWidth), [setWidth, defaultWidth]);

  const paneProps = {
    ref: setNode,
    [PANE_ATTR]: "",
    [PREFERRED_ATTR]: preferred,
    [MIN_ATTR]: min,
  };

  return { width, setWidth, reset, paneProps };
}
