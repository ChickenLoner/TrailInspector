import { useRef, useState } from "react";

interface Props {
  /** Which edge of the pane the handle sits on. */
  edge: "left" | "right";
  width: number;
  onResize: (width: number) => void;
  /** Double-click action, typically restoring the default width. */
  onReset?: () => void;
}

/**
 * Thin vertical drag handle for a pane edge. The parent must be
 * `position: relative`. Dragging away from the pane makes it wider.
 */
export function ResizeHandle({ edge, width, onResize, onReset }: Props) {
  const start = useRef<{ x: number; width: number } | null>(null);
  const [active, setActive] = useState(false);
  const [hover, setHover] = useState(false);

  const onPointerDown = (e: React.PointerEvent<HTMLDivElement>) => {
    if (e.button !== 0) return;
    e.preventDefault();
    e.currentTarget.setPointerCapture(e.pointerId);
    start.current = { x: e.clientX, width };
    setActive(true);
    document.body.style.cursor = "col-resize";
    document.body.style.userSelect = "none";
  };

  const onPointerMove = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!start.current) return;
    const dx = e.clientX - start.current.x;
    onResize(start.current.width + (edge === "right" ? dx : -dx));
  };

  const end = (e: React.PointerEvent<HTMLDivElement>) => {
    if (!start.current) return;
    start.current = null;
    setActive(false);
    if (e.currentTarget.hasPointerCapture(e.pointerId)) {
      e.currentTarget.releasePointerCapture(e.pointerId);
    }
    document.body.style.cursor = "";
    document.body.style.userSelect = "";
  };

  const highlighted = active || hover;

  return (
    <div
      role="separator"
      aria-orientation="vertical"
      aria-valuenow={width}
      title="Drag to resize · double-click to reset"
      onPointerDown={onPointerDown}
      onPointerMove={onPointerMove}
      onPointerUp={end}
      onPointerCancel={end}
      onDoubleClick={onReset}
      onMouseEnter={() => setHover(true)}
      onMouseLeave={() => setHover(false)}
      style={{
        position: "absolute",
        top: 0,
        bottom: 0,
        [edge]: -3,
        width: 6,
        cursor: "col-resize",
        zIndex: 20,
        touchAction: "none",
        background: highlighted ? "var(--accent-blue)" : "transparent",
        opacity: highlighted ? 0.7 : 1,
        transition: "background 120ms",
      }}
    />
  );
}
