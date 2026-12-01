import { useCallback, useRef, useState } from "react";

// Heights a person drags on a list that would otherwise be a fixed box. Kept in
// this browser only, the same contract the side panels keep in PanelResizer: a
// per-viewer convenience, never part of a topology.
// One height per list NAME, not per list, so moving between nodes or ticking a
// different vulnerability never jumps back to the default.
export const LIST_HEIGHT_LIMITS = [90, 640];
const KEY = "rsp.listHeights";

export function clampListHeight(px) {
  const [min, max] = LIST_HEIGHT_LIMITS;
  if (!Number.isFinite(px)) return null;
  return Math.round(Math.min(max, Math.max(min, px)));
}

function read() {
  try {
    const saved = JSON.parse(globalThis.localStorage?.getItem(KEY) || "{}");
    return saved && typeof saved === "object" ? saved : {};
  } catch {
    return {};
  }
}

export function loadListHeight(name) {
  return clampListHeight(read()[name]);
}

export function saveListHeight(name, px) {
  const height = clampListHeight(px);
  if (height == null) return;
  try {
    globalThis.localStorage?.setItem(KEY, JSON.stringify({ ...read(), [name]: height }));
  } catch {
    // Private windows and blocked storage: the height just does not persist.
  }
}

// The height to render the list at, and the ref that keeps React in step with
// what the drag wrote. Without the state update any later render would put the
// stale height back and snap the list closed under the pointer.
export function useListHeight(name, fallback) {
  const [height, setHeight] = useState(() => loadListHeight(name) ?? clampListHeight(fallback));
  const applied = useRef(height);
  const ref = useCallback(
    (node) => {
      if (!node || typeof ResizeObserver === "undefined") return undefined;
      const observer = new ResizeObserver(() => {
        const px = clampListHeight(node.offsetHeight);
        if (px == null || px === applied.current) return;
        applied.current = px;
        saveListHeight(name, px);
        setHeight(px);
      });
      observer.observe(node);
      return () => observer.disconnect();
    },
    [name]
  );
  return { height, ref };
}
