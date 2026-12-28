import { useCallback, useLayoutEffect, useRef, useState } from 'react';
import { defaultRangeExtractor, useVirtualizer, type Range } from '@tanstack/react-virtual';

/**
 * A fixed-row-height virtualized list. Where the browser has not laid the scroll box out (zero height, e.g. jsdom)
 * `mode` is 'plain' and the caller renders every row instead, so the list never comes up empty.
 * A pinned row stays mounted outside the virtual range, for example as a listbox's active descendant.
 */
export function useVirtualRows(count: number, rowHeight: number, pinnedIndex = -1) {
  const scroller = useRef<HTMLDivElement>(null);
  const [mode, setMode] = useState<'pending' | 'virtual' | 'plain'>('pending');
  useLayoutEffect(() => { setMode((scroller.current?.clientHeight ?? 0) > 0 ? 'virtual' : 'plain'); }, [count]);
  const rangeExtractor = useCallback((range: Range) => {
    const indexes = defaultRangeExtractor(range);
    if (pinnedIndex < 0 || pinnedIndex >= range.count || indexes.includes(pinnedIndex)) return indexes;
    return [...indexes, pinnedIndex].sort((a, b) => a - b);
  }, [pinnedIndex]);
  const v = useVirtualizer({ count, getScrollElement: () => scroller.current, estimateSize: () => rowHeight, overscan: 12, rangeExtractor });
  return { scroller, mode, v };
}
