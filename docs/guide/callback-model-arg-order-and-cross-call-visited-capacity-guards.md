# `callback-model` Tail Argument Ordering & `CrossCallVisited` Capacity Guards

## Overview

This guide documents reliability improvements in `callback-model.ts` and `cross-call-visited.ts`:

1. **`callback-model.ts`**:
   - `rebaseTailArgs` sorts post-callback arguments by their original `CallArg.index` before re-indexing to `0..k-1`, ensuring positional arguments arrive in declaration order even when keyword/positional arguments were collected out of order.
   - `findCallbackApiModel` and `buildCallbackCallInfo` guard nullish `callInfo` and non-array `receiverIdentities`.
2. **`cross-call-visited.ts`**:
   - `CrossCallVisited` clamps non-positive `maxEntries` to `1` and `NaN`/`Infinity` to `CROSS_CALL_VISITED_MAX_ENTRIES`, avoiding zero-capacity self-eviction and unbounded growth.
   - `buildCrossCallVisitedKey` rejects empty `bucketKey` strings and safely handles `Set` or nullish returns from `taint.getTags()`.
