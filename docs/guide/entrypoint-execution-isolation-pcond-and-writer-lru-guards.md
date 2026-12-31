# EntryPoint Execution Isolation `state.pcond` & DataflowWriterContext `SimpleLRU` Guards

## Overview

1. **`src/engine/analyzer/common/entrypoint/entrypoint-execution-isolation.ts`**:
   - Guards uninitialized or non-array `state.pcond` and `state.callsites` in `snapshotExecutionState` and restores `hadPcond` accurately in `restoreExecutionState` so partial `State` objects cannot crash before `try/finally`.
2. **`src/engine/analyzer/common/dataflow-writer-context.ts`**:
   - Clamps non-positive / `NaN` `SimpleLRU` capacities to `0`, uses `this.map.has(k)` in `get()` and `!oldestIter.done` in `set()` so `undefined` keys/values evict and refresh deterministically, and guards `getCurrentWriterContext()` against missing/circular exports.
