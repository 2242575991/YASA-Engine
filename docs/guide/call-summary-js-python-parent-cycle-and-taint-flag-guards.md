# Call-Summary JS/Python Parent-Cycle & Taint-Flag Guards

## Overview

1. **`src/engine/analyzer/common/call-summary/language/javascript.ts`**:
   - Adds `Set<BaseNode>` visited-node cycle guards to `isResultIgnoredExpressionStatement` and `isTopLevelCallsite` so synthetic or mutated AST parent cycles cannot cause non-terminating loops.
   - Recognizes direct `isTainted` alongside `isTaintedRec` on both arguments and `callArgs.receiver`.
   - Falls back to `callInfo.callsiteNode` in `getJsCallNode` when `callArgs.node` is omitted.
2. **`src/engine/analyzer/common/call-summary/language/python.ts`**:
   - Recognizes `taint.isTainted === true` alongside `taint.isTaintedRec === true` in `hasTaintedPythonCallSummaryValue`.
   - Falls back to `ast.node` when `ast.fdef` is absent in `getPythonCallSummaryCalleeShape`.
3. **`src/engine/analyzer/common/call-summary/adapter.ts`**:
   - Guards nullish `analyzer`, `replayDelta`, and non-finite `replayDelta.counters` in `captureCallSummarySideEffectSnapshot`, `applyCallSummaryReplayDelta`, and `buildCallSummaryReplayReturn`.
