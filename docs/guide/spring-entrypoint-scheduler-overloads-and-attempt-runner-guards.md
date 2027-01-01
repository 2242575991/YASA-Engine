# Spring EntryPoint Scheduler Overload Guards & Attempt-Runner Cleanup

## Overview

1. **`src/engine/analyzer/java/spring/spring-entrypoint-scheduler.ts`**:
   - Guards nullish `options.entryPoints`, `options.worklist`, and non-array/sparse `options.getOverloads(symbol)` return values.
   - Avoids forwarding an uninitialized `args` field into `runAllocatedAttempt` when `prepareArgs` is supplied.
2. **`src/engine/analyzer/common/entrypoint/attempt-runner.ts`**:
   - Executes `options.allocate?.(budget)` inside the `try/finally` state-restoration block and nests `onAttemptEnd?.()` inside its own `try/finally` so `entryPointDeadline`, `entryPointClock`, and `entryPointTimeoutLatch` are always restored even if `allocate` or `onAttemptEnd` throws.
