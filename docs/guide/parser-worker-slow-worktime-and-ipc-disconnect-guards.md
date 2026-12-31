# `parser-worker` Slow-File WorkTime Preservation & Disconnected IPC Guards

## Overview

This guide documents reliability and observability fixes in `src/engine/parser/parser-worker.ts`:

1. **Preserving `>= 10s` Parse Durations (`normalizeWorkTime`)**:
   - Previously `workTime > 0 && workTime < 10000 ? workTime : 1` collapsed any file taking 10 seconds or longer into `1ms`, masking slow-file parsing bottlenecks in worker diagnostics.
   - `normalizeWorkTime` now preserves all finite durations `>= 1ms` while clamping `<= 0` or `NaN` values to `1ms`.
2. **Optional `task.config` & Disconnected IPC Safety**:
   - `processParseTask` safely handles missing `task.config` / `task.options` and strips `.parent` pointers before returning.
   - `safeProcessSend` checks `typeof process.send === 'function' && process.connected !== false` inside `try/catch`, and global IPC listeners are registered only when `require.main === module`.
