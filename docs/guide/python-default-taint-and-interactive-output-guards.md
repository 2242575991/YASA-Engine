# `PythonDefaultTaintChecker` and `InteractiveOutputStrategy` Defensive Guards

## Overview

This change aligns `PythonDefaultTaintChecker` with `PythonTaintChecker` cross-platform and null-safety guards and hardens `InteractiveOutputStrategy`:

1. **`PythonDefaultTaintChecker` (`src/checker/taint/python/python-default-taint-checker.ts`)**:
   - Resets `this.entryPoints = []` at the start of `prepareEntryPoints` and deduplicates merged `TaintSource` rules across repeated invocations.
   - Guards `loadPythonDefaultRule()?.[0]`, `analyzer?.topScope?.context`, and `fullCallGraphFileEntryPoint` calls against partial analyzer states.
   - Uses cross-platform normalized `fclosIndex` lookup and filters out malformed closures lacking `ast.node` / `ast.fdef`.
   - Resolves `ENGIN_START_FILE_BEGIN` entrypoints via `path.join` + normalized `fileManager` lookup, handling both string UUIDs and `{ uuid }` wrapper entries.
2. **`InteractiveOutputStrategy` (`src/checker/common/output/interactive-output-strategy.ts`)**:
   - Guards `resultManager?.getFindings?.()` and verifies `findings` is a non-primitive iterable before `for..of` traversal.
