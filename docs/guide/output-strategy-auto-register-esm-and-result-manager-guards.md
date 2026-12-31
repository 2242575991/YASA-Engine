# `OutputStrategyAutoRegister`, `ResultManager`, and `ExceptionHandler` Defensive Guards

## Overview

This change fixes ES-module strategy discovery and null/memory-safety hazards across `src/engine/analyzer/common/output-strategy-auto-register.ts`, `src/engine/analyzer/common/result-manager.ts`, and `src/engine/analyzer/common/exception-handler.ts`:

1. **`OutputStrategyAutoRegister`**:
   - Calls `findStrategyClass(...)` inside `registerStrategyFromFile` when `require(filePath)` returns an ES module namespace object (`{ default: Strategy }` or named exports) rather than a bare CommonJS constructor, and guards non-function inputs and the base `OutputStrategy` class itself in `isSubclassOfOutputStrategy`.
   - Adds `**/*.d.ts`, `**/output-strategy.{js,ts}`, and `**/output-strategy-auto-register.{js,ts}` to the discovery ignore list (complementing the PascalCase patterns).
2. **`ResultManager`**:
   - Guards `newFinding(finding, outputStrategyId)` against `null` or non-object `finding` inputs.
3. **`ExceptionHandler`**:
   - Falls back unknown error categories to `otherErrors` in `incrementErrorStat` and caps `totalErrors` growth at `10,000` records to prevent unbounded heap retention on massive codebases.
