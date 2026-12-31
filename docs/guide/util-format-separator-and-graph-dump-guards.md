# `format-util` Banner Padding Clamp and `Graph.dumpGraph` Defensive Guards

## Overview

This change fixes runtime exceptions and metadata loss in `src/util/format-util.ts` and `src/util/graph.ts`:

1. **`formatSeparator` Negative Repeat Guard (`src/util/format-util.ts`)**:
   - Clamps remaining banner padding to `>= 0` so titles longer than 60 characters no longer trigger `RangeError: Invalid count value` in `'='.repeat(...)`.
   - Guards `process.stdout?.isTTY` / `process.stdout.hasColors` in `supportsColor()`, non-array `stages` inputs in `buildYasaPrefix()`, and stream `.write` checks in `yasaLogInternal()`.
2. **`Graph.dumpGraph` & Cross-Platform CallSite Keys (`src/util/graph.ts`)**:
   - Defaults omitted or `null` node/edge `opts` to `{}` in `dumpGraph()` before destructuring `callSite`, `funcDef`, and `funcSymbol`.
   - Falls back to `funcSymbol.logicalQid ?? funcSymbol.qid` for `fullName` so non-Java closures that define `qid` without `logicalQid` preserve their qualified name instead of serializing `fullName: undefined`.
   - Normalizes project-relative callsite paths to forward slashes (`src/service/worker.ts`) across platforms and guards `addEdge` against nullish endpoint nodes.
