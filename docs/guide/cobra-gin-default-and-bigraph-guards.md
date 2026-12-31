# `BiGraph` Non-Mutating Queries and Go `cobraCommandChecker` / `GinDefaultTaintChecker` Guards

## Overview

This change fixes `BiGraph` query side effects and hardens Go `cobraCommandChecker` and `GinDefaultTaintChecker`:

1. **`BiGraph` Query Immutability (`src/util/bigraph.ts`)**:
   - Fixes `hasVertex(vertex)` and `hasEdge(from, to)` so querying unregistered nodes no longer invokes `nodeId(...)` (which previously assigned a new `node_id`, inserted the unseen node into `id2node`, and returned truthy for every non-existent vertex).
   - Guards `onsucc` / `onprec` on unregistered nodes and replaces `nd.attr.hasOwnProperty(...)` with `Object.prototype.hasOwnProperty.call(...)`.
2. **`cobraCommandChecker` (`src/checker/taint/go/cobra-command-checker.ts`)**:
   - Falls back to `fClos?.ast?.fdef?.loc ?? fClos?.ast?.node?.loc` in `ifIgnoreEntryPoint`, uses `Object.prototype.hasOwnProperty.call(initField, action)` safely on null-prototype `initVal.value` objects, initializes `analyzer.entryPoints`, and optional-chains `info?.entryPoint?.functionName`.
3. **`GinDefaultTaintChecker` (`src/checker/taint/go/gin-default-taint-checker.ts`)**:
   - Registers all deduplicated matched custom entrypoints instead of dropping `entryPointSymVal[1..n]`, normalizes Windows backslash `sourcefile` paths, deduplicates `analyzer.ruleEntrypoints` and `TaintSource` rules across runs, and guards `fclos?.object` and `info?.entryPoint?.functionName`.
