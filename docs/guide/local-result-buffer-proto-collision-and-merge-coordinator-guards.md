# LocalResultBuffer Prototype-Key Collision & MergeCoordinator Guards

## Background

`InMemoryLocalResultBuffer` previously stored buckets in a plain `{}` object and looked them up via `this.findingsByStrategy[strategyId] ?? []`. If `strategyId` matched any `Object.prototype` property (`toString`, `constructor`, `valueOf`), the lookup returned an inherited function rather than `undefined`, causing `bucket.push(finding)` to throw `TypeError: bucket.push is not a function`.

## Changes

1. **`src/engine/analyzer/common/local-result-buffer.ts`**:
   - Backs `findingsByStrategy` with `Object.create(null)` and verifies `Object.prototype.hasOwnProperty.call` + `Array.isArray`, while ignoring empty `strategyId` or non-object findings.
2. **`src/engine/analyzer/common/entrypoint/merge-coordinator.ts`**:
   - Validates `registerDedupFunction` inputs and guards nullish `buffer`, `globalResultManager`, non-array buckets, and nullish finding elements in `mergeBufferToGlobal`.
