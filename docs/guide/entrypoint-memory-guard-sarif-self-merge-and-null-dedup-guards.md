# Entrypoint Memory Guard SARIF Self-Merge & Nullish `IResultManager` Guards

## Summary

1. **Prevent SARIF Accumulator Self-Duplication (`mergeSarifResults`)**:
   - Clones `runs[0].results` when initializing `accumulator[strategyId]` so future appends never mutate a strategy's shared SARIF template, and skips self-append if `existing === newResults` or `existing.runs[0].results === newResults.runs[0].results`.
2. **Nullish `IResultManager` Field & Fallback Guards (`flushFindingsToReport`)**:
   - Safely handles nullish `getFindings()` outputs, initializes missing `dedupIndex` and `sarifResultsAccumulator` objects, and falls back to `clearFindings()` when custom `IResultManager` implementations do not define `clearFindingsKeepDedup()`.
