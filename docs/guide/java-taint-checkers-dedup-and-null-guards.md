# `JavaTaintChecker` and `JavaDefaultTaintChecker` Deduplication and Package Normalization Guards

## Overview

This change hardens `src/checker/taint/java/java-taint-checker.ts` and `src/checker/taint/java/java-default-taint-checker.ts`:

1. **Idempotent `prepareEntryPoints` & `TaintSource` Deduplication**:
   - Resets `this.entryPoints = []` at the start of `prepareEntryPoints` and deduplicates merged `TaintSource` and self-collected `EntryPoint` symbols so repeated invocations do not accumulate duplicate entrypoints or taint source rules.
2. **Custom `packageName` Normalization**:
   - Normalizes slash-delimited (`com/example/OrderController`), backslash-delimited (`com\example\OrderController`), and leading/trailing dot (`..com.example.OrderController.`) `packageName` values before `Loader.getPackageNameProperties(...)` lookup, and skips empty `functionName` entries safely.
3. **Nullish Context & Rule Config Safety**:
   - Guards `this.checkerRuleConfigContent`, `topScope?.context?.packages`, `analyzer`, and collector outputs so partial or headless analyzer contexts never throw `TypeError`.
