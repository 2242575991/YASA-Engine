# `finding-snapshot` & `findings-checkpoint` Null, `fdef`, and `BigInt` Guards

## Overview

This guide documents hardening fixes in `finding-snapshot.ts` and `findings-checkpoint.ts`:

1. **`snapshotFinding` (`src/engine/analyzer/common/finding-snapshot.ts`)**:
   - Guards nullish `finding` arguments as well as nullish elements inside `finding.trace` and `finding.callsites`.
   - Falls back to `f?.ast?.fdef?.loc` and `f?.ast?.fdef?._meta?.nodehash` when `f?.ast?.node` is unset on `FunctionValue` callstack closures.
2. **`findings-checkpoint.ts` (`src/engine/analyzer/common/findings-checkpoint.ts`)**:
   - Converts `bigint` metadata fields to strings in `toSafeValue` so ` BigInt` identifiers/counters are preserved cleanly in JSON checkpoints.
   - Guards nullish `resultManager?.getFindings?.()` outputs and non-array strategy buckets in `createFindingsCheckpointDocument`.
