# `clone-util`, `entrypoint-metrics`, and `diagnostics-log-util` Cross-Platform & Safety Guards

## Overview

This change fixes Windows path parsing and runtime `TypeError`/`RangeError` bugs across `src/util/clone-util.ts`, `src/util/entrypoint-metrics.ts`, and `src/util/diagnostics-log-util.ts`:

1. **`src/util/clone-util.ts`**:
   - Splits `sourcefile` on `/[\\/]/` when constructing `<instance_..._endtag>` signatures so Windows full paths are not embedded into instance QIDs/SIDs.
   - Guards `typeof newVal.calculateAndRegisterUUID === 'function'` in `lodashCloneWithTag` (matching `buildNewCopiedWithTag`) and safely optional-chains `analyzer?.symbolTable?.get` during recursive `_field` cloning.
2. **`src/util/entrypoint-metrics.ts`**:
   - Fixes `summarizeEntryPointFile` path-splitting regex to `/[\\/]/` (replacing `/[\/]/`, which only matched forward slashes).
   - Prevents `describeEntryPointForLog` from truncating extensionless file paths inside dotted parent directories (e.g. `/workspace/.cache/bin/worker`), and falls back to `ast.fdef.loc` in `buildEntryPointKey`.
3. **`src/util/diagnostics-log-util.ts`**:
   - Preserves dotted directory names (e.g. `my.service.v2`) in `getProjectName` when `projectPath` is a directory or ends with a path separator, and guards invalid/NaN timestamps against `RangeError: Invalid time value` in `toISOString()`.
