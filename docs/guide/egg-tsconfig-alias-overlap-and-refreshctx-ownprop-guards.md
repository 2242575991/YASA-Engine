# Egg `TypeScriptAliasResolver` Overlap & `refreshCtx` Own-Property Guards

## Overview

This guide documents two bugfixes in `tsconfig-alias-resolver.ts` and `egg-common.ts`:

1. **Overlapping Prefix/Suffix Wildcard Prevention & POSIX Key Fallback (`tsconfig-alias-resolver.ts`)**:
   - `matchPattern` now verifies `specifier.length >= prefix.length + suffix.length` before slicing so patterns like `@app/*/_index` (`prefix = '@app/'`, `suffix = '/_index'`) cannot false-match shorter overlapping specifiers such as `@app/_index`.
   - `resolveScannedModulePath` also probes forward-slash normalized candidate paths (`candidate.replace(/\\/g, '/')`) when the scanned `modules` index uses POSIX path keys on Windows.
2. **Prototype-Safe Context Reset (`egg-common.ts`)**:
   - `refreshCtx` guards `typeof obj === 'object'` and checks `Object.prototype.hasOwnProperty.call(obj, key)` before deleting transient per-request properties.
