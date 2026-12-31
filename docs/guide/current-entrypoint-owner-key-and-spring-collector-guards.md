# `current-entrypoint` Owner-Key Cache & Spring Default Collector Guards

## Overview

This guide documents two entrypoint reliability fixes across `current-entrypoint.ts` and `spring-default-entrypoint.ts`:

1. **`current-entrypoint.ts` Delayed Property Cache Validation & `fdef.loc` Fallback**:
   - `EntryPoint` instances are frequently constructed via `new EntryPoint(type)` before `.filePath`, `.functionName`, `.funcLocStart`, and `.attribute` are assigned.
   - `getEntryPointOwnerKey` now validates field snapshots alongside `_ownerKeyCacheEp` reference identity so an early `undefined` lookup cannot poison subsequent lookups on the same `EntryPoint` object, falls back to `entryPointSymVal?.ast?.fdef?.loc`, and guards nullish `setCurrentEntryPoint` inputs.
2. **`spring-default-entrypoint.ts` Prefix & Annotation Boundary Guards**:
   - `stripMainDirPrefix` checks `indexOf(mainDirPrefix) !== -1` (including normalized `/` vs `\\` comparisons) instead of unconditionally slicing from `-1 + mainDirPrefix.length`.
   - `matchesSpringAnnotation` enforces annotation token boundaries so `@Path` and `@Tool` do not false-match `@JsonPath`, `@XPath`, `@PathVariable`, or `@Tooltip`, while safely handling non-string modifier objects and nullable `ast.node.id` / `param.id.loc.start` fields.
