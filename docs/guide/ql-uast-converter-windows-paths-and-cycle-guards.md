# QL-UAST Converter Windows Paths, Cycle, and FlowConfig Guards

## Background

`src/checker/common/ql-uast-convert/converter.ts` had several crash and cross-platform bugs:

1. **Windows drive-letter colon splitting**: `convertToSourceLocation` and `introduceFlowConfig` used `location.split(':')`, rejecting 6-part Windows location strings (`C:\repo\app.py:12:4:12:18`) or truncating `sourcefile` to `'C'`.
2. **`TypeError` crashes on unmatched / uninitialized nodes**: `findClosestNode` dereferenced `loc.start` when `loc` was `null`, and wrote `closestNode._meta.isSource = true` even when `closestNode` was `null` or lacked a `_meta` object.
3. **Infinite recursion on cyclic ASTs**: `buildPath` and `traverseAndCollectNodes` did not track visited nodes across `.parent` or child references.
4. **Array `FlowConfig.sourcefiles` bug & premature loop exit in `calcEntryPointAndRun`**: `for (const sourcefile in options.FlowConfig.sourcefiles)` iterated array indices (`'0'`, `'1'`) instead of filenames when `sourcefiles` was passed as an array, and `if (_.isEmpty(entryPoints)) return` aborted scanning all remaining files on the first file without function closures.

## Changes

- Parsed location strings from the trailing four `:line:col:line:col` fields and added separator/drive-letter normalized `pathEndsWith` matching.
- Added null guards and `_meta` initialization in `findClosestNode` / `convertToUAST`, plus `visited` cycle guards in `buildPath` and `traverseAndCollectNodes`.
- Updated `calcEntryPointAndRun` to support both array and map `FlowConfig.sourcefiles`, continue across files lacking closures, and handle `ast.node` / `ast.fdef` function definitions.
