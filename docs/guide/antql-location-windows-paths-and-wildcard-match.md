# AntQL Location Windows Paths & Wildcard Symbol Matching Fixes

## Background

1. **Windows drive-letter colon splitting in `location-util.ts`**: `qlLocationString.split(':')` split Windows paths (`C:\repo\app.js:14:2:18:20`) at the drive colon into 6 segments, corrupting `sourcefile` to `'C'` and shifting `startLine` to `NaN`.
2. **Blind `prefixPath` slicing & `endColumn === 0` underflow**: `sourceFile.substring(prefixPath.length)` sliced unrelated paths without checking prefix membership, leaked leading `/` separators when `prefixPath` lacked a trailing slash, and turned `endColumn === 0` into `-1`.
3. **Non-backtracking `**`wildcard matching in`symbol-util.ts`**: `matchPattern`greedily stopped at the first token matching the literal after`**`(failing on`com.foo.service.foo.UserController`against`com.**.foo.UserController`), and failed completely when `**`was followed by`\*` (`com.**.\*.UserController`) or another `\*\*`.

## Changes

- Parsed QL location strings from the trailing four `:line:col:line:col` fields, added cross-platform `stripPrefixPath` and separator/drive-case normalization in `compareLocation`, and clamped `endColumn <= 0` to `0`.
- Replaced the single-pass `**` loop in `symbol-util.ts` with a memoized segment matcher supporting backtracking, `**.*`, consecutive `**`, zero-segment `**`, and nullish input guards.
