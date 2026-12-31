# Callchain Checker & Output Strategy Null Guards, Cross-Platform Paths & Cross-Entrypoint Dedup

## Background

`CallchainChecker` (`src/checker/callchain/callchain-checker.ts`) and `CallchainOutputStrategy` (`src/checker/common/output/callchain-output-strategy.ts`) build and deduplicate sink-reachability callchain reports across all five language analyzers.

Three classes of defects existed:

1. **Null-dereference & cyclic `.parent` crashes in `CallchainChecker`**:
   - `buildCallstackInfo` evaluated `sinkFclos.name` and `sinkFclos.qid` without optional chaining even after checking `else if (sinkFclos)`, throwing `TypeError` whenever `sinkFclos` was nullish.
   - `buildCallstackInfo` and `buildSinkCallSiteInfo` walked `srcNode = srcNode.parent` without a `visited` cycle guard.
   - `buildCallsitesInfo` evaluated `site.loc.start.line` and `sinkNode.loc.start.line` without optional chaining, and dropped lowercase `site.nodehash` metadata.
2. **Windows backslash & drive-case mismatch in `toRelativePath`**:
   - `sourcefile.startsWith(Config.maindirPrefix)` failed when `sourcefile` and `Config.maindirPrefix` / `Config.maindir` differed in Windows `\` vs POSIX `/` separators or drive-letter casing.
3. **Missing `dedupIndex` & `sinkAttribute` discrimination in `CallchainOutputStrategy.isNewFinding`**:
   - `resultManager?.findings[...]` threw `TypeError` when `findings` was undefined, ignored `resultManager?.dedupIndex?.callchain` after cross-entrypoint snapshotting, and collapsed distinct `sinkAttribute` rules matching the same `sinkRule` at the same callsite.

## Fix Summary

- Added optional chaining, cycle-safe `.parent` traversal, lowercase `nodehash` fallback, and cross-platform `toRelativePath` fallback in `CallchainChecker`.
- Updated `CallchainOutputStrategy.isNewFinding` to consult both `dedupIndex` and `findings` safely and compare `sinkAttribute` sets via `isSameSinkAttribute`.
