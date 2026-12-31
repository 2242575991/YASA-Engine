# Taint Trace Output Cross-Platform Path Matching & Tag Tolerance

## Background

`src/checker/taint/common-kit/taint-trace-output.ts` derives user-facing `callstack-only` (and `folded`) taint traces via `getOutputTrace`, filters temporary `__tmpN__` alias steps and duplicate `CALL:` steps, and strips redundant terminal `String.valueOf` steps via `normalizeTerminalStringValueOfTrace`.

In cross-platform Windows / hybrid WSL UAST scans (`uast4py`, `uast4go`, `JavaAnalyzer`, `PhpAnalyzer`):

1. **Raw `stepFile === scope.file` equality stripped valid intermediate trace steps**:
   - `finding.callstack` or `finding.entrypointLoc` frequently carries Windows backslashes (`<drive>:\repo\app\order.py`) or absolute paths, whereas intermediate `TraceItem` entries carry forward slashes (`<drive>:/repo/app/order.py`), lowercase drive letters, `file:///` prefixes, or relative paths (`app/order.py`). Raw `===` failed to match the scope file, collapsing intermediate `Var Pass:` / `CALL:` steps in `callstack-only` mode.
   - The same raw path comparison prevented `filterTemporaryAliasSteps`, `filterRedundantBuiltinCallSteps`, and `isTerminalStringValueOfVarPass` from matching adjacent steps on the same file and line when separator styles differed.
2. **Strict trailing-space tag checks (`'SOURCE: '`, `'SINK: '`, `'CALL: '`)**:
   - Custom checkers and bridged traces can emit trimmed tags (`'SOURCE:'`, `'SINK:'`, `'CALL:'`), whereas `getOutputTrace` and `normalizeTerminalStringValueOfTrace` required a trailing space.

## Fix Summary

- Added `normalizeTraceFilePath` and `isSameTraceFile` (normalizing `\` to `/`, stripping `file:///`, normalizing Windows drive-letter casing, and matching relative-to-absolute path suffixes).
- Added `isTrimmedTraceTag` so `'SOURCE:'`, `'SINK:'`, `'CALL:'`, and `'Var Pass:'` match reliably regardless of trailing whitespace.
- Added `fclos.ast.fdef.loc` fallback and `toFiniteLineNumber` / min-max line-span normalization in `isLineInScope`.
