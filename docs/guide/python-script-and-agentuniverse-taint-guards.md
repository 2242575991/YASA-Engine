# Python Script & AgentUniverse Taint Checker Guards

## Background

`ScriptTaintChecker` (`src/checker/taint/python/script-taint-checker.ts`) and `AgentUniverseTaintChecker` (`src/checker/taint/python/agentuniverse-taint-checker.ts`) had edge cases during cross-platform analysis and real `CallInfo` resolution:

1. **Windows drive-letter casing in `isSkillPythonScriptPath`**: Lowercase drive letters (`c:\repo\...` vs `C:\repo`) prevented `projectRoot` prefix stripping, causing false negatives or parent-directory `.skills/` false positives on Windows.
2. **Bare builtin/module QIDs in `ScriptTaintChecker`**: Source QID patterns required a leading dot (`/\.(input|raw_input)$/`, `/\.(open|io\.open|codecs\.open)$/`), missing top-level/unprefixed `input`, `open`, `io.open`, or `os.getenv` closures.
3. **Real YASA `CallInfo.callArgs` and `PrimitiveValue` metadata filtering in `AgentUniverseTaintChecker`**: `extractGetDataKey` aborted early whenever `node.arguments` contained a non-literal expression (e.g., `input_object.get_data(TRACE_ID_KEY)`), only read `callInfo.args` instead of `callInfo.callArgs.args` / `boundCall.params`, only accepted AST `Literal` nodes instead of evaluated `PrimitiveValue` strings, and ignored keyword arguments (`get_data(key='trace_id')`).
4. **Cyclic symbol graph blowup & nested helper scopes in `AgentUniverseTaintChecker`**: `containsAuTypeEvidence` branched 5 ways to depth 8 without a `visited` set ($O(5^8)$ worst-case traversal on cyclic symbol references), and `getEnclosingFunctionName` only checked 1 parent hop.

## Changes

- Normalized Windows drive-letter prefixes in `normalizePathForSkillCheck`, anchored `ScriptTaintChecker` source patterns on `(?:^|\.)`, and added nullish `info` / `analyzer.entryPoints` guards.
- Updated `extractGetDataKey` in `AgentUniverseTaintChecker` to resolve positional and `key=` arguments across AST literals, `callInfo.callArgs.args`, legacy `callInfo.args`, and `callInfo.boundCall.params` (supporting both AST `Literal` and evaluated `PrimitiveValue` strings).
- Added a `visited` set to `containsAuTypeEvidence`, bounded multi-hop parent traversal in `getEnclosingFunctionName`, and added null-safe `info` guards.
