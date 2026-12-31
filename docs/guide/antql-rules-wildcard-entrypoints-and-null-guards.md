# AntQL Rules Wildcard Entrypoint Discovery, `fileBegin` Key Isolation, and Null Guards

## Background

1. **`fileBegin` entrypoint key collision in `src/checker/antql/util/entrypoint-util.ts`**: `getEntryPointUniqueKey` only inspected `entryPointSymVal.ast.node.loc` (missing `ast.fdef.loc`) and returned `''` for all non-`ENGIN_START_FUNCALL` entrypoints without `ast.node.loc`, causing multiple `fileBegin` entrypoints to overwrite one another under key `''`.
2. **Wildcard keyword discovery failure in `AntQLHasFunctionCall` & `AntQLHasProperty`**: `this.input.split('.')` used the last segment directly as a source-code search keyword, searching source text for literal `'*'` or `'**'` on wildcard queries such as `mysql.createConnection.*` and missing target files.
3. **Null crashes & map pollution across AntQL rule checkers**:
   - `mng.kit` crashed when `mng` was omitted; `this.input.includes('*')` crashed when `handleOutput()` ran before a valid `handleInput()`.
   - `AntQLHasFlow` crashed on `info?.callstack[...]` when `state.callstack` was absent and on `symbol.taint.clear()` when `symbol.taint` was undefined.
   - `AntqlGetSubClass` and `AntqlGetBaseClass` inserted `undefined` keys when dynamic/anonymous classes lacked resolved QIDs.

## Changes

- Updated `entrypoint-util.ts` to inspect `ast.fdef.loc` and generate distinct `${type}:${filePath}:${functionName}:${attribute}` fallback keys.
- Added `selectNonWildcardKeyword` in `AntQLHasFunctionCall` and `AntQLHasProperty` to search callgraphs/files using the rightmost concrete identifier token.
- Hardened all six AntQL rule checkers with null-safe `mng?.kit`, `args`, `input`, `callstack`, `taint`, and class QID guards.
