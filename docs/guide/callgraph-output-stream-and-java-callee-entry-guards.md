# Callgraph Output Stream & Java Callee-Entry Guards

## Background

1. **Stream crash & circular serialization hazards in `CallgraphOutputStrategy`**:
   - `writeCgContentToStream` opened `fs.createWriteStream(cgFilePath)` without ensuring `path.dirname(cgFilePath)` existed, causing an unhandled `ENOENT` stream error when `config.reportDir` had not yet been created.
   - `Object.keys(cgContent.nodes)` / `Object.keys(cgContent.edges)` threw `TypeError` when either field was omitted and silently dropped entries when passed a `Map`.
   - Non-`parent` circular references inside graph node/edge metadata threw `TypeError: Converting circular structure to JSON` mid-stream without closing the file descriptor, and empty `outputFilePath` arguments were not defaulted to `this.outputFilePath`.
2. **`ast.fdef` omission & `NaN`/non-positive line acceptance in `src/checker/taint/java/callee-entry.ts`**:
   - `getCalleeEntry` only inspected `candidate.ast?.node`, dropping Java callstack frames whose closure stored the `FunctionDefinition` on `candidate.ast?.fdef`.
   - `validLocation` checked `typeof line !== 'number'`, which accepted `NaN` and `<= 0` synthetic line numbers on `node.id.loc` instead of falling back to `node.body.loc` / `node.loc`.

## Changes

- Hardened `CallgraphOutputStrategy` with automatic parent directory creation, `Map`/record normalization, default `callgraph.json` filename fallback, ancestor-stack cycle-safe JSON serialization, and `try ... finally` stream closure.
- Updated `getCalleeEntry` in `callee-entry.ts` to support `candidate.ast?.node ?? candidate.ast?.fdef` and reject `NaN` / `<= 0` line numbers and negative columns in `validLocation`.
