# Go & Node.js CLI Taint Checker Cycle, Flag, and Path Guards

## Background

1. **Cyclic `fclos.object` recursion in `NodejsCliTaintChecker`**: `hasModuleEvidence` recursively traversed `evidence.object` without tracking visited objects, risking `RangeError: Maximum call stack size exceeded` on self-referential receiver closures.
2. **Windows drive-letter casing in `packageJsonHasFileEvidence`**: Mixed drive-letter casing (`c:\...` vs `C:\...`) between `Config.maindirPrefix` and AST `loc.sourcefile` could cause `cliEvidenceSourcefiles` lookups and `package.json` `bin`/`scripts` path comparisons to miss valid Node.js CLI entrypoints.
3. **Incomplete Cobra/pflag & stdlib `flag` sources in `GoCliTaintChecker`**: Only four getters (`GetString`, `GetBool`, `GetInt`, `GetStringSlice`) and four `*Var` bindings were recognized, missing common Cobra/pflag APIs (`GetStringArray`, `GetStringToString`, `GetInt64`, `GetUint`, `GetFloat64`, `GetDuration`, `StringArrayVar*`, `StringToStringVar*`, etc.) as well as Go standard library `flag.Arg` and `flag.Args`.
4. **Nullish trigger info guards**: Missing `info`, `analyzer.entryPoints`, or `analyzer.processInstruction` checks could throw `TypeError` on synthetic or partial invocations.

## Changes

- Added a `visited` cycle guard to `NodejsCliTaintChecker.hasModuleEvidence`, normalized Windows drive-letter casing in `normalizePathForCompare` / `packageJsonHasFileEvidence`, and added nullish guards across lifecycle triggers.
- Expanded `GoCliTaintChecker` to cover typed Cobra/pflag getters and `*Var`/`*VarP` bindings plus Go stdlib `flag.Arg` / `flag.Args`, and added defensive null guards.
