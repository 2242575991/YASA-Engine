# Egg.js Taint Checker Multi-Sink Evaluation, QID Slicing & Windows Path Normalization

## Background

`EggTaintChecker` (`src/checker/taint/js/egg-taint-checker.ts`) performs taint tracking for Egg.js applications (`EggAnalyzer`).

Four defects affected rule accuracy and cross-platform stability:

1. **Corrupted `qid` slicing in `getObj(fclos)`**:
   - After rewriting `Egg.Application.service.*` to `this.ctx.service.*`, `getObj` sliced `qid.substring(prefix.length + 1)` whenever `sourcefile.startsWith(Config.maindirPrefix)` — without verifying that `qid` actually started with the file prefix, and using `prefix.length` (which still included the `.js` extension length) rather than the extensionless module path! This chopped leading characters off `this.ctx.service.*` QIDs.
   - `getObj` also threw `TypeError` when `fclos` was nullish (`fclos.sid`) and entered infinite recursion on 2+ node `_this` cycles.
2. **Multi-sink truncation in `checkSinkAtFunctionCall`**:
   - `rule = rule.length > 0 ? rule[0] : null` discarded `matchedRules[1..N]` whenever multiple `FuncCallTaintSink` rules targeted different argument positions or attributes of the same function call.
3. **Cross-platform custom entrypoint resolution & null guards in `prepareEntryPoints`**:
   - Windows backslash keys in `topScope.context.modules.members` (`<repo>\app\controller\file.js`) failed `mod.includes('app/controller/file.js')`, and nullish `checkerRuleConfigContent`, `entrypoint.filePath`, or `fieldT.ast` threw `TypeError`.
4. **Bare function mismatch guard in `checkByFieldMatch`**:
   - Guarded `callee.property?.name` and rejected non-matching bare function names when `lastIndexofCall < 0`.
