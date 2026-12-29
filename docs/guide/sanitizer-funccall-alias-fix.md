# Function-call sanitizer group alias

`FuncCallSanitizer`, used by the official PHP example, now has the same engine behavior as `FunctionCallSanitizer`. The fix is confined to `src/checker/sanitizer/sanitizer-checker.ts`; the shared rule handler, checker registries and official example are unchanged.

中文：官方 PHP 示例使用 `FuncCallSanitizer`，而引擎此前只匹配 `FunctionCallSanitizer`。现在两种拼写统一为后者，并保持显式场景、函数名、参数数量和接收者类型约束。示例中的简写规则仅给返回值打标，避免把无关污点流视为已净化。

## Root cause and normalization

At base commit `eb812a9abfc8faf6fdb41627f3519aa7ce126201`, `BasicRuleHandler.getRules()` returns the grouped configuration. `SanitizerChecker.loadAndStoreAllSanitizersFromRule()` copies the group name into each entry's `sanitizerType`. Both function-call matcher branches then accept only the literal `FunctionCallSanitizer`, so the PHP example's 26 `FuncCallSanitizer` entries never match.

Normalization now runs before grouped or flat rules enter the sanitizer map, before direct matcher inputs are filtered, and before tag construction. Cached rules, cached matches and `SanitizerTag` instances therefore use the canonical type. Inputs are copied when normalization is necessary; the configuration objects are not rewritten.

An explicit `sanitizerScenario` takes precedence. Otherwise, the existing `from`/`to` inference is shared by both spellings: `to: "R"` selects return filtering, and `to: "P0"` (or another parameter position) selects parameter validation. Return routing retains its existing precedence when both occur. Argument selection still uses the configured `args`/selectors; this change does not reinterpret `target` as an argument selector. Ordinary rules without routing retain `SANITIZER.DEFAULT`.

The official PHP entries need one additional, conservative default. They contain `fsig`, an optional `calleeType`, and a per-entry category such as `PhpXSS` or `ALL`; they have no `from`, `to`, `target`, `args` or scenario. For this categorized, grouped compact form, the inferred scenario is `SANITIZER.FILTER_BY_FUNCTIONCALL`. Merely renaming its group would otherwise infer `SANITIZER.DEFAULT` and add a call-stack tag, which could annotate unrelated raw input when a sink explicitly references that sanitizer. Explicit routing, argument selections and scenarios retain their previous meaning. Both group spellings receive the same compact-form behavior.

Binary rules, precondition types and unknown/case-mismatched group names are not converted into function-call sanitizers. Precondition matching continues to bypass the sanitizer match cache.

## Before/after CLI evidence

The regression suite launches fresh Node processes running `src/main.ts`, the real `PhpAnalyzer` or `JavaScriptAnalyzer`, their registered checkers, and the normal SARIF writer. PHP's official configuration is read directly from `resource/example-rule-config/rule_config_php.json`. A controller fixture supplies a real PHP entry point; the parity fixtures use named functions so their source-to-sink traces have function call stacks.

The official PHP fixture exercises `htmlspecialchars`, `escapeshellarg`, `intval` and `basename`, corresponding raw inputs, a discarded sanitizer return, and `htmlspecialchars` feeding a command sink. The suite checks entry-point/source counters and exact sink lines, rather than accepting an empty scan.

| Scan                                                                                            | Base `eb812a9`                                                  | Fixed engine                                                                                    |
| ----------------------------------------------------------------------------------------------- | --------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| Untouched official PHP example                                                                  | 10 SARIF results; no observed return-value sanitizer tags       | Same 10 SARIF results; canonical return tags for all four sanitizer names                       |
| Copy of official PHP rules with explicit, category-appropriate sink `sanitizerIds`, alias group | 10 results; 0 tagged results                                    | 10 results; exactly lines 5, 6, 7 and 8 tagged                                                  |
| Same linked copy, canonical group                                                               | Compact defaults can annotate raw flows through call-stack tags | Same four correctly tagged results as the alias group; all raw/wrong-category controls untagged |
| PHP parity, explicit return routing, alias group                                                | 5 results, including the sanitized linked value                 | 4 control results                                                                               |
| PHP parity, canonical group                                                                     | 4 control results                                               | Same 4 control results                                                                          |
| JavaScript parity, explicit return routing, alias group                                         | 5 results, including the sanitized linked value                 | 4 control results                                                                               |
| JavaScript parity, canonical group                                                              | 4 control results                                               | Same 4 control results                                                                          |

The untouched example has **no sink `sanitizerIds`**. Consequently, its SARIF results still have empty `matchedSanitizerTags`; enabling a group alias does not implicitly link every sanitizer to every sink. A passive preload observer calls the original tag-insertion method and records tags already attached to values. It proves that the untouched example executes its sanitizers without changing matching or findings. The second scan uses an explicitly labeled generated configuration copy to verify SARIF annotations.

For the linked PHP copy, the relevant SARIF projection changes from:

```json
{ "line": 5, "sink": "printf", "matchedSanitizerTags": "" }
```

to a `matchedSanitizerTags` JSON string whose parsed contents include:

```json
[
  {
    "id": "htmlspecialchars",
    "sanitizerType": "FunctionCallSanitizer",
    "sanitizerScenario": "SANITIZER.FILTER_BY_FUNCTIONCALL",
    "beginLine": 5
  }
]
```

These are projections; the actual SARIF includes source locations, code flows and call-stack details. Lines 9, 10, 11, 12, 14 and 15 retain findings without sanitizer annotations. In particular, the discarded return on line 13 does not sanitize the raw command input on line 14, and XSS escaping does not satisfy the command sink's explicitly linked sanitizer list on line 15. PHP's default checker annotates matching sanitizers; the test taint checker suppresses explicitly linked sanitized findings. The tests verify each behavior separately.

## Reproduction

With repository dependencies installed, run the regression suite through Mocha's programmatic API:

```sh
node --require tsx/cjs -e "const Mocha = require('mocha'); const m = new Mocha({ timeout: 180000 }); m.addFile('test/rules-basic-handler/test-sanitizer-funccall-alias.ts'); m.run(f => require('log4js').shutdown(() => process.exit(f ? 1 : 0)));"
```

It prints a generated directory under the ignored `logs/pr68-validation-artifacts/run-*` tree. That directory contains the source fixtures, observer, clearly named derived configs, each CLI log, `scan_summary.json`, `report.sarif`, `observed-tags.json` and an aggregate `summary.json`. The repository's official PHP config is checked byte-for-byte after the scans.

To rerun the official scan without the observer, replace `RUN_DIR` with that printed directory:

```sh
node --require tsx/cjs src/main.ts RUN_DIR/official-source --analyzer PhpAnalyzer --language php --checkerIds taint_flow_php_input,sanitizer --ruleConfigFile resource/example-rule-config/rule_config_php.json --workerCount 1 --report logs/pr68-validation-artifacts/manual-official
```

Use `RUN_DIR/linked-php-alias.json` or `RUN_DIR/linked-php-canonical.json` as `--ruleConfigFile` to inspect the four SARIF annotations. Neither derived file replaces the official example.

For a controlled base comparison, save the following script as `logs/pr68-validation-artifacts/compare.cjs` in an isolated checkout containing the new tests, then execute `node logs/pr68-validation-artifacts/compare.cjs`. It replaces only the sanitizer implementation with its exact base bytes, runs the same regression suite, and restores the fixed bytes in `finally` before rerunning. No other checkout is changed.

```js
const fs = require('fs')
const { execFileSync, spawnSync } = require('child_process')
const file = 'src/checker/sanitizer/sanitizer-checker.ts'
const fixed = fs.readFileSync(file)
const runner = `const Mocha = require('mocha');
const m = new Mocha({ timeout: 180000 });
m.addFile('test/rules-basic-handler/test-sanitizer-funccall-alias.ts');
m.run(f => require('log4js').shutdown(() => process.exit(f ? 1 : 0)));`
const run = () => {
  const child = spawnSync(process.execPath, ['--require', 'tsx/cjs', '-e', runner], { stdio: 'inherit' })
  if (child.error) throw child.error
  return child.status ?? 1
}
try {
  fs.writeFileSync(file, execFileSync('git', ['show', `eb812a9abfc8faf6fdb41627f3519aa7ce126201:${file}`]))
  console.log('Base regression exit:', run())
} finally {
  fs.writeFileSync(file, fixed)
}
process.exitCode = run()
```

## Validation and limits

The new suite has 23 passing cases on the fix, including eight actual CLI scans. On the exact base implementation it has 10 passes and 13 expected failures. Both TypeScript checks pass:

```sh
npx tsc --noEmit
npx tsc -p tsconfig.change-impact.json --noEmit
npx prettier --check test/rules-basic-handler/test-sanitizer-funccall-alias.ts docs/guide/sanitizer-funccall-alias-fix.md
git diff --check
```

All existing `test/rules-basic-handler/*.ts` files and `test/callargs/test-callargs.ts` were also run programmatically in fresh processes against both base and fix. Each run has **230 passes and the same 16 failures**, with identical failing test titles and assertion/error messages. Fourteen failures involve unavailable Go UAST dependencies or Go analysis that returns no findings in this environment; two are pre-existing trace-boundary/bridge assertions. This is a baseline-equivalence result, not a claim that the entire upstream suite is green. Unavailable external benchmark fixtures and native parsers remain outside this change.

Seven supplementary JavaScript, Java, Go and Python unit suites likewise produce identical results on base and fix: **64 passes and five existing Java Map/stream/wrapper failures**. They cover Node.js CLI taint handling, arrow-function names, Java entry-point timeout and Map behavior, Go CLI/Gin sources, and Tornado prepared-body provenance. PHP is covered by the real CLI scans above.
