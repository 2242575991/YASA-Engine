# PHP file inclusion checker (CWE-98)

Enable `taint_flow_php_file_inclusion` directly or select the opt-in pack
`taint-flow-php-file-inclusion`. The default PHP packs remain unchanged.

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs src/main.ts ./php-project \
  --language php --checkerPackIds taint-flow-php-file-inclusion \
  --report ./report/php-inclusion
```

The checker covers `include`, `include_once`, `require`, and `require_once`.
All four have built-in argument-zero sink rules. The optional
`resource/example-rule-config/rule_config_php_file_inclusion.json` provides
equivalent explicit rules for `--ruleConfigFile`. An explicitly configured empty
`FuncCallTaintSink` array disables these sinks. Sources reuse the existing PHP
superglobal, request-getter, and entrypoint-parameter models. `ONLY_CUSTOM`
uses configured sources and entrypoints without adding default ones.

## Parser representation and integration

A real parse with `@ant-yasa/uast-parser-php` 0.2.16 gives all four constructs
the type `ImportExpression`, including parenthesized syntax:

```text
ImportExpression
  _meta.require: false | true
  _meta.once: false | true
  from: Literal
    _meta.dynamicFrom: <dynamic path expression>
```

Static paths remain in `from.value`. Concatenation is a `BinaryExpression` with
operator `+`; PHP arrays are `ObjectExpression` nodes; `match` is a synthetic
`CallExpression` with a tuple of arms. Parser-probe tests assert the real import
metadata for all four forms. A call-shaped inclusion is also recognized.

The checker reads import metadata through the existing node hook and evaluates
dynamic paths with the PHP analyzer. It reuses PHP source tagging, taint
propagation, configured sanitizer matching, finding deduplication, and SARIF
output. It describes a top-level PHP file as an executable scope for source-to-sink
traces. The original import AST and shared parser/analyzer code are unchanged.

The checker also follows local branch values to identify source expressions on
paths the shared PHP interpreter does not visit. At entrypoint completion it
checks those expressions against the engine's source rules before reporting an
otherwise missed sink. Existing runtime findings retain their richer traces;
the supplemental pass does not run for sinks with configured sanitizer IDs.
PHP files and standalone functions are collected without a finding-count cap.

## Recognized safety proofs

Safety facts belong to a particular value at a particular point in control flow.
They are not global sanitizer labels.

| Pattern                      | Required evidence                                                                                                                                                                                                                    |
| ---------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Constant map or array lookup | Every selectable value is a static path; the map has not been mutated or replaced.                                                                                                                                                   |
| Strict allowlist             | `in_array($p, ['home', 'about'], true)` dominates the inclusion through a positive branch or a rejecting branch that always returns, exits, dies, or throws. A constant list variable also works.                                    |
| `switch` or `match` dispatch | Every path reaching the inclusion selects static paths. Switch fall-through and the unmatched path are included; a rejecting default may terminate.                                                                                  |
| Canonical root confinement   | The included value is the checked `realpath` result, and `str_starts_with` or strictly compared `strpos(...) === 0` proves a prefix of `realpath(<static base>) . DIRECTORY_SEPARATOR`.                                              |
| `basename` path construction | A fixed directory precedes the basename result, and a fixed filename extension follows it. No remaining raw input can alter the path.                                                                                                |
| Restricted filename token    | A terminating rejection or positive branch establishes `preg_match('/^[a-zA-Z0-9_-]+$/', $p)` and the included path has a fixed directory prefix. The equivalent class ordering, supported delimiters, `D`, and `\z` are recognized. |

For example, this inclusion has the required fixed directory and extension:

```php
include __DIR__ . '/views/' . basename($page) . '.php';
```

Canonical confinement requires a directory boundary and the checked canonical value:

```php
$base = __DIR__ . '/views';
$real = realpath($base . '/' . $page);
if ($real === false || !str_starts_with($real, realpath($base) . DIRECTORY_SEPARATOR)) {
    return;
}
include $real;
```

## Patterns that retain findings

Substring replacement, a directory prefix alone, and an unanchored basename do
not establish confinement. Loose allowlist membership, permissive or unanchored
regexes, nonterminating rejection, sibling-branch validation, late checks,
reassignment, and a checked value different from the included value also retain
risk. A raw input component can still choose a PHP stream wrapper; no literal
wrapper payload is required for a finding.

Strict zero comparison is required for `strpos`, since `false` must not count as
position zero. A `preg_match` error check alone does not establish a match.
Switch `break` does not count as terminating rejection. Side effects inside a
condition prevent a safety proof for that condition.

## Scope and limits

Guard proofs are intraprocedural. Unknown calls, by-reference aliases, other PHP
inclusions, loops, and exception edges conservatively invalidate safety facts.
Custom validators, nonliteral regex languages, complex aliases, and guards in
helper functions may therefore produce findings. The checker does not model
filesystem permissions, symlink changes, or races between validation and use.
The shared analyzer supplies interprocedural taint behavior and framework source
models. Its existing parsing and reachability limitations still apply.

Parser 0.2.16 rejects `throw` expressions inside a `match` arm through a UAST
schema validation error. Static-arm matches, matches without a default,
ordinary `throw` statements, and rejecting switch defaults are covered without
changing that parser dependency. Unsupported files remain subject to the
engine's existing parse diagnostics.

## Validation

```sh
node ./node_modules/typescript/bin/tsc --noEmit
node ./node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
node -r ./node_modules/tsx/dist/cjs/index.cjs -e "const Mocha = require('mocha'); const mocha = new Mocha({timeout:120000}); mocha.addFile('test/php/test-php-file-inclusion-checker.ts'); mocha.run(failures => { process.exitCode = failures ? 1 : 0; });"
```

The suite parses real PHP, checks positive and negative safety proofs, runs the
full checker through the engine, inspects SARIF evidence, tests rule-file and
entrypoint modes, and verifies 36 distinct inclusion findings. Fixtures are
statically analyzed and never executed as PHP. Temporary fixtures and reports
are created under the worktree's `report/` directory.
