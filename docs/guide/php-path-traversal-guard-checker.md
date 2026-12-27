# PHP path traversal guard checker

Select `taint_flow_php_path_traversal_guard` explicitly. It is outside all default
checker packs and reports CWE-22 using the existing PHP taint engine and SARIF
2.1.0 output.

```sh
node --require tsx/cjs src/main.ts ./php-project \
  --analyzer PhpAnalyzer \
  --checkerIds taint_flow_php_path_traversal_guard \
  --report ./report/php-path
```

Append `--ruleConfigFile
resource/example-rule-config/rule_config_php_path_traversal_guard.json` to use the
example configuration. Its sink selectors match the built-in fallback exactly.
An explicitly empty `FuncCallTaintSink` list disables these sinks. PHP sources
include superglobals, the default framework getters, and collected entrypoint
parameters; custom sources, entrypoints, and sanitizer IDs retain engine semantics.

The checker covers `file_get_contents`, `file_put_contents`, `fopen`, `readfile`,
`unlink`, `file`, both paths in `copy`, `rename`, and `move_uploaded_file`, the
`SplFileObject` constructor, and the destination of `ZipArchive::extractTo`.
Write contents and file modes are not path arguments. For locally identified
`ZipArchive` objects, untrusted input to `open()` also requires review when the
archive is extracted, even with a constant destination. This is a conservative
archive-content trust check, not a claim that every PHP runtime permits Zip Slip.

Suppression requires a proof at the sink on every incoming path:

- Constant or otherwise untainted paths do not produce taint findings.
- A canonical target may be used after strict failure checks on both the target
  and a fixed canonical base, plus `str_starts_with($real, $base .
DIRECTORY_SEPARATOR)` or `strpos($real, $base . '/') === 0`.
- A fixed directory plus an integer conversion is safe from path syntax injection.
- A fixed directory plus a filename is accepted after a strict constant allowlist,
  a constant-key `isset` allowlist, or a filename grammar that excludes separators
  and wrappers. Dot-permitting grammars additionally require rejection of `.` and
  `..`. A string-valued `switch` needs constant filename cases and a terminating
  default. `basename()` alone is insufficient.

Prefix checks without a separator, unchecked `realpath` failures, loose allowlists,
substring filtering, late checks, nonterminating rejection branches, and checking a
different value retain findings. Scalar assignment tracks value identity; writes,
reference aliases, unknown calls, loop reentry, and exception edges discard proofs
when the value may have changed. No AST-site or finding-count limit is imposed.

Safety proofs are intraprocedural and intentionally recognize a small PCRE grammar;
unrecognized validation stays reportable. The checker does not prove filesystem
ownership, symlink stability, race freedom, archive entry validation, or permissions.
Review these separately, especially for creation and extraction operations. A local
AST witness supplements branches skipped by the shared interpreter, but reporting
still requires an actual engine-verified PHP taint source.

Run the regression suite with programmatic Mocha on Node 26:

```sh
node --require tsx/cjs -e "const m = new (require('mocha'))({timeout:300000}); m.addFile('test/php/test-php-path-traversal-guard-checker.ts'); m.run(n => { process.exitCode = n ? 1 : 0 })"
```

The suite parses PHP with the real parser and runs the `PhpAnalyzer` CLI in separate
processes for fallback and example rules. It checks guard placement, path selectors,
archive provenance, more than 100 findings, source-to-sink flows, and semantic SARIF
parity. CLI fixtures, reports, and logs stay in the ignored directory
`logs/pr42-validation-artifacts` and are never executed as PHP.
