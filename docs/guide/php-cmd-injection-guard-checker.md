# PHP command injection guard checker

`taint_flow_php_cmd_injection_guard` reports PHP input flowing into OS command
execution APIs (CWE-78). Select it explicitly; it is not included in any checker
pack. The checker registry entry follows `taint_flow_egg_input`.

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs ./src/main.ts \
  --sourcePath /path/to/php-project \
  --language php --analyzer PhpAnalyzer \
  --checkerIds taint_flow_php_cmd_injection_guard \
  --report ./report/php-command
```

The built-in sink list works without a rule file. To use the equivalent example
configuration, add:

```sh
--ruleConfigFile resource/example-rule-config/rule_config_php_cmd_injection_guard.json
```

Findings use the existing taint output strategy and include source/sink locations,
code flows, and `sinkInfo.sinkAttribute: ["CWE-78"]` in `report.sarif`. The common
SARIF writer currently identifies findings through their description and sink
metadata rather than a `ruleId` field. `scan_summary.json` contains scan metrics.

## Sources and sinks

The checker reuses PHP source collection: `_GET`, `_POST`, `_REQUEST`, `_COOKIE`,
`_SERVER`, `_FILES`, `readline`, supported framework request getters, and framework
entrypoint parameters. Custom source and entrypoint rules remain available.
`ONLY_CUSTOM` retains the existing PHP behavior of requiring explicit source and
entrypoint configuration. Otherwise, the checker adds PHP file entrypoints locally
alongside the default framework entrypoints, so ordinary scripts are analyzed.
Called PHP helpers retain the engine's interprocedural taint tracking.

| Sink                                                | Relevant arguments                              |
| --------------------------------------------------- | ----------------------------------------------- |
| `exec`, `shell_exec`, `system`, `passthru`, `popen` | Command at position 0                           |
| `proc_open`                                         | Command string or argv at position 0            |
| `pcntl_exec`                                        | Executable at position 0 and argv at position 1 |
| Symfony `Process::fromShellCommandline`             | Command at position 0                           |
| Symfony `new Process`                               | Legacy command string or argv at position 0     |

Built-in function matching is case insensitive and accepts a leading global
namespace separator. Symfony matching recognizes the fully qualified class and
explicit imports, including aliases. An unrelated class named `Process` does not
match. Output variables, descriptor specifications, working directories and
environment parameters are not command sinks for this checker.

## Contextual suppression

The guard helper examines parsed PHP UAST. It follows local value copies and
assignments, joins branch proofs conservatively, and requires validation to hold
on every path reaching a sink. It does not use generic sanitizer tags to establish
command safety.

### Escaped command arguments

```php
$ref = $_GET['ref'];
exec('git log ' . escapeshellarg($ref));
```

This is suppressed when the command begins with a known literal non-shell
executable and every dynamic fragment is an escaped argument or a validated token.
There must be whitespace separating the executable from dynamic arguments. Local
aliases of escaped values and complete command strings are supported. Static
quote, newline and shell-metacharacter contexts are rejected because they can
invalidate the argument-escaping proof.

These remain findings:

```php
exec(escapeshellarg($ref));                 // Input chooses the executable.
exec('git log ' . escapeshellcmd($ref));    // Argument injection remains possible.
exec('git log ' . addslashes($ref));
exec('git log ' . str_replace(';', '', $ref));
```

### Shell-free argv

```php
proc_open(['/usr/bin/git', 'status', $ref], [], $pipes);
pcntl_exec('/usr/bin/git', [$ref]);
new Symfony\Component\Process\Process(['git', 'status', $ref]);
```

These are suppressed when the executable is a literal (or a locally proven literal
copy), is a recognized non-shell binary, and tainted input is confined to argv
elements after the executable. `proc_open` array form assumes PHP 7.4 or later.
Dense numeric arrays and `array(...)` syntax are supported. Associative, sparse,
duplicate-key, unpacked, referenced and otherwise unresolved arrays fail closed.
Writes to an argv array invalidate its proof.

Shells such as `sh`, `/bin/sh`, `bash`, `cmd` and PowerShell are rejected, including
Windows executable suffixes and path-qualified names. The denylist also includes
common command launchers and language interpreters. In particular,
`proc_open(['sh', '-c', $ref], ...)` and tainted string-form commands remain
findings. `fromShellCommandline` never receives the argv suppression.

### Validation that dominates the sink

```php
if (!in_array($ref, ['status', 'diff'], true)) {
    return;
}
exec('git ' . $ref);

if (!ctype_digit($limit)) {
    exit;
}
exec('git log -n ' . $limit);

exec('git log -n ' . (int)$limit);
exec('git log -n ' . intval($limit));
```

Recognized validation includes:

- Strict `in_array` over a nonempty constant list of shell-safe alphanumeric,
  dot, underscore and hyphen tokens. Loose comparisons, dynamic lists and unsafe
  constant values are rejected.
- `(int)`, `(integer)` and `intval` conversions, and successful `ctype_digit`
  checks.
- Successful `preg_match('/^[a-zA-Z0-9._-]+$/', $value)` checks, including an
  explicit result comparison with `1`. The `/D` and `\A...\z` variants are
  recognized too. Because plain `$` can admit a final newline, that exact form is
  accepted only at the end of the command; a later command suffix requires an
  absolute-end anchor or argument escaping. Multiline, unanchored and wildcard
  patterns are rejected. Checking only for a regex error or only for zero is
  insufficient.

Validation may occur in the enclosing successful branch or in an earlier
rejection branch that terminates with `return`, `throw`, `exit` or `die`.
Conjunctions must establish all required facts; disjunctions cannot validate every
alternative. Assignments and unknown calls that can mutate arguments invalidate
affected proofs. A check after the sink, a nonterminating rejection, validation of
a different variable, or reassignment after validation does not suppress a finding.

## Integration and limits

Only the checker, its guard helper, example rules, registry entry, documentation
and tests are added or changed. Shared source tracking, analyzer logic, sanitizer
behavior and checker packs retain their existing implementations.

PHP file execution has no function stack. This checker describes the actual
compile-unit AST as a reporting scope so the common trace validator can retain
valid file-level findings. When PHP branch merging loses a direct taint tag, the
checker can recover a finding from recorded, engine-generated source values and
the local assignment dependencies. It does not invent a source. Those records are
cleared between entrypoints. No finding-count cap is introduced.

Guard proofs are intraprocedural and intentionally conservative. Unsupported
control flow, references and mutation can produce additional findings. Validation
inside arbitrary user-defined wrappers is not recognized. Dynamic callable/class
resolution, implicit Symfony aliases, uncalled non-framework library functions,
and taint flows the underlying PHP analyzer cannot model are outside this
checker's guarantees. Unqualified PHP built-in names are assumed to denote the
standard functions. Shell and interpreter classification is name based.

Suppression establishes the modeled command-construction property, not the safety
of every option accepted by the invoked program. Programs can give arguments
additional meanings; use application-specific allowlists and option boundaries
where appropriate. The array-form suppression likewise concerns shell bypass,
not arbitrary program behavior.

## Verification

The Mocha suite uses the real PHP UAST parser for guard tests and launches the
actual YASA CLI twice: once with built-in fallback rules and once with the example
rule file. It checks each fixture's SARIF presence or absence, CWE metadata,
locations and source/sink flows. It also verifies helper propagation, stale-proof
invalidation, the registry anchor, opt-in loading and a fixture with 120 distinct
sink locations. PHP fixture text is analyzed statically; no PHP command is run.

```sh
node ./node_modules/typescript/bin/tsc --noEmit
node ./node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
node ./node_modules/prettier/bin/prettier.cjs --check \
  src/checker/taint/php/php-cmd-injection-guard-checker.ts \
  src/checker/taint/php/php-cmd-injection-guards.ts \
  resource/checker/checker-config.json \
  resource/example-rule-config/rule_config_php_cmd_injection_guard.json \
  test/php/test-php-cmd-injection-guard-checker.ts \
  docs/guide/php-cmd-injection-guard-checker.md
node -r ./node_modules/tsx/dist/cjs/index.cjs -e "const Mocha = require('mocha'); const mocha = new Mocha({timeout:180000}); mocha.addFile('test/php/test-php-cmd-injection-guard-checker.ts'); mocha.run(failures => { process.exitCode = failures ? 1 : 0; });"
```

When testing in an isolated worktree with a temporary dependency junction, remove
that junction and the generated `report/` directory before staging the change.
