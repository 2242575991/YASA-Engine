# Java command injection guards (CWE-78)

Select the checker explicitly; it is absent from the default checker packs:

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs src/main.ts ./project \
  --language java --analyzer JavaAnalyzer \
  --checkerIds taint_flow_java_cmd_injection_guard \
  --report ./logs/java-command-report
```

`SpringAnalyzer` is also supported. Java main arguments and Spring HTTP parameters
use the existing Java entrypoint/source discovery. Custom source and entrypoint
rules use the existing `--ruleConfigFile` and `--entrypointMode` options.
The optional example configuration is
`resource/example-rule-config/rule_config_java_cmd_injection_guard.json`.
The same five sink definitions are available as a built-in fallback.

## Detection and suppression

The checker covers every `Runtime.exec` overload, `ProcessBuilder` constructors
(varargs, arrays, lists), `ProcessBuilder.command`, `CommandLine.parse`, and
`CommandLine.addArgument` with disabled or unknown quoting. Only the command
argument of `Runtime.exec` is examined; environment/directory arguments are outside
this command-injection rule. `ProcessBuilder.start` is not a second sink:
construction and command replacement are the reporting boundaries.

Tainted scalar `Runtime.exec`, Commons command parsing/unquoted arguments, and
shell executable vectors remain reportable even after input validation. Shell
names include Unix shells, Windows `cmd`, PowerShell, and `pwsh`, including paths
and Windows case variations. An executable chosen from input needs a finite
constant allowlist, constant map, switch, or locally declared enum proof.

A non-shell argument vector is suppressed when its executable is statically
bounded and every dynamic operand has a local proof:

- A constant `Set.of`/`Arrays.asList` membership check with rejection, or a positive
  branch containing the sink; explicit string equality and switch cases also work.
- A strict regex such as `^[0-9]+$` or
  `^[a-zA-Z0-9][a-zA-Z0-9._-]*$`, with a dominating rejection or positive branch.
- A passed result of `Integer.parseInt`, `Long.parseLong`, or `UUID.fromString`,
  including the supported `toString`/`String.valueOf` conversions.
- A constant `Map.of(...).getOrDefault` result, or `get` with constant fallback or
  missing-key rejection; a locally declared enum's `valueOf(...).name()` result.

The regex `^[a-zA-Z0-9._-]+$` still admits leading options. Use an explicit `--`
operand boundary or reject `arg.startsWith("-")` before passing it. A finite
allowlist explicitly authorizes its listed options. Completely untainted calls
produce no finding.

```java
if (!arg.matches("^[a-zA-Z0-9._-]+$")) return;
new ProcessBuilder("/usr/bin/git", "show", "--", arg); // suppressed
```

Proofs are local to the enclosing method and never remove engine taint tags.
Reassignments, array/list alias mutations, unknown calls receiving mutable
collections, caught rejections, loop-carried writes, late checks, discarded parsed
results, and non-terminating guards do not establish safety. Static final immutable
`Set.of`/`Map.of` fields can provide allowlists. Mutable fields cannot. Java type
evidence is required, so unrelated `exec`/`command`/`parse` methods are excluded.

This is a conservative command-injection checker, not a proof of a program's
overall safety. Arbitrary helper validators, external enum declarations, complex
regexes, reflective commands, unknown collection construction, and interprocedural
guard proofs are not inferred. Executable-specific dangerous operand semantics
and environment-variable injection need separate rules. Assembly can be reported
before a later validation or before a builder is started. Existing Java entrypoint
discovery can produce separate traces for the same sink under different entries.

## Validation

Tests parse real Java, exercise overload/guard/bypass matrices, run the real CLI
with `JavaAnalyzer` and `SpringAnalyzer` in fallback/configured modes, and check
SARIF 2.1.0 locations, CWE metadata, source/sink boundaries, and exact result parity.
Fixtures are analyzed as source; their Java commands are never executed.
Artifacts stay in gitignored `logs/pr35-validation-artifacts`.

Node 26 requires programmatic Mocha invocation:

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs -e "const Mocha = require('mocha'); const m = new Mocha({timeout:180000}); m.addFile('test/java/test-java-cmd-injection-guard-checker.ts'); m.run(n => { process.exitCode = n ? 1 : 0; });"
npx tsc --noEmit
npx tsc -p tsconfig.change-impact.json
git diff --check
```
