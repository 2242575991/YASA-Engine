# JavaScript/TypeScript command injection guard checker

`taint_flow_js_cmd_injection_guard` reports `JS_INPUT` flows into process execution
APIs with the sink attribute `CWE-78`. Enable it explicitly:

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs src/main.ts /path/to/project \
  --language javascript --analyzer JavaScriptAnalyzer \
  --checkerPackIds taint-flow-js-cmd-injection-guard \
  --ruleConfigFile resource/example-rule-config/rule_config_js_cmd_injection_guard.json
```

The pack contains this checker, `callgraph`, and `sanitizer`. Existing JavaScript
packs are unchanged. Without checker-specific rules, built-in sinks and HTTP,
environment, and CLI sources provide the same coverage as the example rules.
An explicitly configured `sources: {}` disables the built-in sources. Existing
source, custom entrypoint, taint propagation, trace construction, and finding
deduplication infrastructure is reused. Other analyzers are ignored.

## Covered sinks

Both qualified `child_process.*` and bare calls are covered for `exec`, `execSync`,
`spawn`, `spawnSync`, `execFile`, and `execFileSync`. Additional signatures are
`execa`, `execaCommand`, `execaSync`, and `shelljs.exec`. Resolved qualified function
identities also recognize import aliases. Unrelated object methods named `exec`
are ignored unless their resolved identity matches a configured sink. Command
string APIs inspect argument zero; process/argv APIs inspect arguments zero and
one. Findings retain source-to-sink traces and the CWE-78 attribute.

## Shell-free argv suppression

The checker suppresses taint confined to argument one of `spawn`, `spawnSync`,
`execFile`, or `execFileSync` only when all of these conditions hold:

- Argument zero is a literal from the fixed binary allowlist: `git`, `convert`,
  `identify`, `ls`, `pwd`, `date`, `whoami`, `stat`, or `wc`.
- Argument one is an actual array literal, identified using the parser's array
  metadata. Plain objects, array variables, and spread arguments have no proof.
- Options are omitted or a literal object whose `shell` is absent or exactly
  boolean `false`. Unknown options, spreads, computed keys, duplicate shell keys,
  getters, and `__proto__` properties prevent suppression.

For example, `execFile('git', ['status', userArg])` and
`spawn('convert', [userArg], { shell: false })` meet the policy. Shell interpreters
(`sh`, `bash`, `cmd.exe`, `powershell`, `/bin/sh`, etc.), dynamic executables,
non-allowlisted paths, `shell: true`, and command concatenation remain reportable.
`execa` variants do not receive the argv suppression.

This policy addresses shell command injection. Binary-specific option injection,
trusted executable lookup, and the semantics of individual utility flags require
separate review.

## Validation guards

A validation guard must dominate the sink in the same function and terminate the
rejected path with `return` or `throw`. Both negative early rejection and an
`if/else` with a terminating rejection branch are recognized:

```js
const ALLOWED_CMDS = ['date', 'whoami']
if (!ALLOWED_CMDS.includes(cmd)) throw new Error('invalid command')
exec(cmd)
```

`new Set(['date', 'whoami']).has(cmd)` works as well. Named arrays/Sets must resolve
to a preceding literal declaration, contain only fixed nonempty safe tokens, and
have no detected writes or escapes anywhere in their scope. A name such as
`ALLOWED_CMDS` alone supplies no evidence of safety.

Inline regex `.test(cmd)` guards accept anchored, nonempty safe character classes,
including `/^[a-zA-Z0-9._-]+$/`. Only ASCII alphanumerics, `.`, `_`, `-`, `\w`, and
the `a-z`, `A-Z`, `0-9` ranges are accepted; flags are absent or `i`. Regex source
spelling is inspected because UAST discards regex flags. JavaScript `$` may match
before a final line terminator: this requested regex heuristic is not a complete
input validation guarantee.

Every dynamic component in a concatenation or array needs a valid guard. Checks
after the call, checks on another variable, logging without termination,
`cmd.includes('..')`, substring replacement, broad/unanchored/multiline regexes,
and reassignment after checking do not suppress findings. Calls between a guard
and sink invalidate the proof because they can mutate captured variables. Guards
do not cross function boundaries or loops. Unsupported control flow and missing
source spelling conservatively retain findings. Suppression never clears or
changes shared taint state.

## Validation

```sh
node ./node_modules/typescript/bin/tsc --noEmit
node ./node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
node -r ./node_modules/tsx/dist/cjs/index.cjs -e "const Mocha = require('mocha'); const m = new Mocha({timeout: 60000}); m.addFile('test/javascript/test-js-cmd-injection-guard-checker.ts'); m.run(f => { process.exitCode = f ? 1 : 0; });"
```

Tests parse JavaScript/TypeScript fixtures and inspect real taint findings; fixture
process calls are analyzed and never executed as operating-system commands.
