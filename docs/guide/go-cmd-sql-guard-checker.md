# Go command and SQL injection guards

Enable this opt-in checker directly:

```sh
node --require tsx/cjs src/main.ts --sourcePath ./my-go-project --language golang --checkerIds taint_flow_go_cmd_sql_guard --report ./report
```

It is registered immediately after `callchain_java` in `checker-config.json` and
does not join a default checker pack. Builtin sinks work without a rule file.
The equivalent example is
`resource/example-rule-config/rule_config_go_cmd_sql_guard.json`; select it with
`--ruleConfigFile` when adding custom sources or entrypoints. Default sources
include `os.Args` and the existing net/http request/URL source models. The existing
Go main/callgraph entrypoint collector and `GO_INPUT` propagation are reused.
`ONLY_CUSTOM` disables builtin sources and retains configured sources.

## Sinks and argument positions

| Family            | Methods                                                | Sensitive arguments                               |
| ----------------- | ------------------------------------------------------ | ------------------------------------------------- |
| `os/exec`         | `Command`, `CommandContext`                            | Executable and arguments, excluding the context   |
| `syscall`         | `Exec`, `ForkExec`                                     | Executable and process arguments/attributes       |
| `database/sql.DB` | `Query`, `QueryRow`, `Exec`, and their `Context` forms | Query string at index 0, or index 1 for `Context` |
| `database/sql.Tx` | `Query`, `QueryRow`, `Exec`                            | Query string at index 0                           |
| GORM              | `Raw`, `Exec`, `Where`                                 | SQL expression at index 0                         |

Receiver type matching uses the existing Go sink matcher. Package aliases are
also recognized from UAST imports. Findings retain `CWE-78` or `CWE-89` in
`sinkInfo.sinkAttribute`, with normal source-to-sink traces and SARIF 2.1.0 output.

## Accepted proofs

Command arguments require a fixed non-shell executable, or an executable selected
from a finite constant allowlist excluding shells. Every tainted argument must
independently pass one of these checks before the sink:

- Literal equality allowlists, including a rejecting `if` or constant `switch`
  with a returning default.
- A local constant `map[string]bool` and a terminating rejection of either false
  lookup results or failed comma-ok membership. Map aliases and mutations discard
  this proof.
- A checked `regexp.MustCompile(...).MatchString(arg)` result with a restricted,
  fully anchored alphabet, such as `^[0-9]+$` or `^[A-Za-z0-9_]+$`. A bare match
  call has no sanitizing effect.
- The converted result of `strconv.Atoi`, `strconv.ParseInt`, or
  `strconv.ParseUint`, including decimal `Itoa`/`FormatInt`/`FormatUint` formatting.
  Parsing a string never validates the original string.

Shell execution (`sh`, `bash`, `cmd`, `powershell`, `pwsh`, and related shells,
including path and `.exe` forms) always reports tainted input, even with a guard.
An unguarded flag or argument still reports for a literal executable. A `--`
marker alone is insufficient.

SQL inspects only the SQL string position. Constant query strings with bound
arguments, including `?`, `$1`, and `@p1`, are safe. Dynamic identifiers or order
clauses require finite constant choices; numeric regexes do not prove SQL safety.
Concatenation and `fmt.Sprintf` preserve a proof only when every variable component
is validated. Unvalidated concatenation, `%s` formatting, and `strings.Builder`
queries report. Quote removal with `strings.Replace`/`ReplaceAll` does not suppress
findings.

## Scope and verification

Proofs follow UAST execution order within the nearest function. They are joined
across surviving branches and discarded after reassignment, stale predicates,
optional/non-terminating rejection, loop boundaries, or unknown calls that might
mutate captured state. Nested functions and shadowed bindings cannot lend proofs
to an outer sink. Unsupported UAST, mutable aliases, global map validation, and
broader regex grammars remain conservative and may report safe code. No Go code,
SQL, shell command, or supplied regex is executed by the guard evaluator.

The test suite uses real checker instances, `CheckerManager`, symbolic taint,
source hooks, and the existing SARIF serializer with synthetic Go UAST. It runs
without a Go parser, including on Windows Node 26. To run Mocha programmatically,
save this JavaScript in an ignored `.cjs` file under `logs/` and run it from the
repository root with Node:

```js
require('tsx/cjs')
const Mocha = require('mocha')
const mocha = new Mocha({ reporter: 'dot', timeout: 20000 })
mocha.addFile('test/go/test-go-cmd-sql-guard-checker.ts')
mocha.run((failures) => {
  process.exitCode = failures ? 1 : 0
})
```

Also run `tsc --noEmit`, `tsc -p tsconfig.change-impact.json`, Prettier on the six
changed files, and `git diff --check`. A live Go CLI scan additionally requires
the platform's `uast4go` binary under `deps/uast4go/` or `--uastSDKPath`; a WSL
parser must be run with a Linux-compatible runner. Parser availability is separate
from the parser-independent checker tests.
