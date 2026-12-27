# Python path traversal and archive guard checker

Select the opt-in `taint_flow_python_path_traversal_guard` checker explicitly:

```sh
node --require tsx/cjs src/main.ts scan /path/to/python/project \
  --analyzer PythonAnalyzer \
  --checkerIds taint_flow_python_path_traversal_guard \
  --uastSDKPath /path/to/deps \
  --report logs/python-path-traversal
```

The SDK directory contains `uast4py/uast4py`. The built-in rules work without a
rule file. To use the identical example rules, append:

```sh
--ruleConfigFile resource/example-rule-config/rule_config_python_path_traversal_guard.json
```

The checker does not belong to a default checker pack. Its registry entry follows
`taint_flow_python_input_inner`. No shared taint engine or global sanitizer rules
are changed.

## Coverage

All findings use CWE-22 and the existing taint-flow SARIF 2.1.0 serializer, with
source and sink locations and the containing function. There is no finding cap.

| APIs                                                                                    | Inspected paths                                                                                 |
| --------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------- |
| `open`, `io.open`                                                                       | File argument, including keyword arguments                                                      |
| `pathlib.Path.open`, `read_text`, `read_bytes`, `write_text`, `write_bytes`             | Path receiver; file contents and modes alone do not trigger a finding                           |
| `os.remove`, `os.unlink`, `shutil.rmtree`                                               | Path argument                                                                                   |
| `shutil.copy`, `shutil.copy2`, `shutil.move`                                            | Both source and destination, including `src`/`dst` keywords                                     |
| `flask.send_file`, `starlette.responses.FileResponse`, `fastapi.responses.FileResponse` | Served file path                                                                                |
| `tarfile.TarFile.extractall`, `extract`, `zipfile.ZipFile.extractall`, `extract`        | Archive members and extraction destination                                                      |
| `flask.send_from_directory`                                                             | Directory argument; a constant directory safely confines the requested filename through the API |

Imported module/function aliases and assignments are resolved. Archive instances
are tracked from `tarfile.open`, `tarfile.TarFile`, `TarFile.open` and
`zipfile.ZipFile`, including `with ... as ...` as emitted by uast4py. Conventional
`tar`/`tf` and `zf`/`zip_file` parameter names also provide conservative archive
type hints.

## Safe patterns and reportable checks

| Recognized suppression    | Required evidence                                                                                                               | Still reportable                                                                                                     |
| ------------------------- | ------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------- |
| Canonical containment     | `realpath`/`abspath` target and constant canonical root; `commonpath([base, target]) == base`                                   | Joining a root with input, `normpath` alone, `commonprefix`, or checking another value                               |
| Boundary prefix           | Canonical target starts with canonical constant root **plus `os.sep`**; equality with the root can be an alternative            | Bare `startswith(base)` permits sibling prefixes                                                                     |
| Pathlib containment       | Resolved target `is_relative_to` a resolved constant root, or resolved root is in resolved target's `parents`                   | Raw unresolved paths and substring tests                                                                             |
| Secure filename           | `werkzeug.utils.secure_filename` result joined to a constant directory                                                          | Sanitizing the filename while leaving the directory external                                                         |
| Checked basename          | `basename` result explicitly excludes all of empty string, `.` and `..`, then joins a constant directory                        | Unchecked basename, or incomplete exclusions                                                                         |
| Strict filename regex     | Successful `re.fullmatch(r'[A-Za-z0-9_-]+\.txt', name)`; a compiled equivalent also works                                       | `search`, permissive patterns, or rejecting `..` alone                                                               |
| Constant allowlist        | Literal dictionary/tuple selection or membership in a constant tuple/set of paths                                               | Dynamic values/defaults, mutated collections, or checks without an exiting rejection                                 |
| Archive member validation | Every member's canonical destination is inside the same constant extraction root; tar also rejects both `issym()` and `islnk()` | Unvalidated extraction, sibling prefixes, changed destination/member name, and tar checks that omit either link kind |

Each guard must dominate the sink: reject invalid input with an early
`return`/`raise`, or put the sink inside a positively guarded branch. Logging an
error without exiting, checks after the sink and post-guard reassignment do not
establish safety. Checks are tied to value identities, so checking one path cannot
authorize a different path. Facts from one branch do not escape a control-flow
join. A previously built immutable path can retain its proof when the original
input variable is subsequently rebound.

For `extract(member, path)`, the pass recognizes a checked member within its
archive iteration. For `extractall(path)`, a preceding complete iteration must
validate **all** members of that same archive and destination. A rejection using
`continue` or `break` cannot establish an all-member proof. Dynamic `members`
overrides and mutations invalidate that proof. ZIP extraction uses the standard
library's regular-file behavior; tar requires explicit rejection of symbolic and
hard links. Archive contents are considered external even when the archive's
filename is constant.

## Architecture and limits

The checker runs a self-contained intraprocedural pass over Python UASTs at
`triggerAtStartOfAnalyze`, from the Python parser cache or SDK `fileManager`.
Parameters except `self`/`cls` are conservative external inputs; request data,
`input`, environment variables and `sys.argv` are also sources. This broad
boundary may report internal helper parameters. Cross-function sanitizer
contracts, arbitrary wrapper sinks and dynamically inferred receiver types are
not modeled.

Immutable abstract values carry provenance for canonical paths, archive members
and literal containers. Flow states track dominating facts, collection mutation
and loop exits. Branch joins intersect facts, and general loops/exception paths
discard facts they cannot prove. Keyword declarations are read as call arguments,
not local writes. Python subscripts emitted with `computed=false` are handled
conservatively. Additional configuration can add sink signatures using the same
`fsig`, `cwe`, `argumentIndexes` and `argumentNames` schema; built-in coverage
remains enabled and malformed additions are ignored.

These are code-pattern proofs, not filesystem guarantees. In particular,
`abspath` does not resolve symlinks, and even `realpath`/`Path.resolve` cannot rule
out filesystem races between validation and use. Trusted roots, filesystem
permissions and stable archive contents remain application responsibilities.

## Tests

The portable UAST, checker/serializer parity and regression suites run on Windows
without WSL or a Python parser:

```sh
node --require tsx/cjs -e "const m=new (require('mocha'))(); m.addFile('test/python/test-python-path-traversal-guard-checker.ts'); m.run(n=>{process.exitCode=n?1:0})"
npx tsc --noEmit
npx tsc -p tsconfig.change-impact.json --noEmit
```

On Linux/WSL with native Node dependencies and the official **uast4py v0.2.22**,
enable the additional CLI suite:

```sh
YASA_PATH_GUARD_LIVE=1 YASA_UAST_SDK_PATH=/path/to/deps \
  node --require tsx/cjs -e "const m=new (require('mocha'))(); m.addFile('test/python/test-python-path-traversal-guard-checker.ts'); m.run(n=>{process.exitCode=n?1:0})"
```

Live mode serializes the same expected case matrix as Python, invokes two real
CLI subprocesses through the explicit checker ID, checks exact expected function,
sink and line locations, and compares the **entire** fallback and configured
SARIF objects without normalization. Python fixture file APIs are never executed.
Validation output belongs under ignored `logs/pr50-validation-artifacts`.
