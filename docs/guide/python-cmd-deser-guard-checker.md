# Python command and deserialization guards

Select the opt-in checker directly; default checker packs are unchanged:

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs src/main.ts ./project \
  --analyzer PythonAnalyzer --checkerIds taint_flow_python_cmd_deser_guard \
  --uastSDKPath /path/to/uast4py --report ./logs/python-cmd-deser
```

The checker inherits Python script sources (including `input()`, `sys.argv`, environment,
stdin, argparse and file reads) and the existing taint trace/SARIF 2.1.0 output.
All sixteen sinks have built-in fallback rules. The equivalent example configuration is
`resource/example-rule-config/rule_config_python_cmd_deser_guard.json`; pass it with
`--ruleConfigFile` to add its source rules and request full traces.

| Finding | Sinks                                                                                                                    |
| ------- | ------------------------------------------------------------------------------------------------------------------------ |
| CWE-78  | `os.system`, `os.popen`, `subprocess.run`, `Popen`, `call`, `check_call`, `check_output`, `getoutput`, `getstatusoutput` |
| CWE-502 | `pickle.loads`, `pickle.load`, `yaml.load`, `yaml.unsafe_load`, `marshal.loads`                                          |
| CWE-94  | `eval`, `exec`                                                                                                           |

Suppression requires an AST proof before the sink. Supported proofs are a fixed,
non-interpreter executable with validated argv; a constant allowlist with an early
return or an enclosing accepted branch; a strict ASCII `re.fullmatch`; numeric
conversion; or an explicit `--` boundary combined with a safe-character proof.
Arguments that may begin with `-`, including signed numeric conversions, require `--`.
The boundary alone does not validate arbitrary input. Mutations, reassignment, checks
after the call, weak replacement blacklists, and unbounded executables retain findings.

For POSIX shell command strings, every dynamic argument must be separately protected
by `shlex.quote` after a fixed command prefix. Explicit `shell=True` also accepts
strictly bounded allowlisted or numeric pieces. Wrapping a whole command, embedding a
quoted value inside additional quotes, mixing protected and raw pieces, and launching
an interpreter retain findings. Quoting is specific to POSIX shell arguments.

`yaml.load` requires an explicit `yaml.SafeLoader` or `yaml.CSafeLoader`, including
the positional loader form. `yaml.safe_load`, `ast.literal_eval` and `json.loads`
are excluded. Command guards never sanitize pickle, marshal, eval or exec input.
Untainted values produce no findings.

Proofs are conservative and local to the lexical scope. Unknown helper sanitizers,
unresolved aliases, unrestricted regexes, argument unpacking, complex formatting and
indirect control flow retain findings. Unmodeled calls invalidate saved proofs because
they may modify captured variables. This checker does not prove arbitrary program
behavior, executable-specific argument semantics, or an application's global trust boundary.

Run the portable AST and real checker/SARIF tests on Windows Node 26 without a Python parser:

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs -e "const Mocha=require('mocha'); const suite=new Mocha({timeout:240000}); suite.addFile('test/python/test-python-cmd-deser-guard-checker.ts'); suite.run(n=>require('log4js').shutdown(()=>{process.exitCode=n?1:0}));"
```

Set `YASA_PR37_RUN_CLI=1` and `YASA_UAST_SDK_PATH=/path/to/uast4py` to additionally
run the real PythonAnalyzer CLI fixture matrix in fallback and example-config modes.
Use a platform-native parser and Node runtime (Linux under WSL for a Linux parser).
Fixtures, command manifests, CLI logs and SARIF reports stay in ignored
`logs/pr37-validation-artifacts/`. CLI fixture code is analyzed, never executed.
