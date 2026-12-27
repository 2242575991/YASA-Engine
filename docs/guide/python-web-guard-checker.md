# Python web guard checker

Select this opt-in checker explicitly; no checker pack changes are needed:

```sh
node --require tsx/cjs src/main.ts /path/to/python/project \
  --analyzer PythonAnalyzer --checkerIds taint_flow_python_web_guard \
  --uastSDKPath /path/to/deps --report logs/python-web-guard
```

The checker includes built-in sinks. Optionally pass
`--ruleConfigFile resource/example-rule-config/rule_config_python_web_guard.json`.
Additional rules can add sinks using `fsig`, `cwe`, `argumentIndex` and
`argumentNames`; the built-in coverage remains enabled.

| Category | Covered calls                                                                                      | Suppressed patterns                                                                                                                                                           |
| -------- | -------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| CWE-89   | cursor execute/executemany, connection/session execute, SQLAlchemy text, Django RawSQL/objects.raw | Literal query or literal text wrapper with separate bound parameters; identifiers restricted to a literal allowlist of identifier tokens                                      |
| CWE-1336 | Flask render_template_string, Jinja Template/Environment.from_string, Mako Template                | Constant template source with separate context variables; static render_template is outside the source-template sinks                                                         |
| CWE-918  | requests get/post/request, urllib.request.urlopen, httpx get/post/request                          | Both scheme and hostname literal allowlists on the same parsed URL; fixed HTTP(S) authority and path plus quote(part, safe=""); complete IP exclusions and disabled redirects |

Only the query, template source or URL argument is inspected. Tainted SQL
parameters, template context, headers and request bodies alone do not produce
findings. String concatenation, percent formatting, format calls and f-string
expressions propagate taint into those source arguments.

The IP pattern checks a URL's parsed hostname with `ipaddress.ip_address`, then
rejects **all five** flags: `is_private`, `is_loopback`, `is_link_local`,
`is_reserved` and `is_multicast`. Requests requires `allow_redirects=False`;
HTTPX requires its actual option, `follow_redirects=False`. A keyword passed to
`urllib.request.urlopen` does not establish an opener redirect policy, so the
IP pattern stays reportable for that API. Hostname allowlisting does not prove
DNS pinning; IP flag checks do not prove that DNS resolution at connection time
matches validation. These suppressions recognize code patterns, not a complete
SSRF prevention strategy.

Guards must dominate the sink. Early `return`/`raise` rejection and positive
guarded branches are recognized. Checks on another URL, checks after the sink,
nonexiting rejection branches, weak startswith checks and changed values do not
authorize suppression. Guards on one branch do not escape its join. Loops and
exception handlers conservatively discard unproven facts. Imported aliases and
local assignments are tracked; shadowed helpers cannot establish URL guards.

This is an intraprocedural UAST pass. Every function parameter except `self` and
`cls` is conservatively considered external input; Flask/Django request data and
input/getenv calls are also sources. This broad boundary can report internal
helper parameters. Cross-function sanitizer contracts, dynamically constructed
allowlists, arbitrary wrapper sinks and DNS/redirect helper implementations are
not inferred. Findings include the CWE, source and sink locations in the normal
taint-flow SARIF report, without a finding-count cap.

Run the portable UAST and actual checker/SARIF matrices on Node 26 with Mocha's
programmatic API:

```sh
node --require tsx/cjs -e "const m=new (require('mocha'))(); m.addFile('test/python/test-python-web-guard-checker.ts'); m.run(n=>{process.exitCode=n?1:0})"
node node_modules/typescript/bin/tsc --noEmit
node node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
```

On Linux/WSL with native dependencies and uast4py installed, set
`YASA_WEB_GUARD_LIVE=1` and optionally `YASA_UAST_SDK_PATH=/path/to/deps` before
running the same suite. The additional test invokes PythonAnalyzer with the real
parser and validates the emitted SARIF. Without live mode it is explicitly
pending. Tests analyze fixtures without executing the Python web calls.
