# Guard-aware JavaScript and TypeScript SSTI and redirect checker

`taint_flow_js_ssti_redirect_guard` reports request input reaching template source,
dynamic code, and redirect destinations. It is opt-in and is absent from checker
packs. Select it directly:

```sh
node --require tsx/cjs src/main.ts \
  --sourcePath ./application \
  --analyzer JavaScriptAnalyzer \
  --checkerIds taint_flow_js_ssti_redirect_guard \
  --report ./report/ssti-redirect
```

The JavaScript analyzer is also selected automatically for JavaScript/TypeScript
inputs. To supply the equivalent example rules, append:

```sh
--ruleConfigFile resource/example-rule-config/rule_config_js_ssti_redirect_guard.json
```

## Sources, sinks, and configuration

The default sources are `req`/`request` query, body, params, and headers;
`ctx.query`, `ctx.params`, `ctx.request.query`, `ctx.request.body`;
`this.ctx.query` and `this.ctx.request.body`. Source member accesses, aliases,
destructuring, string operations, concatenation, and interpolation carry taint.
The example JSON and the built-in rule literal are checked for exact equality.
An explicit configuration replaces the fallback; it can narrow sources/sinks or
add exact source paths and sink signatures.

| Sink                                                                      | Argument examined                                                         | SARIF attribute |
| ------------------------------------------------------------------------- | ------------------------------------------------------------------------- | --------------- |
| `ejs.render`, `pug.render`, `handlebars.compile`, `nunjucks.renderString` | Template source, argument 0                                               | CWE-1336        |
| `lodash.template`, `_.template`, `doT.template`                           | Template source, argument 0                                               | CWE-1336        |
| `vm.runInNewContext`, `vm.runInContext`                                   | Code, argument 0                                                          | CWE-94          |
| `Function(...)`, `new Function(...)`                                      | All arguments, including parameter declarations                           | CWE-94          |
| `res.redirect`, `ctx.redirect`, `reply.redirect`                          | Destination; handles numeric status-first and destination-first overloads | CWE-601         |
| `res.location`                                                            | Argument 0                                                                | CWE-601         |
| `res.setHeader`, `res.header`                                             | Argument 1 when header name is Location or unknown                        | CWE-601         |

Location matching ignores header-name case. A statically known non-Location
header is excluded. Imports, `require` bindings, and destructured library aliases
are resolved locally, including the `node:vm` prefix. Sink signatures are exact;
arbitrary receiver names require an import/binding alias or a configured signature.

`args` uses zero-based argument indices, `"*"` for all arguments, and the
checker-local `"redirect"` selector for redirect overloads. `guard` selects the
proof required for suppression: `template`, `code`, `redirect`, or `header`.
These selectors and proof types belong to this checker and do not alter shared
rule handling.

## Architecture and guard proofs

The checker registers immediately after `antql_getbaseclass` in
`resource/checker/checker-config.json`. Its JavaScriptAnalyzer start hook reads
only files already collected in the analyzer's file manager. Babel parses the
original source, preserving JS/TS locations and type assertions. Scanned programs
are never executed. Parse failures produce a warning containing the file name.

`js-ssti-redirect-guards.ts` implements a local, intraprocedural abstract
interpreter. Each state contains bindings, taint origins, constant collections,
object writes, invalidated objects, and safety facts associated with value
identity. It visits declarations, expressions, functions/callbacks, classes,
branches, switch cases, loops, and try/catch/finally. Branch joins retain only
proofs shared by both live paths. A terminating rejection branch permits the
opposite branch's proof to reach the sink. An assignment changes the bound value;
it cannot transfer a previous value's proof to new request data.

Mutable collection writes and escapes invalidate allowlist evidence, including
alias writes. A complete-file write/escape pass checks captured module-level
collections. URL properties retain their relation to the constructor's input;
modifying or escaping a URL object invalidates subsequent origin/hostname proofs.
Proofs are not carried into nested functions. Loops conservatively join zero/one
iteration and recheck the body with widened values; this can report a guarded
value inside a loop even when a human can establish a stronger invariant.

Findings use the existing taint output strategy and SARIF 2.1.0 serializer. There
is one finding per sink position and CWE, with a representative request origin
and sink in `codeFlows`. `sinkInfo.sinkAttribute` and the message contain the CWE.
No shared analyzer, output strategy, manifest, or checker-pack file is changed.

## Safe patterns and rejected guards

| Pattern                                                                                                       | Result                                           |
| ------------------------------------------------------------------------------------------------------------- | ------------------------------------------------ |
| Static template with request input only in locals/data                                                        | Suppressed; only the source argument is examined |
| Template source checked against a constant Set/Array, an own-property Object allowlist, or terminating switch | Suppressed on the validated path                 |
| Constant Object/Array/Map route lookup or constant switch assignment                                          | Suppressed                                       |
| Request data concatenated/interpolated into template source                                                   | Reported                                         |
| Direct request input to a compiler, VM, or Function constructor                                               | Reported                                         |
| Rejection branch returns/throws unless the complete relative-path check holds                                 | Suppressed                                       |
| Parsed URL with exact HTTP(S) origin equality                                                                 | Suppressed                                       |
| Parsed URL with constant exact hostname membership **and** HTTP(S) protocol validation                        | Suppressed                                       |
| Hostname membership without protocol validation                                                               | Reported                                         |
| Naive slash check, trusted-host prefix, substring, or unanchored regex                                        | Reported                                         |
| Guard followed by reassignment or tainted concatenation                                                       | Reported                                         |
| Rejection branch only logs, or an unrecognized `isSafe` helper is called                                      | Reported                                         |
| Stateful regex (`g`/`y`), loose equality, mutated/escaped allowlist or URL                                    | Reported                                         |

A recognized relative-path conjunction requires all five conditions:

```js
target.startsWith('/') &&
  !target.startsWith('//') &&
  !target.includes('\\') &&
  !target.includes('\r') &&
  !target.includes('\n')
```

The original brief's `/^\/[a-zA-Z0-9._/-]*$/` contradicts its single-slash
requirement: slash is permitted in the repeated class, and `$` also permits a
final line terminator. That regex is intentionally **reported**. The recognized
closed regex below excludes a second leading slash, backslashes, and control
characters, and requires the actual end of the input. Regex flags are excluded.

```js
;/^\/(?!\/)[a-zA-Z0-9._/-]*$(?![\s\S])/
```

URL checks must use a genuine `new URL(...)`, exact `===`/`!==` origin comparison
against a constant HTTP(S) origin, or constant Set/Array hostname membership
combined with `protocol === 'https:'` or membership in `['http:', 'https:']`.
Positive guarded branches and rejecting early return/throw forms are supported.

## Scope and validation

This checker does not summarize user-defined function calls or perform
cross-file taint analysis. Unrecognized calls propagate receiver/argument taint
to their result and invalidate mutable arguments conservatively. Custom wrapper
guards are not trusted. Runtime-generated code, proxies, prototype modification,
reflection, and arbitrary closure scheduling are outside the model. A clean scan
is not a proof that an application is safe. Collection/URL mutation and loop
handling deliberately favor reporting when a proof cannot be maintained.

The test suite includes guard AST cases and four real CLI scans: JS with the
default analyzer and TS with explicit JavaScriptAnalyzer, each with fallback and
configured rules. It compares complete SARIF documents for parity and verifies
sink locations, source/sink code flows, all three CWEs, safe/broken guard cases,
the registration anchor, and opt-in behavior. All test inputs are parsed only.
Artifacts and CLI logs are saved under ignored `logs/pr48-validation-artifacts`.

```sh
npx tsc --noEmit
npx tsc -p tsconfig.change-impact.json --noEmit
node --require tsx/cjs -e "const Mocha=require('mocha'); const m=new Mocha(); m.addFile('test/js/test-js-ssti-redirect-guard-checker.ts'); m.run(n=>{process.exitCode=n?1:0})"
```
