# JS/TS header, cookie, and CORS guard checker

`taint_flow_js_header_cors_guard` checks local JavaScript and TypeScript code for
request-controlled response headers (CWE-113), insecure cookie options (CWE-614),
and credentialed, permissive CORS (CWE-942). It is opt-in and has no finding-count
limit. It runs through the existing `JavaScriptAnalyzer` start hook and uses the
existing taint output strategy to produce SARIF 2.1.0.

## Run

```sh
node --require tsx/cjs src/main.ts \
  --sourcePath ./application \
  --language javascript \
  --analyzer JavaScriptAnalyzer \
  --checkerIds taint_flow_js_header_cors_guard \
  --incremental false \
  --report ./report/header-cors
```

For TypeScript, use `--language typescript`. To load the example configuration,
add:

```sh
--ruleConfigFile resource/example-rule-config/rule_config_js_header_cors_guard.json
```

Omitting `--ruleConfigFile` selects the identical built-in rule. An explicit rule
file with no matching `headerCorsGuard` rule disables this checker's fallback.
The checker is registered immediately after `get_file_ast` in
`resource/checker/checker-config.json`; it is absent from default checker packs.

## Detection and guards

| Check   | Reports                                                                                                                                                                                                   | Accepted protection                                                                                                                   |
| ------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| CWE-113 | Tainted names or values in response `setHeader`, `header`, `set`, or `append`, including Koa `ctx.set` and Fastify `reply.header`                                                                         | Global removal of both CR and LF, terminal rejection of either character, or unshadowed `encodeURIComponent`, `Number`, or `parseInt` |
| CWE-614 | Express `cookie`, Fastify `setCookie`, and Koa `ctx.cookies.set` with explicit `secure: false` or `httpOnly: false`; `sameSite: 'none'` without `secure: true`; sensitive names missing either protection | Statically established `secure: true` and `httpOnly: true` for sensitive cookies                                                      |
| CWE-942 | `cors` with `credentials: true` and `origin: '*'` or `true`; wildcard/reflected Origin paired with enabled credentials on the same response                                                               | Exact constant Origin equality, or membership in a constant `Set`/array of exact HTTP(S) origins, on the path reaching the header     |

Request names default to `req` and `request`, response names to `res`, `response`,
and `reply`, and Koa context names to `ctx` and `context`. Request `query`,
`params`, `body`, `headers`, `cookies`, `url`, and `originalUrl` are input sources.
Koa `ctx.request` and `ctx.req` are supported. Local aliases, property accesses,
object destructuring, string construction, and common response chaining carry
the relevant information. Unrelated objects with similarly named methods do not
become response sinks merely because of their method name.

Sensitive cookie names contain one of `auth`, `sess`, `session`, `token`, `jwt`,
or `sid`, ignoring case. For example, `AUTH_TOKEN` and `connect.sid` are sensitive.
Cookie settings are configuration checks and do not require a tainted value.
Local option objects, aliases, property updates, and ordered object spreads are
tracked; a later unknown spread cannot establish secure options.

The header guard must protect the value actually sent:

```js
function headers(req, res) {
  const value = req.query.value
  if (value.includes('\r') || value.includes('\n')) return
  res.setHeader('X-Value', value)

  res.header('X-Clean', req.query.other.replace(/[\r\n]/g, ''))
  res.header('X-Encoded', encodeURIComponent(req.query.other))
}
```

Separate global removal of CR and LF and `replaceAll` with individual character
strings are also recognized. Removing only CR, a non-global replacement, removing
only the CRLF _pair_, checking from a nonzero `includes` offset, checking another
variable, or checking after the sink does not establish complete protection.
Introducing a raw control character after sanitization invalidates protection.
Declaring a local replacement for a built-in sanitizer prevents that function
from being trusted as the built-in.

An exact Origin allowlist also proves that the selected Origin contains no CR/LF:

```js
function corsHeaders(req, res) {
  const allowed = new Set(['https://app.example', 'https://admin.example'])
  const origin = req.headers.origin
  if (!allowed.has(origin)) return
  res.setHeader('Access-Control-Allow-Origin', origin)
  res.setHeader('Access-Control-Allow-Credentials', 'true')
}
```

Positive `Array.includes` branches work as well. Entries must be exact constant
HTTP(S) origins with no wildcard, path, or control characters. Suffix matching,
arbitrary regular expressions, runtime list entries, and mutated or escaped
collections do not establish this proof. Reassigning the selected value loses
its earlier guard. Origin and credentials are paired by response identity;
different handlers or response objects are not paired. Header names are matched
without case sensitivity, and either header order is supported.

## Configuration

The example rule contains one `headerCorsGuard` object. String-array options
configure `requestNames`, `responseNames`, `contextNames`, `inputProperties`,
`headerMethods`, `cookieMethods`, `sensitiveCookieNames`, and `sanitizers`.
Only add sanitizer names that your application guarantees remove CR and LF.
`checkHeaders`, `checkCookies`, and `checkCors` independently enable the three
checks. Missing fields use the built-in defaults; malformed arrays and switches
are rejected. Imported default aliases of the `cors` module and
`require('cors')` aliases are recognized.

## Analysis boundaries and output

This checker performs its own local AST dataflow pass over files already
discovered by `JavaScriptAnalyzer`, using the analyzer's cached source when
available. It tracks both sides of `if` statements and joins surviving paths.
Loops are approximated with zero/one iteration rather than a fixed point.
It does not resolve arbitrary helper implementations, cross-file application
flows, framework receiver types, runtime prototype replacement, or the time at
which a closure is invoked. Configured receiver/source names are syntactic
conventions. Nested closures are inspected locally, but modifications made by
them are not executed in the caller. Complex exceptions and control flow can
therefore require manual review. Unknown transformation functions do not count
as sanitizers. Declaration files are excluded.

Findings contain a CWE in the message and `sinkInfo.ruleName`, the checker ID in
`sinkInfo.checkerId`, stable source/sink coordinates and node IDs, and a short
source/configuration-to-sink code flow. Cookie and middleware findings describe
configuration at the call, rather than implying an incoming taint flow.
Duplicate reports for the same CWE at the same sink are combined; separate sinks
are retained without a ten-finding cap.

## Verification

```sh
node node_modules/typescript/bin/tsc --noEmit
node node_modules/typescript/bin/tsc -p tsconfig.change-impact.json --noEmit
node node_modules/mocha/bin/mocha --require tsx/cjs test/js/test-js-header-cors-guard-checker.ts
node node_modules/prettier/bin/prettier.cjs --check \
  src/checker/taint/js/js-header-cors-guard-checker.ts \
  src/checker/taint/js/js-header-cors-guards.ts \
  test/js/test-js-header-cors-guard-checker.ts \
  resource/checker/checker-config.json \
  resource/example-rule-config/rule_config_js_header_cors_guard.json \
  docs/guide/js-header-cors-guard-checker.md
git diff --check
```

Tests compare the entire fallback/configured SARIF document separately for real
`.js` and typed `.ts` CLI inputs. Each fixture expects 29 findings: 23 CWE-113,
three CWE-614, and three CWE-942, with no reports on the protected functions.
Additional CLI runs verify disabled switches, unmatched rules, and explicit
checker selection. Local regressions retain 64 distinct header sinks to check
the absence of a result cap. Test artifacts are written below the ignored
`logs/pr60-validation-artifacts` directory.
