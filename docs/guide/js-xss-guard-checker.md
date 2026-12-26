# JavaScript and TypeScript HTML XSS guards (CWE-79)

Select `taint_flow_js_xss_guard` explicitly. It is registered immediately after
`taint_flow_test` and is not enabled by any checker pack.

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs src/main.ts \
  --sourcePath ./application \
  --language javascript --analyzer JavaScriptAnalyzer \
  --checkerIds taint_flow_js_xss_guard \
  --report ./report/js-xss
```

The built-in rule works without an external rule file. To select the equivalent
example configuration, add:

```sh
--ruleConfigFile resource/example-rule-config/rule_config_js_xss_guard.json
```

The engine accepts TypeScript through the same JavaScript analyzer. Its current
directory discovery patterns do not include `.jsx` or `.tsx`. Scan such files
individually with `--sourcePath ./application/view.tsx`.

## Sources and HTML sinks

Sources include conventional Express/Fastify request query, body, parameters,
headers, and URL members; Koa query/body members; browser locations, document URL,
referrer and cookies; and event data and target values. Local aliases retain their
source. An arbitrary unknown function parameter is not automatically a source.

The checker recognizes string arguments to `res.send`, `res.write`, `res.end`,
`reply.send`, and the corresponding `response` methods, including response aliases,
`status`/`code` chains, HTML concatenation, and template interpolation. A raw
request string is potentially HTML even when no literal markup surrounds it.
Express/Fastify object and array response payloads are treated as serialized JSON.

DOM sinks include all arguments of `document.write` and `document.writeln`, the
second argument of `insertAdjacentHTML`, the first argument of
`createContextualFragment`, jQuery/`$` HTML setters, and assignments to `innerHTML`
or `outerHTML`. HTML getters and the position argument of `insertAdjacentHTML`
are not sinks. React HTML sinks include JSX `dangerouslySetInnerHTML`,
`React.createElement`, JSX-runtime calls, props aliases, and direct HTML property
assignments. Ordinary React text interpolation is escaped.

The real JavaScript UAST represents property writes as `AssignmentExpression`
nodes with `MemberAccess` targets. It currently represents JSX elements as `Noop`.
The checker uses Babel only to locate the missing JSX expressions, then parses
their values through the existing JavaScript UAST builder. Source positions are
mapped to the original file; the analyzer-owned UAST is not modified.

## Recognized safe patterns

The following HTML sanitizers and encoders suppress taint on their returned value:
`DOMPurify.sanitize`, `sanitizeHtml`, `xss`, `escapeHtml`, `he.encode`,
`validator.escape`, and `_.escape`. Assigning and then using the returned value
is supported. A local function with the same name is analyzed as a local function;
its spelling alone does not establish a sanitizer contract. CommonJS and ESM
aliases for the recognized sanitizer packages are supported.

`Number`, `parseInt`, `parseFloat`, their `Number` variants, `Boolean`, boolean
comparisons, and numeric operators produce scalar output. HTML encoding contracts
apply to HTML content; they do not establish safety for JavaScript, CSS, URL, or
unquoted attribute interpolation inside a larger string.

`res.json`, `textContent`, and `innerText` are not HTML sinks. An earlier
`type`/`contentType` or Content-Type header setter suppresses response findings for
`text/plain`, `application/json`, and application JSON suffix media types. Header
names and media types are case-insensitive. The proof belongs to that response
receiver and survives a branch join only when both continuing branches agree.
A later HTML or dynamic content type removes the proof. These response settings
do not affect DOM sinks.

A successful `includes` check against a known finite list of harmless constant
labels can constrain the checked variable. Both an accepting branch and a
terminating rejection (`return` or `throw`) are supported:

```js
const ALLOWED_BADGES = ['new', 'reviewed']
function badge(req, res) {
  const value = req.query.badge
  if (!ALLOWED_BADGES.includes(value)) return
  res.send(value)
}
```

Names such as `ALLOWED_BADGES` alone are not proof. Unknown lists, request-derived
entries, markup-bearing constants, mutated lists, and nonterminating rejections
do not suppress a finding. Strict equality to a harmless constant is supported;
loose equality is not used as a guard. Strict `typeof` number/boolean checks and
`Number.isFinite`/`Number.isInteger` acceptance checks also constrain the value.
Reassignment invalidates the checked variable's proof.

## Ineffective guards

Substring replacement, URI encoding, ordinary string conversion, JSON stringifying
a string, and unknown transformations preserve taint. Sanitizing another variable,
discarding a sanitizer's return value, or sanitizing after the sink does not
suppress a finding. Appending fresh request data to sanitized output also reports.

## Configuration and scope

The example uses `sinks.FuncCallTaintSink` (`fsig`, zero-based `args`, or `"*"` for
all arguments) and `sinks.FieldTaintSink` (`field`). Exact function signatures and
`*.method` signatures are supported. `xssGuard.sourcePrefixes` and
`xssGuard.sanitizerCalls` add project contracts. Configured rules extend the
built-in rules. Only rules associated with this checker ID are loaded by the
normal checker configuration mechanism.

Analysis is an ordered, checker-local abstraction of each parsed file. It tracks
assignments, object fields, branches, early exits, response aliases, and bounded
same-file helper calls, with source and propagation witnesses in native taint
findings. Results use the engine's existing SARIF output strategy and include
`CWE-79` and this checker ID in `sinkInfo`.

This is not a complete browser or framework type model. Conventional receiver
and source names are heuristic. Cross-file helper summaries, arbitrary callbacks,
dynamic property names, prototype mutation, all JavaScript control-flow forms,
and context-sensitive HTML template parsing are outside its complete coverage.
Local helper expansion is bounded at eight active calls; loops include zero,
one, and two iterations rather than a general fixed-point proof. Unknown side
effects may require project-specific rules. Sanitizer contracts assume the named
library is correctly installed and configured. Findings are review leads, and a
clean report is not a proof of absence of XSS.

## Validation

```sh
node ./node_modules/typescript/bin/tsc --noEmit
node ./node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
node -r ./node_modules/tsx/dist/cjs/index.cjs -e "const Mocha = require('mocha'); const m = new Mocha({timeout:120000}); m.addFile('test/javascript/test-js-xss-guard-checker.ts'); m.run(f => process.exitCode = f ? 1 : 0)"
```

The suite uses the real JS/TS UAST parser and launches the CLI with the explicit
checker ID for built-in, external-rule, and TSX scenarios. It checks SARIF counts,
line numbers, source/sink locations, and checker identity. Fixtures contain
symbolic request values and are never executed as web applications. Temporary
fixtures and analysis output remain under the worktree's `report/` directory.
