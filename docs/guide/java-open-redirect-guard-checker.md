# Java open redirect guard checker

`taint_flow_java_open_redirect_guard` reports untrusted redirect targets under
CWE-601. It is opt in: select the checker directly, without changing a checker
pack. It reuses the Java analyzer's source tracking, entrypoint collection,
canonical traces, finding deduplication, and SARIF output.

## Run

```sh
node --require tsx/cjs src/main.ts \
  --sourcePath /path/to/java/project \
  --language java --analyzer SpringAnalyzer \
  --checkerIds taint_flow_java_open_redirect_guard \
  --report report/java-open-redirect
```

The checker works without a rule file. To use the equivalent example rules, add:

```sh
--ruleConfigFile resource/example-rule-config/rule_config_java_open_redirect_guard.json
```

Custom entrypoints and sources use the existing Java rule schema. Spring/JAX-RS
annotated methods, Java main methods, and Java callgraph/file entrypoints use the
existing collector. Built-in servlet return sources include `getParameter`,
`getHeader`, `getQueryString`, and `getRequestURI` on both `javax` and `jakarta`
`HttpServletRequest`. Only values with a `JAVA_INPUT` source trace produce a
finding; a suspicious call name alone is insufficient.

## Redirect sinks

| API                                                                           | Target                                                                     |
| ----------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| `HttpServletResponse.sendRedirect(target)`                                    | Argument 0                                                                 |
| `HttpServletResponse.setHeader(name, target)` / `addHeader(name, target)`     | Argument 1, when the constant header name equals `Location`, ignoring case |
| `new RedirectView(target)` / `RedirectView.setUrl(target)`                    | Argument 0                                                                 |
| `new ModelAndView("redirect:" + target)`                                      | Argument 0, including a local alias of the redirect view name              |
| `ResponseEntity.BodyBuilder.location(uri)` / `HeadersBuilder.location(uri)`   | Argument 0                                                                 |
| `HttpHeaders.setLocation(uri)`                                                | Argument 0                                                                 |
| JAX-RS `Response.seeOther(uri)` / `temporaryRedirect(uri)`                    | Argument 0                                                                 |
| JAX-RS `Response.status(...).location(uri)` / `ResponseBuilder.location(uri)` | Argument 0                                                                 |

Servlet and JAX-RS sinks cover both package namespaces. Receiver declarations,
imports, constructed objects, and known builder chains distinguish these APIs
from unrelated methods. Runtime receiver types are a fallback when a declaration
cannot be resolved. Ordinary ModelAndView view names and unrelated response
headers are excluded. The example rule's `redirectKind` fields retain the header
and view-name conditions when configuring sinks.

## Guard proofs

The checker analyzes the enclosing method's AST up to the sink. A safe condition
must hold on every modeled path reaching that sink. It accepts a positive branch
or a negative check whose rejected paths return or throw. Facts belong to value
identities, so aliases preserve the original value's proof while reassignment
requires validation of the new value. Comments and string contents never act as
guards. Java literal escapes are decoded before interpreting a guard argument.

For a string relative path, all three constraints are required:

```java
if (!url.startsWith("/") || url.startsWith("//") || url.contains("\\")) {
    return;
}
response.sendRedirect(url);
```

Alternatively, a parsed `java.net.URI` may be checked for both `!isAbsolute()` and
`getHost() == null`. The URI must come from the same target value, using
`URI.create(target)` or `new URI(target)`. A checked URI object and its string
representation retain that association.

A parsed host allowlist also requires a web scheme restriction:

```java
private static final Set<String> ALLOWED_HOSTS =
    Set.of("app.example.com", "login.example.com");

URI uri = URI.create(url);
if (!ALLOWED_HOSTS.contains(uri.getHost()) ||
    !("https".equals(uri.getScheme()) || "http".equals(uri.getScheme()))) {
    return;
}
response.sendRedirect(url);
```

Inline `Set.of(...)` lists and `new URL(target)` with `getProtocol()` are also
recognized. Host entries must be constant hostnames. Scheme lists must contain
only `http` and/or `https`. Unknown collections, tainted entries, a host check
without a scheme restriction, and a scheme check without a host allowlist do not
establish safety.

Other accepted patterns include:

- Membership in a known constant route allowlist, or equality with a constant
  route. Immutable `Set.of`, `List.of`, `Collections.singleton`, and
  `singletonList` factories are recognized.
- A switch that assigns constant routes on every path, including its default;
  immutable `Map.of` route lookups, with a constant `getOrDefault` fallback.
- A fixed HTTP(S) origin with a `/` boundary, followed by an
  `URLEncoder.encode(...)` path component. Fixed relative paths with encoded
  components are also accepted when empty components cannot create `//`.
- A dominating `startsWith("https://app.example.com/")` condition with an
  explicit path boundary.

Field allowlists must be final, have a recognized immutable initializer, and have
no replacement assignments in the enclosing class. Local collections must keep
their known value. Collection mutation and writes inside conditions invalidate
proofs conservatively.

These patterns still report:

- `startsWith("/")` alone, or a relative check missing either slash rejection.
- `startsWith("https://trusted.com")` without a path boundary, and
  `contains("trusted.com")`.
- Logging, setting an error status, or calling `sendError` without an explicit
  terminating statement on the rejected path.
- Checks after the sink, checks of another input, and validation followed by
  reassignment.

## Scope and limits

Guard proofs are local to the enclosing method; taint propagation remains the
existing analyzer's interprocedural behavior. Custom validation helpers,
framework-specific URL canonicalization, arbitrary mutable allowlists, and
unmodeled builders do not receive a safety proof. Loops, try/catch, and unsupported
control flow are conservative and may retain findings for safe code. Guard
analysis has a 64-path and 20,000-expression budget per sink; exhausting either
budget disables suppression while retaining sink classification.

This checker recognizes the documented confinement patterns. It does not model
additional decoding or rewriting performed by downstream proxies, clients, or
application helpers. Review those semantics separately when interpreting a
finding or a suppressed pattern.

## Validation

```sh
node node_modules/typescript/bin/tsc --noEmit
node node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
node node_modules/prettier/bin/prettier.cjs --check \
  src/checker/taint/java/java-open-redirect-guard-checker.ts \
  src/checker/taint/java/java-open-redirect-guards.ts \
  resource/checker/checker-config.json \
  resource/example-rule-config/rule_config_java_open_redirect_guard.json \
  docs/guide/java-open-redirect-guard-checker.md \
  test/java/test-java-open-redirect-guard-checker.ts
npx mocha --require tsx/cjs test/java/test-java-open-redirect-guard-checker.ts
```

On Node 26 installations where Mocha 8's extensionless CLI dependency fails,
Mocha's programmatic API runs the same suite. In PowerShell:

```powershell
@'
const Mocha = require('mocha')
const mocha = new Mocha({ reporter: 'dot' })
mocha.addFile('test/java/test-java-open-redirect-guard-checker.ts')
mocha.run(failures => { process.exitCode = failures ? 1 : 0 })
'@ | node --require tsx/cjs
```

The suite includes Java-parser behavior tests, registry/configuration checks,
and real `SpringAnalyzer` CLI scans with the exact `--checkerIds` selection.
It checks each sink and guard against SARIF locations, source/sink trace
boundaries, CWE-601 metadata, and parity between built-in and example rules.
Fixtures, CLI logs, and SARIF files stay under the worktree's `report/` directory.
Remove that directory and any temporary dependency junction before staging.
