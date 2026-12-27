# Java SSRF guard checker (CWE-918)

`taint_flow_java_ssrf_guard` is an opt-in Java taint checker. It uses the existing
Java/Spring entrypoint, source, trace, deduplication, and SARIF output machinery.
It is deliberately absent from the default checker packs.

```sh
node --require tsx/cjs src/main.ts /path/to/java-project \
  --analyzer JavaAnalyzer --checkerIds taint_flow_java_ssrf_guard \
  --report logs/java-ssrf
```

Use `--analyzer SpringAnalyzer` for Spring projects. Both analyzers collect Spring
HTTP entrypoints; JavaAnalyzer also uses Java main and callgraph entrypoints.
Servlet `getParameter`, `getHeader`, and `getQueryString` return values are sources.
Custom entrypoints and sources use the existing Java rule format.

The built-in fallback and this explicit rule file use identical sink definitions:

```sh
node --require tsx/cjs src/main.ts /path/to/java-project \
  --analyzer SpringAnalyzer --checkerIds taint_flow_java_ssrf_guard \
  --ruleConfigFile resource/example-rule-config/rule_config_java_ssrf_guard.json \
  --report logs/java-ssrf-configured
```

## Covered destinations

| API                     | Destination-bearing operations                                         |
| ----------------------- | ---------------------------------------------------------------------- |
| `java.net.URL`          | Constructor, `openConnection`, `openStream`                            |
| JDK HTTP client         | `HttpRequest.newBuilder`, `HttpRequest.Builder.uri`, `HttpClient.send` |
| Apache HTTP clients 4/5 | `HttpGet`, `HttpPost`, Apache 5 `HttpUriRequestBase` constructors      |
| OkHttp 3                | `Request.Builder.url`                                                  |
| Spring RestTemplate     | `getForObject`, `getForEntity`, `exchange`                             |
| Spring WebClient        | `RequestHeadersUriSpec.uri`                                            |

Constructor signatures use simple class names. The checker preserves sink-bearing
methods in the analyzer's pruning cache by AST identity, including overloads.
Imported nested runtime types and fully qualified constructor types are normalized
in checker-local views; shared engine symbols and rule packs are unchanged.

## Recognized guard policies

The guard analysis walks parsed Java UAST in execution order. It tracks immutable
value aliases and requires a proof on every supported path reaching a sink.

- A parsed URI/URL must have an HTTP(S) scheme, an exact constant host allowlist,
  and absent userinfo. String `equals`/`equalsIgnoreCase`, local `Set.of`, local
  constant `Map.of(...).containsKey`, and switches with a terminating default are
  supported. Checks may reject with `throw`/`return` or enclose the sink in the
  accepted branch. URI serialization retains its original value identity.
- A literal HTTP(S) origin must include a path slash before appending input. Each
  variable suffix must be `URLEncoder.encode`, `Integer.parseInt`, `Long.parseLong`,
  or `UUID.fromString`. Arbitrary raw suffixes and authority construction report.
- A DNS policy must iterate **all** `InetAddress.getAllByName(parsedHost)` results
  and reject loopback, site-local, link-local, any-local, and multicast addresses.
  It also needs HTTP(S) restriction and redirects disabled on the actual consuming
  connection/client. Supported policies are `setInstanceFollowRedirects(false)`,
  Apache `disableRedirectHandling()`, and JDK `Redirect.NEVER`. The policy must
  precede I/O. Unknown consumers, request escapes, and later enabled redirects
  prevent DNS-only suppression. URL construction and `openConnection` can be
  discharged by the same local connection's later redirect-disabled I/O.

Prefix/suffix/substring checks, scheme-only or host-only restrictions, dynamic
allowlists, a single DNS result, incomplete IP exclusions, late/nonterminating
checks, reassigned targets, and unrelated redirect settings do not suppress.

## Conservative boundaries

Proofs are intraprocedural. Arbitrary helper sanitizers, caught exceptions, general
loops, mutable external allowlist fields, and unsupported control flow remain
reportable. The current UAST drops field modifiers, so the checker cannot prove
an external field is final. Enum `name()` constants are supported in parsed-AST
tests; arbitrary enum fields and `toString()` are unproven. CLI fixtures contain
no enums because of an upstream Java callgraph collector limitation.

Path/step budgets fail closed. Existing taint propagation and library-model limits
still apply. Exact-host suppression trusts the application's constant host policy;
it does not inspect that host's redirect behavior. Recognizing the requested DNS
policy does not prove DNS pinning between validation and connection, prevent DNS
rebinding, or provide a complete reserved-address policy. Production defenses
still need connection-time address enforcement and an appropriate egress policy.

## Validation

Run Mocha programmatically on Node 26 (avoiding Mocha 8 CLI incompatibilities):

```sh
node --require tsx/cjs -e "const M=require('mocha'); const m=new M({timeout:180000}); m.addFile('test/java/test-java-ssrf-guard-checker.ts'); m.run(n=>{process.exitCode=n?1:0})"
node node_modules/typescript/bin/tsc --noEmit
node node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
git diff --check
```

The suite covers real parsed guard/anti-bypass matrices, every listed sink family,
both live analyzer CLIs, SARIF 2.1.0 source/sink traces, and exact
fallback/configured finding parity. Generated fixtures, CLI output, and reports
stay under gitignored `logs/pr44-validation-artifacts`. Format-check the two
checker files, this guide, the test file, checker registration, and example rules
with the repository's Prettier configuration.
