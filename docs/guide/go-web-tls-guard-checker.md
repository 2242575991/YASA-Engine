# Go web and TLS guard checker

`taint_flow_go_web_tls_guard` is an opt-in Go checker for open redirects
(CWE-601), unsafe HTML and response writes (CWE-79), and disabled certificate
verification (CWE-295). It is registered immediately after
`go-main-entryPoints-collection`; no checker pack or shared analyzer changes are
required.

## Run

```sh
node --require tsx/cjs src/main.ts scan /path/to/go/project \
  --language golang --checkerIds taint_flow_go_web_tls_guard \
  --uastSDKPath /path/to/uast4go --report ./logs/web-tls-report

# Optional: the example and the built-in fallback are structurally identical.
node --require tsx/cjs src/main.ts scan /path/to/go/project \
  --language golang --checkerIds taint_flow_go_web_tls_guard \
  --uastSDKPath /path/to/uast4go --report ./logs/web-tls-configured \
  --ruleConfigFile resource/example-rule-config/rule_config_go_web_tls_guard.json
```

The output is SARIF 2.1.0 in `report.sarif`. Each result names its CWE in the
message and `sinkInfo.sinkAttribute`, and includes source/configuration and sink
locations in `codeFlows`. Explicit empty sink arrays disable their corresponding
sinks. Rule selection does not enable the checker in any pack.

## Architecture

The checker extends `GoDefaultTaintChecker`, retaining the existing Go entrypoint,
source, interprocedural propagation and result infrastructure. Its local UAST
analysis resolves import aliases and typed receivers and records sink arguments
with their value versions. It also retains direct web-input origins so unresolved
framework library bodies do not lose local flows. TLS literals are inspected even
without an input source. Go's real parser lowers struct and map literals to
`Sequence` declarations and field assignments; both forms share the same checks.

Guard proofs belong to live control-flow paths and specific values. A positive
branch or the continuation after a terminating rejection can establish a proof.
Joins retain only guarantees shared by all surviving paths. Reassignment creates
a new value version; mutation through a parsed URL alias discards that URL's
connection to the original input. Unknown helpers receiving URL/map objects
invalidate their proof. Constants, constant map results, and constant switch
choices are tracked locally. Sanitizers are recognized by imported package or
policy type, not by their spelling alone.

Pending findings merge by source file, sink position and CWE. At analysis end they
use the existing taint output strategy, avoiding duplicate reports for multiple
tainted arguments or repeated entrypoint execution. Static TLS configuration
findings use configuration evidence instead of inventing user-input taint.

## Sinks and guards

| Family               | Sinks                                                              | Suppressed evidence                                                                                                                                                           | Reported incomplete checks                                                                                                                               |
| -------------------- | ------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Redirect             | `http.Redirect`, Gin/Echo `Context.Redirect`, Fiber `Ctx.Redirect` | Parsed URL with empty scheme and host, path prefix `/`, no prefix `//`, and no backslash; or exact `Hostname()` allowlist and HTTP/HTTPS scheme; or constant route map/switch | Slash prefix alone, trusted-host string prefix/substring, unanchored regex, hostname allowlist without scheme, different parsed input, post-guard writes |
| Location header      | `http.Header.Set` / `Add`                                          | Same redirect proofs; a statically known non-Location header                                                                                                                  | Case-insensitive `Location` with unsafe input; unknown header name with unsafe value                                                                     |
| Unsafe template type | `html/template.HTML`, `JS`, `URL`, `HTMLAttr`                      | `html.EscapeString`, `template.HTMLEscapeString`, `url.QueryEscape`, bluemonday policy `Sanitize`, `strconv.Atoi`/`ParseInt`, constant map/switch                             | Direct input, script-tag replacement blocklist, escaping a different value, mixed escaped and raw input, reassignment after escaping                     |
| Response body        | `io.WriteString`, `fmt.Fprintf`                                    | Same escaping/conversion evidence; writer must be a typed `http.ResponseWriter`                                                                                               | Raw tainted body, format string or formatting argument; unrelated file/stdout writers are excluded                                                       |
| TLS                  | `crypto/tls.Config.InsecureSkipVerify` literal/assignment          | Explicit `false` or absent field                                                                                                                                              | Statically `true` (including boolean aliases), or tainted setting                                                                                        |

The requested escaping recognizers are checker policy, not a claim that one
encoder is suitable for every HTML, JavaScript or URL context. Applications should
prefer contextual template autoescaping. The TLS rule reports a dangerous setting
at its assignment even if another assignment subsequently restores verification.

## Validation and limits

`test/go/test-go-web-tls-guard-checker.ts` parses generated Go fixtures with a real
`uast4go` executable, checks safe and unsafe AST paths, and runs two real CLI scans.
It compares the entire fallback/configured SARIF documents, verifies every expected
sink and CWE, rejects unexpected or duplicate findings, and checks the exact
registration anchor and opt-in behavior. No test starts a server or TLS connection.

Set `YASA_UAST4GO` to the parser binary (or install it at `deps/uast4go/uast4go`).
Run Mocha programmatically with the `tsx/cjs` require hook:

```sh
node --require tsx/cjs -e 'const Mocha=require("mocha"); const m=new Mocha({timeout:240000}); m.addFile("test/go/test-go-web-tls-guard-checker.ts"); m.run(f=>process.exitCode=f?1:0)'
npx tsc --noEmit
npx tsc -p tsconfig.change-impact.json --noEmit
```

Local proof analysis is intentionally conservative around unknown helpers and
loops. Custom validation helpers, complex writer wrappers, reflective calls and
framework versions other than the listed Gin, Echo v4 and Fiber v2 types may need
additional modeling. Local source evidence is intraprocedural; cross-function
flows depend on the existing Go taint engine. Findings are static-analysis leads
for review, not evidence of a successful request or network attack.
