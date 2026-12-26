# JavaScript/TypeScript JWT and crypto verification guards

Select `taint_flow_js_jwt_crypto_guard` explicitly. It is opt-in and is not added
to a checker pack.

```sh
node -r tsx/cjs src/main.ts \
  --sourcePath ./application \
  --language javascript \
  --analyzer JavaScriptAnalyzer \
  --checkerIds taint_flow_js_jwt_crypto_guard \
  --workerCount 1 \
  --report ./report/jwt-crypto
```

Use `--language typescript` for TypeScript projects. To load the supplied sink
configuration, add:

```sh
--ruleConfigFile resource/example-rule-config/rule_config_js_jwt_crypto_guard.json
```

Without a matching configuration the checker uses the same built-in sinks. A
configured `sinks.FuncCallTaintSink` array replaces that list; an empty array
disables its sinks. Each entry has an exact `fsig`, a checker-local `kind`, a
`cwe`, and a diagnostic `message`.

| Sink                                     | Report condition                                                                                                    | CWE |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------- | --- |
| `jsonwebtoken.decode`, `jose.decodeJwt`  | Untrusted token without prior successful verification                                                               | 347 |
| `jsonwebtoken.verify`, `jose.jwtVerify`  | Missing, empty, dynamic, unsupported or mixed-family algorithm allowlist, or expiration checking not proven enabled | 347 |
| `crypto.createHash` followed by `update` | MD5/SHA-1 consumes an untrusted password or secret                                                                  | 328 |
| `crypto.createCipher`                    | Deprecated password-based cipher construction                                                                       | 327 |
| `https.Agent`, `tls.connect`             | Explicit `rejectUnauthorized: false`                                                                                | 295 |
| Secret equality/inequality               | Both operands represent secrets and at least one is untrusted                                                       | 208 |

The supported algorithms are HS256/384/512, RS256/384/512, PS256/384/512,
ES256/384/512 and EdDSA. An allowlist must use one family: HS, RS, PS, ES or
EdDSA. `none`, unknown names, and HS/RS mixtures remain findings.
`ignoreExpiration` must be absent or explicitly `false`; an unknown value cannot
establish a guard. This is an options check, not a proof of key strength or
issuer/audience validation.

```js
jwt.verify(token, secret, { algorithms: ['HS256'] })
const claims = jwt.decode(token) // suppressed after successful synchronous verification
```

Verification must precede the decode, cover the same value, and succeed on every
path that reaches it. Token aliases preserve value identity. Reassignment,
different variables, a conditional verification, a possibly unexecuted loop body,
or a caught verification error cannot establish that guarantee. A catch that
returns or throws preserves the guard on the remaining successful path.

`jose.jwtVerify` establishes a guard only when awaited. Callback-based
`jsonwebtoken.verify` and optional calls do not guard a subsequent decode.
Callbacks and nested functions are checked independently; verification of an
outer variable is not assumed to hold when a deferred callback runs.

Direct `console.log/info/debug/warn/error` arguments may decode a token solely
for logging, including a direct claim projection. A stored or returned decode
and a decode passed through another function still require verification.

SHA-256/SHA-512, scrypt, PBKDF2, Argon2, `createCipheriv`, and TLS verification
enabled or left at its default do not match the unsafe sinks. The absence of a
finding does not validate their parameters. Use `crypto.timingSafeEqual` for
secret comparisons with appropriately sized buffers.

The checker runs a local source-flow pass at the JS analyzer's start hook, using
the analyzer's source cache and registered files. Babel is already an engine
dependency; no package or core-engine changes are needed. Both CommonJS and ESM
imports, aliases, destructuring and `node:` module names are recognized. The
usual unbound `jwt`, `jsonwebtoken`, `jose`, `crypto`, `https`, and `tls` receiver
names are supported for snippets; local bindings take precedence.

Function parameters are conservative untrusted boundaries. Request-like roots
(`req`, `request`, `ctx`, `event`, `input`), `process.argv` and `process.env`
also introduce input. Secret names include password, passwd, pwd, secret,
credential, privateKey, apiKey, token, signature, digest and hmac. Hashing a
public literal or a non-secret filename does not trigger password hashing.

Analysis is intraprocedural. It does not resolve custom verification wrappers,
cross-file values, computed dynamic imports, arbitrary mutation in callees, or
promise `.then` success continuations. Loops and switches merge conservatively;
uncertain verification remains reportable. Dynamic TLS options and unknown hash
algorithm names are outside the explicit false/MD5/SHA-1 checks. Parse/read
failures use the engine's exception reporting and must not be interpreted as
successful verification.

Findings use the existing taint output strategy and SARIF 2.1.0, with source and
sink coordinates, CWE messages, and `sinkInfo.checkerId`/`sinkInfo.fsig`.
Configuration-only cipher/TLS findings have a sink trace without an invented
taint source.

Run the dedicated tests and checks from the repository root:

```sh
node node_modules/typescript/bin/tsc --noEmit
node node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
node node_modules/mocha/bin/mocha --require tsx/cjs test/javascript/test-js-jwt-crypto-guard-checker.ts
node node_modules/prettier/bin/prettier.cjs --check \
  src/checker/taint/js/js-jwt-crypto-guard-checker.ts \
  src/checker/taint/js/js-jwt-crypto-guards.ts \
  resource/checker/checker-config.json \
  resource/example-rule-config/rule_config_js_jwt_crypto_guard.json \
  test/javascript/test-js-jwt-crypto-guard-checker.ts \
  docs/guide/js-jwt-crypto-guard-checker.md
```

The suite includes real analyzer CLI runs with the explicit checker ID, both
built-in and configured sinks, JavaScript/TypeScript fixtures, and assertions on
the emitted SARIF. Test fixtures are parsed as source; no JWT or crypto call in
a fixture is executed.

On Node 26, the installed Mocha 8 CLI can fail in its extensionless yargs
dependency. The same suite can be run through Mocha's public programmatic API:

```sh
node --require tsx/cjs -e "const Mocha = require('mocha'); new Mocha().addFile('test/javascript/test-js-jwt-crypto-guard-checker.ts').run(f => { process.exitCode = f ? 1 : 0 })"
```
