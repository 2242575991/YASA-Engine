# Java cryptography and TLS guard checker

`taint_flow_java_crypto_tls_guard` is an opt-in checker for Java and Spring applications. It reports known weak cryptographic choices, externally controlled algorithm selection, predictable security material, hardcoded IVs/salts, and certificate/hostname callbacks that visibly bypass validation. It is deliberately absent from the default checker packs.

## Run

Run from the repository root with dependencies installed:

```sh
node --require tsx/cjs src/main.ts /path/to/java/project \
  --analyzer JavaAnalyzer \
  --checkerIds taint_flow_java_crypto_tls_guard \
  --report logs/crypto-java

node --require tsx/cjs src/main.ts /path/to/spring/project \
  --analyzer SpringAnalyzer \
  --checkerIds taint_flow_java_crypto_tls_guard \
  --ruleConfigFile resource/example-rule-config/rule_config_java_crypto_tls_guard.json \
  --report logs/crypto-spring
```

Reports use the existing `report.sarif` output and SARIF 2.1.0. Each result includes CWE attributes in `sinkInfo.sinkAttribute`, a sink location, and source/configuration-to-sink evidence. Static configuration findings use the literal, callback, or predictable generator as their evidence source. Interprocedural taint findings retain the engine's actual source and argument-passing trace.

The fallback rule object is defined in `java-crypto-tls-guards.ts`. The example JSON contains the identical object; tests check structural equality and require exact whole-document SARIF equality for fallback/configured CLI runs on both analyzers, including graphs, locations, node hashes, and code-flow steps. No fields are removed or normalized for the parity assertion. Explicit sink configuration replaces the default sink list, including an explicitly empty list. Sources and `cryptoTls` policy settings are merged into a private copy for each checker instance.

## Rule matrix

Algorithm names are compared case-insensitively. A stronger configuration elsewhere does not cancel a weak call or hardcoded IV.

| API / pattern                                   | Report                                                                                                                                                        | Recognized safe choice / boundary                                                                    | CWE      |
| ----------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------- | -------- |
| `Cipher.getInstance`                            | DES, DESede/3DES, RC2, RC4/ARCFOUR, Blowfish, bare AES, AES/ECB, RSA/ECB/NoPadding, RSA/ECB/PKCS1Padding; tainted algorithm without a finite strong allowlist | Explicit AES/GCM/NoPadding or AES/CBC/PKCS5Padding; IV handling is checked separately                | 327      |
| `MessageDigest.getInstance`                     | MD2, MD4, MD5, SHA/SHA-1/SHA1; unguarded tainted digest name                                                                                                  | SHA-256, SHA-384, SHA-512, SHA3-256/384/512                                                          | 328      |
| Apache Commons `DigestUtils.md5Hex` / `sha1Hex` | Always, including constant input                                                                                                                              | Other Commons digest helpers are outside this rule                                                   | 328      |
| `SSLContext.getInstance`                        | SSL, SSLv2, SSLv3, TLSv1/TLSv1.0, TLSv1.1; unguarded tainted protocol                                                                                         | TLS, TLSv1.2, TLSv1.3                                                                                | 295, 327 |
| `X509TrustManager.checkServerTrusted`           | Empty body, logging-only body, early successful return before validation, swallowed validation exception                                                      | Delegation/validation helper or a throwing path; unknown helpers are not classified as proven no-ops | 295      |
| `HostnameVerifier.verify` or equivalent lambda  | Every modeled path returns literal `true`                                                                                                                     | Expected-hostname comparison or delegation does not match the unconditional-acceptance rule          | 295      |
| `java.util.Random` / `Math.random`              | Predictable output assigned/returned in a security-named context or supplied as an IV, salt, or key                                                           | `SecureRandom`; ordinary simulation/dice/sample use is quiet                                         | 330      |
| `IvParameterSpec` / `GCMParameterSpec`          | Hardcoded string bytes, literal byte arrays, or zero-initialized buffers                                                                                      | Buffer filled by `SecureRandom.nextBytes` before use                                                 | 329      |
| `PBEParameterSpec` / `PBEKeySpec`               | Hardcoded salt argument                                                                                                                                       | SecureRandom-filled salt                                                                             | 329      |
| `SecretKeySpec`                                 | Predictable random key bytes                                                                                                                                  | SecureRandom-filled key bytes                                                                        | 330      |

Only the algorithm argument is considered for `getInstance` overloads; the provider argument does not suppress a finding. A bare `AES` choice is reported because it leaves the mode implicit. Explicit CBC is accepted for this algorithm-choice rule; this does not establish authentication, padding-oracle resistance, or correct protocol design.

## Architecture and guard proofs

The checker extends the existing Java taint checker, reuses main/Spring/default entrypoint collection, and emits findings through the existing taint output strategy. No shared analyzer, parser, output, or default-pack files are changed.

For each compile unit, a separate UAST analysis resolves explicit/wildcard imports, qualified names, local declarations, and named/anonymous callback owners. It indexes unsafe constants and callbacks before symbolic execution, so configuration bugs do not require a tainted argument or a reachable controller entrypoint. Local abstract values retain finite strings, source provenance, buffer state, concrete random-generator type, and predictable-output origins. Straight-line buffer aliases share state; branch joins merge possible values conservatively.

At a crypto call, a guard is accepted only when the value is proven to belong to a finite list of recognized strong algorithms. Recognized conditions include literal string `equals`/`equalsIgnoreCase`, disjunctions of those comparisons for the same variable, and `Set.of`/`List.of` containing only literal values followed by `contains`. A rejecting branch must exit with `return` or `throw`, or the sink must be inside the accepted branch. For example:

```java
String algorithm = request.getParameter("algorithm");
if (!Set.of("AES/GCM/NoPadding", "AES/CBC/PKCS5Padding").contains(algorithm)) {
    throw new SecurityException("Unsupported algorithm");
}
Cipher.getInstance(algorithm);
```

Prefix checks, a check on another value, a late check, a nonterminating rejection branch, or a reassignment do not establish that proof. Known weak members of an allowlist are still reported. Unknown values at a join remain unknown. Loop-carried writes are widened before evaluating the loop body. Exception handlers and unsupported switch/loop joins do not establish new allowlist proofs. Nested functions receive their own environment. Mutable field initializers cannot establish a stable strong-algorithm proof for another method.

The sink hook also checks YASA's actual argument taint for helper-method flows that cannot be resolved locally. Default return sources include servlet `getParameter`/`getHeader` for both `javax` and `jakarta`, plus `System.getenv`; standard Java/Spring entrypoint source collection remains available.

The Java invocation map can omit constructor sinks, and `JavaAnalyzer` clones entrypoint closures using `tmpTableCopyUnit`. The checker preserves relevant methods by their AST `FunctionDefinition` identity and wraps only that analyzer instance's `matchSinkCacheMap.has/get`. Cloned closures therefore retain sink reachability without disabling pruning globally. Overloads and same-line methods remain distinct AST objects.

## Conservative boundaries

- This is a configuration/taint checker, not a cryptographic security proof. Quiet output does not establish secure key management, sufficient entropy, correct certificates, unique nonces, or complete chain verification.
- Finite local assignments, simple string concatenation, byte-array literals, and ordinary `nextBytes` buffer aliases are modeled. Arbitrary string transformations, helper-returned constants, reflective calls, custom providers, cross-file constant resolution, concurrency, and complex heap aliases are outside the local proof.
- Unknown untainted algorithm names are not automatically reported. Tainted algorithm coverage beyond local sources depends on the existing engine's call resolution and propagation limits.
- Trust-manager analysis reports successful paths that visibly perform no validation. An unknown helper is treated as possible validation to avoid labelling an opaque implementation as a proven no-op. Calls that silently ignore validation results, reflection, and complex exception/control-flow behavior require manual review.
- Hostname verification checks identify unconditional acceptance. A custom hostname comparison is not a substitute for certificate-chain validation, which this rule does not infer.
- Security-context names such as token, nonce, salt, IV, key, secret, password, and credential are heuristic evidence for PRNG use. Explicit IV/salt/key constructors provide additional context. A predictable value hidden behind an unrelated name or custom API can be missed; a security-like name can require review.
- Guard policy arrays are configuration data. Extending a strong allowlist changes suppression behavior and should be reviewed alongside the application's provider/protocol requirements.

## Verification

`test/java/test-java-crypto-tls-guard-checker.ts` parses actual Java UAST for the rule matrix, guards, reassignments, aliases, callbacks, static imports, type shadowing, and cloned-entrypoint pruning. Enum checks are limited to parser unit tests because the baseline Java callgraph collector can hang on enum CLI fixtures. Real CLI tests run both analyzers in fallback and configured modes, assert all five CWE attributes (including IV/salt CWE-329), check source/sink evidence, and compare the complete SARIF documents exactly.

To invoke Mocha programmatically through the required TypeScript loader:

```sh
node --require tsx/cjs -e "const M=require('mocha');const m=new M({timeout:240000});m.addFile('test/java/test-java-crypto-tls-guard-checker.ts');m.run(n=>{process.exitCode=n?1:0})"
```

Validation artifacts and all generated fixtures/reports live under the gitignored `logs/pr52-validation-artifacts` directory. Run `npx tsc --noEmit`, `npx tsc -p tsconfig.change-impact.json --noEmit`, Prettier on the six changed files, and `git diff --check` as additional gates. On Windows PowerShell with script execution disabled, use the equivalent `npx.cmd` launcher.
