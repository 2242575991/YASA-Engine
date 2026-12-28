# Go crypto and deserialization guard checker

Select `taint_flow_go_crypto_deser_guard` explicitly. It is absent from default checker packs.

```sh
node --require tsx/cjs src/main.ts \
  --sourcePath ./go-project --language golang \
  --checkerIds taint_flow_go_crypto_deser_guard \
  --uastSDKPath ./deps --report ./report/go-crypto
```

The built-in policy and
`resource/example-rule-config/rule_config_go_crypto_deser_guard.json` contain identical defaults.
Add `--ruleConfigFile resource/example-rule-config/rule_config_go_crypto_deser_guard.json`
to use the external policy. A matching entry uses the checker-specific
`goCryptoDeserGuard` object; copy the complete example before changing it.
Arrays replace the fallback arrays, including an intentionally empty array.
An unrelated rule configuration leaves this checker's fallback active.

| CWE     | Reported operations                                                                                                                                                             |
| ------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| CWE-327 | `crypto/des.NewCipher`, `NewTripleDESCipher`, `crypto/rc4.NewCipher`; `crypto/tls.Config.MinVersion` set to SSL 3.0, TLS 1.0 or TLS 1.1, including numeric values 0x0300–0x0302 |
| CWE-328 | `crypto/md5.New/Sum`, `crypto/sha1.New/Sum`                                                                                                                                     |
| CWE-330 | `math/rand.Int/Intn/Int63/Read/New` feeding a security-named variable, field, argument use or function; local function aliases and generators are followed                      |
| CWE-502 | `encoding/gob.NewDecoder(...).Decode(...)` receiving HTTP request bodies or network-connection input without a recognized confinement or authentication guard                   |

Imports, aliases, dot imports and lexical shadowing determine package identity.
A local object named `md5`, an unrelated package named `rand`, and
`crypto/rand` do not match weak standard-library imports. Modern SHA-256/SHA-512,
AES plus GCM, TLS 1.2/TLS 1.3, and JSON decoders produce no findings by themselves.
A nearby strong operation does not suppress a separate weak one.

Security names are camel-case/underscore word matches against `securityNames`,
including token, secret, key, nonce, password, salt, OTP, session, CSRF and
credential. Ordinary sampling, simulation, jitter and backoff are quiet unless
their output reaches such a use. Names are a local heuristic: unnamed security
uses can be missed, and a function named `generateToken` is treated as security
code. An explicit `nonSecurityFunctions` entry can identify a reviewed policy
boundary:

```json
{
  "name": "simulateToken",
  "reason": "Public deterministic board-game counters; never credentials."
}
```

Put these entries in the complete policy's `nonSecurityFunctions` array.
Names match exactly within each file, so use a narrowly named function.
A nonempty reason is mandatory. The boundary suppresses PRNG findings only.

Gob suppression follows the decoded input through local aliases and reader
wrappers. It requires either:

- A positive, statically known `io.LimitReader` or `http.MaxBytesReader` limit,
  no larger than `maxDecodeBytes` (default 1 MiB), plus a concrete destination.
  An interface destination, negative/zero/unknown limit, unrelated bounded
  reader or limit applied on only one path does not qualify.
  Concrete destinations include scalars, typed arrays and local structs with
  visible fields. Ambiguous empty declarations in UAST stay unconfined.
- A successful payload-authentication predicate on that same payload, either
  within its true branch or after its failure branch returns. The default is
  import-resolved `crypto/ed25519.Verify` with payload argument index 1.
  Merely calling the predicate, checking a different payload, or checking after
  decoding does not qualify.

An application's reviewed boolean authentication predicate can be configured
as `{"function":"example/policy.VerifyPayload","payloadArgument":0}` in
`authenticationGuards`. Argument indexes are zero based. Only add a predicate
whose true result authenticates those exact bytes. Unknown helper names are
not trusted. Fresh reads and unknown transformations create separate payload
identities; plain aliases and supported reader wrappers preserve identity.

The checker performs a local UAST walk at compile-unit preprocessing and uses
the startup hook as an idempotent fallback. It inspects function bodies even
when the engine has no discovered entrypoint. Assignments and local decoder
variables are tracked; branches retain only guards valid on every surviving
path. It does not execute Go, resolve arbitrary helper bodies, or prove a
cryptographic protocol secure. Confinement is a review policy, not a guarantee
that gob cannot allocate excessively. Prefer explicit schemas and an
appropriate format at untrusted boundaries. Imported destination types,
reflection, complex aliasing, mutable fields and loops have limited modeling;
unknown/untyped HTTP-reader parameters are not automatically network sources.
TLS defaults, maximum versions, cipher-suite selection and missing
`MinVersion` are outside this checker's scope.

Findings use the existing taint output strategy and SARIF version 2.1.0,
including source/sink locations and `sinkInfo.checkerId`, `sinkInfo.cwe`,
and `sinkInfo.sinkRule`. There is no ten-result cap. Duplicate visits to the
same compile unit are suppressed.

Run the focused suite with a real `uast4go` parser:

```sh
YASA_GO_CRYPTO_DESER_UAST_SDK=/path/to/uast4go \
  node node_modules/mocha/bin/mocha --require tsx/cjs \
  test/go/test-go-crypto-deser-guard-checker.ts
```

Policy-only tests always run. Parser-dependent tests explicitly skip when no
parser is available; a supplied but invalid SDK path fails. Fixtures, parser
output, CLI logs and SARIF comparison evidence stay under the gitignored
`logs/pr57-validation-artifacts` directory. The CLI test compares the complete
fallback and external-policy SARIF documents and also verifies that a custom
policy changes the results.
