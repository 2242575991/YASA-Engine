# PHP crypto, TLS, and cookie guard checker

`taint_flow_php_crypto_tls_guard` is an opt-in PHP UAST checker for explicit unsafe configuration and security-sensitive weak hashes or randomness. It runs through `PhpAnalyzer`, including function bodies without a configured entrypoint. Existing checker packs do not enable it.

```sh
node --require tsx/cjs src/main.ts /path/to/php/project \
  --analyzer PhpAnalyzer \
  --checkerIds taint_flow_php_crypto_tls_guard \
  --report logs/php-crypto-tls-report
```

Add `--ruleConfigFile resource/example-rule-config/rule_config_php_crypto_tls_guard.json` to use the example policy. It is identical to the built-in fallback; scanning the same project produces exactly equal SARIF 2.1.0 reports in both modes. A clean scan writes an empty `report.sarif`. Findings identify the CWE in the message and `sinkInfo.attribute` and locate the unsafe call. There is no checker-level finding cap.

## Rules

| CWE     | Reported patterns                                                                                                                                                                                                           | Safe alternatives / suppression                                                                                            |
| ------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------- |
| CWE-295 | `curl_setopt` / `curl_setopt_array` disabling `CURLOPT_SSL_VERIFYPEER` / `CURLOPT_SSL_VERIFYHOST`; stream `ssl.verify_peer` / `ssl.verify_peer_name` disabled; Guzzle constructor or known-client request `verify => false` | Peer verification enabled and host verification `2`; stream verification enabled; Guzzle verification enabled or a CA path |
| CWE-327 | Case-insensitive `des-*`, `rc2-*`, `rc4`, `bf-*`, or `aes-*-ecb` in `openssl_encrypt` / `openssl_decrypt`; `mcrypt_encrypt`                                                                                                 | Strong ciphers such as `aes-256-gcm` / `aes-256-cbc` with a `random_bytes` IV                                              |
| CWE-328 | `md5`, `sha1`, or `hash('md5'/'sha1', ...)` in a password, secret, or token context; an untrusted `hash` algorithm without a strict strong allowlist                                                                        | `password_hash` with `PASSWORD_DEFAULT` / `PASSWORD_ARGON2ID`, `hash('sha256', ...)`, or a recognized dominating allowlist |
| CWE-330 | `rand`, `mt_rand`, `lcg_value`, or `uniqid` flowing to tokens, CSRF nonces, session IDs, keys, or salts                                                                                                                     | `random_bytes` / `random_int`; ordinary nonsecurity counters, layout randomness, and labels                                |
| CWE-614 | `setcookie` / `setrawcookie` explicitly disabling `secure` or `httponly`, through positional arguments, named arguments, or an options array                                                                                | Both flags enabled; omitted flags are outside this explicit-configuration rule                                             |

Disabled flags include literal `false` and numeric `0`. Local aliases and nested array assignments are resolved. Multiple unsafe flags in one call produce one finding for that CWE. A secure call does not suppress an independent unsafe call.

## Contexts and guards

Weak hashes and PRNG return values are tracked through local assignments and expression wrappers. Security contexts include variable/property names, array keys, security-named return functions, and cookie names. Camel case and underscore names such as `$passwordHash`, `$csrfNonce`, `$sessionId`, `$apiKey`, and `$salt` are recognized. A nonsecurity `md5($file)` checksum is not reported merely because MD5 appears.

Request superglobals, `filter_input`, and function parameters are treated as potentially untrusted when selecting a hash algorithm. Function parameters are conservative entrypoint candidates, without requiring shared taint-engine changes.

```php
$algorithm = $_GET['algorithm'];
if (!in_array($algorithm, ['sha256', 'sha512'], true)) {
    throw new InvalidArgumentException('Unsupported algorithm');
}
$digest = hash($algorithm, $secret); // suppressed by the terminating guard
```

The checker recognizes strict `in_array(..., true)` membership and strict `===` / `!==` comparisons against strong algorithms. Facts are confined to the protected branch or continuation after a terminating rejection. Conjunctions and disjunctions preserve only guaranteed facts. Reassignment invalidates validation; loose membership tests, weak allowlist members, unchecked results, unrelated variables, and nonterminating rejections do not suppress an unsafe algorithm. Possible unsafe values from either side of an `if` remain candidates after branches join.

## Configuration

The external JSON is an array of rules selected by `checkerIds`. `phpCryptoTlsGuard` supports partial overrides of the example policy:

```json
[
  {
    "checkerIds": ["taint_flow_php_crypto_tls_guard"],
    "phpCryptoTlsGuard": {
      "enabledCWEs": ["CWE-295", "CWE-614"]
    }
  }
]
```

The complete example defines cURL and stream options, known Guzzle classes, weak cipher regular expressions, weak hash functions/algorithms, strong hash allowlists, PRNG functions, cookie functions, and the security-context regular expression. Names use the canonical spelling in that file; cipher expressions are case insensitive. Malformed values, unknown options, and invalid regular expressions are rejected. An empty `enabledCWEs` list explicitly disables findings.

## Scope and limits

This pass performs intraprocedural AST analysis, separate from interprocedural taint execution. It does not execute PHP, prove cryptographic strength, validate IV entropy or length, check all TLS settings, infer arbitrary client factories, or establish the security of an otherwise unreported program. Guzzle matching requires its qualified class, an imported alias, or a known local client receiver; unrelated `verify` arrays and similarly named object methods are not TLS sinks. Imported classes are resolved at file scope. Dynamic calls, reflection, namespace shadowing, complex reference aliasing, and application-specific validators can require manual review. Unknown function wrappers conservatively retain local weak-value provenance. The requested `httponly` configuration is reported under CWE-614 together with `secure`.

## Validation

```sh
node node_modules/typescript/bin/tsc --noEmit
node node_modules/typescript/bin/tsc -p tsconfig.change-impact.json --noEmit
node --require tsx/cjs node_modules/mocha/bin/mocha test/php/test-php-crypto-tls-guard-checker.ts
node node_modules/prettier/bin/prettier.cjs --check \
  src/checker/taint/php/php-crypto-tls-guard-checker.ts \
  src/checker/taint/php/php-crypto-tls-guards.ts \
  resource/checker/checker-config.json \
  resource/example-rule-config/rule_config_php_crypto_tls_guard.json \
  test/php/test-php-crypto-tls-guard-checker.ts \
  docs/guide/php-crypto-tls-guard-checker.md
git diff --check
```

If the host Node version cannot load the installed Mocha CLI's legacy yargs entrypoint, use the same Mocha suite through its API:

```sh
node --require tsx/cjs -e "const Mocha = require('mocha'); const suite = new Mocha({ timeout: 120000 }); suite.addFile('test/php/test-php-crypto-tls-guard-checker.ts'); suite.run(failures => { process.exitCode = failures ? 1 : 0 })"
```

The test suite uses the real PHP parser, checks vulnerable and safe examples, verifies guard invalidation and scope, exercises uncapped results, and spawns the real CLI for exact full-report fallback/example parity, empty-report parity, and external-policy selection. CLI fixtures, logs, and reports stay under gitignored `logs/pr56-validation-artifacts`.
