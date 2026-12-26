# PHP SSRF guard checker (CWE-918)

Enable `--checkerPackIds taint-flow-php-ssrf-guard` or
`--checkerIds taint_flow_php_ssrf_guard` with `--language php`.
The optional example rules are in
`resource/example-rule-config/rule_config_php_ssrf_guard.json`.
The same sink set is built in, so the checker also works without that file.
Existing default PHP packs and shared analyzer behavior are unchanged.

```sh
node -r tsx/cjs src/main.ts /path/to/php-project \
  --language php --checkerPackIds taint-flow-php-ssrf-guard \
  --report /path/to/report
```

The checker reuses PHP superglobal, framework getter, custom source and
entrypoint taint tracking. It also analyzes PHP file bodies. Findings use the
existing taint trace and deduplication pipeline and include `CWE-918` as the
sink attribute. There is no checker-specific finding limit.

Covered destinations are argument 0 of `curl_init`, `file_get_contents`,
`fopen`, `fsockopen`, `stream_socket_client`, `get_headers`, `getimagesize`,
`wp_remote_get`, `wp_remote_post` and `wp_remote_request`; argument 2 of
`curl_setopt` only for `CURLOPT_URL`; and argument 0 of `SimpleXMLElement`
when its third argument enables URL mode (an unknown flag remains reportable).
Guzzle `Client::request` uses argument 1 and `get`/`post` use argument 0.
Symfony `HttpClient::request` uses argument 1, including a client returned by
`HttpClient::create()`. Laravel `Http::get`/`post` use argument 0 and `send`
uses argument 1. Imported aliases, locally constructed clients and available
runtime receiver types are supported. Unrelated methods named `get`, `post`
or `request` are not treated as HTTP clients.

The AST proof recognizes these destination restrictions before the sink:

- Strict `in_array($parts['scheme'], ['http', 'https'], true)` and strict
  host membership, or an exact `===` host comparison, for `$parts = parse_url($url)`.
  Direct `parse_url($url, PHP_URL_HOST/PHP_URL_SCHEME)` extractions also work.
  Failed checks must return, throw, exit or die. A sink inside a branch whose
  condition establishes both restrictions is also recognized.
- `gethostbyname` of the same parsed host, checked with `FILTER_VALIDATE_IP`
  and both `FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE`, plus the
  HTTP(S) scheme restriction. Redirects must explicitly be disabled for the
  same cURL handle before its `CURLOPT_URL` assignment. Both `curl_setopt`
  and a literal `curl_setopt_array` can establish this redirect setting.
  A selected `ip`/`ipv6` field of a `dns_get_record` result is also recognized;
  checking the whole DNS result array is not sufficient. `wp_safe_remote_get`
  is recognized as an alternative transport protection when paired with the
  same public-IP and scheme checks. Its unguarded use remains reportable.
- A fixed HTTP(S) origin with a slash after the authority, followed only by
  literal text and individual `rawurlencode`/`urlencode` calls. Encoding an
  entire attacker-controlled URL is not a destination proof.

```php
<?php
$url = $_GET['url'];
$parts = parse_url($url);
if (!in_array($parts['scheme'], ['http', 'https'], true)) { return; }
if (!in_array($parts['host'], ['api.example.com'], true)) { return; }
file_get_contents($url);
```

`FILTER_VALIDATE_URL` alone, a textual prefix, a substring check, loose
membership, nonterminating checks and checks after the sink do not establish
these proofs. Reassigning the URL or a dependency invalidates previous facts;
different URLs, scopes and cURL handles cannot share guard evidence.
Unknown branches and mutations retain findings conservatively. Loop and
exception control flow are deliberately not treated as general CFG proofs.
Reference assignments and unmodeled calls receiving a validated variable
invalidate the local proof. Separate calls producing URL values never share
guard evidence. IP filter options that allow nullable failure do not establish
the public-IP proof. Loop reachability still follows the underlying analyzer.
Dynamic dispatch, arbitrary helper validators, complex option arrays and
application-specific client wrappers can therefore produce findings that
need manual review. Example sink rules document the supported built-in
destinations; this checker does not broaden them to arbitrary configured methods.

Suppression describes a recognized source-code pattern, not a guarantee of
network isolation. Host allowlists still depend on trusted DNS and endpoint
configuration. A preflight DNS check does not pin the address used by the
transport and cannot prevent DNS rebinding or validate every result in a
multi-address response. Production defenses should bind validation to the
actual connected address, cover IPv4 and IPv6 and enforce destination and
redirect policy at the transport or egress boundary.

Tests parse PHP into real UAST nodes without executing the PHP or making
outbound network requests. Run the dedicated suite with the repository's
Mocha/tsx loader; run both TypeScript configurations and Prettier as well.

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs -e "const Mocha = require('mocha'); const suite = new Mocha({timeout:60000}); suite.addFile('test/php/test-php-ssrf-guard-checker.ts'); suite.run(failures => { process.exitCode = failures ? 1 : 0; });"
node ./node_modules/typescript/bin/tsc --noEmit
node ./node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
```
