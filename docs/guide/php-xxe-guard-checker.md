# PHP XML external entity guard checker

`taint_flow_php_xxe_guard` reports untrusted PHP input reaching XML parsing without proven hardening. Findings use the existing taint output strategy, include `PhpXXE` and `CWE-611` sink attributes, and retain source and sink locations in SARIF 2.1.0.

## Run

Select this opt-in checker directly:

```sh
node --require tsx/cjs src/main.ts /path/to/php/project --language php --checkerIds taint_flow_php_xxe_guard --report report/php-xxe
```

The built-in fallback covers all supported sinks. To select the supplied rules explicitly, append:

```sh
--ruleConfigFile resource/example-rule-config/rule_config_php_xxe_guard.json
```

The checker reuses PHP superglobal, request-getter, and framework entrypoint sources. It adds file entrypoints when framework entrypoints are unavailable and clears stale PHP control-transfer signals before each independent entrypoint. `ONLY_CUSTOM` entrypoint mode continues to use the caller's source and entrypoint configuration. The checker does not impose a finding count limit.

## Parsing inputs

Positions are zero based. Taint in an unrelated argument, such as the `xml_parse` parser handle, does not produce a finding.

| API                     | Untrusted input | LIBXML options |
| ----------------------- | --------------- | -------------- |
| `DOMDocument::loadXML`  | 0 (`source`)    | 1              |
| `DOMDocument::load`     | 0 (`source`)    | 1              |
| `simplexml_load_string` | 0 (`data`)      | 2              |
| `simplexml_load_file`   | 0 (`filename`)  | 2              |
| `new SimpleXMLElement`  | 0 (`data`)      | 1              |
| `XMLReader::XML`        | 0 (`source`)    | 2              |
| `XMLReader::open`       | 0 (`uri`)       | 2              |
| `xml_parse`             | 1 (`data`)      | None           |

Static and instance XMLReader calls, global-qualified names, PHP function-name case insensitivity, imported class aliases, and named arguments are recognized. Known receiver types prevent unrelated objects' `loadXML` methods from matching.

## Guard policy

Suppression requires both proof that entity/DTD resolution is disabled and a hardening pattern that dominates the parsing call. The checker recognizes:

- `LIBXML_NONET` with no dangerous or unknown option bits.
- A preceding `libxml_disable_entity_loader(true)` with no intervening reset or unknown configuration-changing call.
- A preceding `libxml_set_external_entity_loader(null)` under the compatibility policy described below.
- Case-insensitive rejection of both `<!DOCTYPE` and `<!ENTITY` for the actual in-memory XML input. The rejecting path must return, throw, or exit. Parsing in the opposite branch is also recognized.

For example:

```php
if (stripos($xml, '<!DOCTYPE') !== false || stripos($xml, '<!ENTITY') !== false) {
    return;
}
$document = new DOMDocument();
$document->loadXML($xml);
```

`LIBXML_NOENT`, `LIBXML_DTDLOAD`, `LIBXML_DTDVALID`, and `LIBXML_DTDATTR` force a finding for tainted input. `LIBXML_NONET` does not neutralize these options. The same override applies to enabled `substituteEntities`, `resolveExternals`, and XMLReader `SUBST_ENTITIES`, `LOADDTD`, or `VALIDATE` properties. These options have external entity implications documented in the [PHP LIBXML constants reference](https://www.php.net/manual/en/libxml.constants.php).

The analysis tracks straight-line flag variables, numeric masks, bitwise operations, compound assignments, parser object identity, and aliases. A false property assignment can clear that property on a uniquely identified object. Unknown options and ambiguous alias resets retain the finding. XMLReader properties enabled after `XML`/`open` and before the first `read`/`close` also invalidate suppression, following the [documented XMLReader property ordering](https://www.php.net/manual/en/xmlreader.setparserproperty.php).

The checker retains findings for loader re-enabling, late hardening, wrong-variable checks, non-terminating rejection branches, reassigned inputs, case-sensitive token searches, truthy `stripos` checks, nonzero search offsets, and string replacement. Checking a filename or URI for declaration text does not inspect the XML contents loaded from that resource.

### Compatibility policy and limits

The required `libxml_set_external_entity_loader(null)` pattern is a project compatibility suppression. PHP's API distinguishes the resolver argument from a resolver callback that returns null; the latter explicitly rejects entity resolution. A null resolver argument removes the custom loader. This suppression assumes the project's default libxml configuration is hardened. Confirm that assumption for the deployed PHP/libxml version. See the [loader API](https://www.php.net/manual/en/function.libxml-set-external-entity-loader.php) and [loader getter behavior](https://www.php.net/manual/en/function.libxml-get-external-entity-loader.php). Explicit dangerous options still force a report under this checker's policy.

Guard proofs are intraprocedural. A sibling function's hardening does not prove that it ran before the sink. Unknown helper calls invalidate process-wide loader evidence and argument proofs. Loops, switches, and exception control flow conservatively discard hardening evidence, so they can produce additional findings. Receiver discovery uses syntax available in PHP UAST; unresolved generic `load`/`open` calls, dynamic dispatch, and unavailable dependency bodies remain subject to the underlying analyzer's modeling. `xml_parse` follows the requested guard policy even though its parser API has no LIBXML options parameter.

## Verification

```sh
node node_modules/typescript/bin/tsc --noEmit
node node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
node node_modules/prettier/bin/prettier.cjs --check src/checker/taint/php/php-xxe-guard-checker.ts src/checker/taint/php/php-xxe-guards.ts resource/example-rule-config/rule_config_php_xxe_guard.json docs/guide/php-xxe-guard-checker.md test/php/test-php-xxe-guard-checker.ts
node node_modules/mocha/bin/mocha --require tsx/cjs test/php/test-php-xxe-guard-checker.ts
```

The suite parses PHP with the real parser and launches the real analyzer using `--checkerIds taint_flow_php_xxe_guard` for both fallback and example rules. It compares individual safe/unsafe cases, validates source-to-sink SARIF flows, and checks untainted inputs and argument selection. Fixtures contain parser calls and ordinary input markers; they do not execute PHP or resolve external entities. Temporary files stay beneath this worktree's `report/` and are removed after the suite.

If a shared Mocha 8 CLI encounters an extensionless yargs/CommonJS compatibility error on Node 26, run the same suite through Mocha's public API:

```sh
node --require tsx/cjs -e "const Mocha=require('mocha'); const suite=new Mocha({reporter:'dot',timeout:180000}); suite.addFile('test/php/test-php-xxe-guard-checker.ts'); suite.run(failures=>{process.exitCode=failures?1:0});"
```
