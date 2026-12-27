# JS/TS deserialization, XXE and dynamic RegExp guards

`taint_flow_js_deser_xxe_guard` is an opt-in local AST flow checker for
`JavaScriptAnalyzer`. It reports CWE-502, CWE-611 and CWE-1333 through the existing
SARIF 2.1.0 writer. Enable it explicitly; no checker pack changes are required.

## Run

```sh
npx tsx src/main.ts --sourcePath ./application --language javascript \
  --analyzer JavaScriptAnalyzer --checkerIds taint_flow_js_deser_xxe_guard \
  --workerCount 1 --report ./logs/deser-xxe-report
```

For TypeScript, use `--language typescript`. The same checker handles both file
types. To use the shipped example configuration explicitly, add:

```sh
--ruleConfigFile resource/example-rule-config/rule_config_js_deser_xxe_guard.json
```

Omitting that argument uses an identical built-in configuration. The regression
suite compares the complete fallback and explicit-config SARIF documents for both
JavaScript and TypeScript, with more than ten findings in each run.

## Architecture and source policy

The checker runs once at the analyzer's start hook, after preprocessing. It scans
only files already present in `analyzer.fileManager`, taking source text from the
analyzer cache when available. The existing TypeScript parser dependency supplies
the AST for both languages. This requires no changes to parsing, symbolic
execution, source/sink core code, or output strategies.

The guard module tracks local assignments, CommonJS/ESM imports, destructuring,
object and boolean aliases, option mutations, spreads, conditional branches,
rejecting early returns/throws, Set/Map membership and switch cases. Forks preserve
object identity, so a mutation through an alias changes the options or collection
seen at a later sink. A write replaces earlier escape/allowlist facts. An unknown
call receiving a mutable object or collection invalidates its contents. Loop
writes invalidate carried guard facts before the body is inspected.

By default, every function parameter is a conservative untrusted source. Named
request/context roots, `process`, `location`, and configured request read calls
also introduce input. Sources propagate through expressions, aggregate values and
unknown call results. This intentionally includes functions whose callers are
unknown. The `deserXxeGuard` configuration contains `sourceRoots`, `sourceCalls`,
`taintParameters` and `sinks`; changing these changes the analysis. It does not use
the generic taint engine's rule selectors or sanitizer IDs.

Each finding carries its CWE, checker ID, sink kind and canonical library call in
`sinkInfo`, with a source-to-sink code flow, encoded file URI and one-based report
coordinates. Equivalent paths to the same sink/CWE are deduplicated. There is no
finding-count cap. This is a local abstract analysis, so its code flow records
source provenance and the sink rather than an interprocedural execution trace.

## Sinks and guard decisions

| Family                             | Reported calls/configuration                                                                                                                          | Suppressed patterns                                                                                                   |
| ---------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------- |
| CWE-502 executable deserialization | `node-serialize.unserialize`, `serialize-to-js.deserialize`, `cryo.parse`, `funcster.deepDeserialize`, tainted `eval`                                 | Constant payloads; unrelated same-named methods; shadowed builtins                                                    |
| CWE-502 legacy YAML                | `js-yaml.load`/`loadAll`, `yaml.load`, unsafe/default or unknown schema                                                                               | `safeLoad`/`safeLoadAll`, `JSON.parse`, explicit `JSON_SCHEMA`, `CORE_SCHEMA` or `FAILSAFE_SCHEMA`, constant payloads |
| CWE-611 libxmljs/libxmljs2         | `parseXml`/`parseXmlString` with enabled or untrusted `noent` or `dtdload`; untrusted option objects                                                  | Defaults, omitted expansion flags, or explicit disabled flags; safe overrides after a spread                          |
| CWE-611 XML integration policy     | `xml2js.parseString`/`parseStringPromise`, `fast-xml-parser.parse`, including `Parser`/`XMLParser` instances, with explicit external resolution flags | Defaults and ordinary `processEntities` settings                                                                      |
| CWE-1333 pattern injection         | `new RegExp(input)` and `RegExp(input)`, including constructor aliases                                                                                | Complete escaping, constant patterns, finite strict allowlists, or RE2                                                |

For XML integration policy, recognized explicit flags are `noent`, `dtdload`,
`externalEntities`, `resolveExternalEntities`, `loadExternalDtd` and
`allowExternalEntities`. These are application/integration policy signals: their
presence is not evidence that a particular stock `xml2js` or `fast-xml-parser`
version supports external resolution. In particular, the
[xml2js documentation](https://github.com/Leonidas-from-XIV/node-xml2js#options)
does not document a generic external-entity switch, and fast-xml-parser's
[option builder](https://github.com/NaturalIntelligence/fast-xml-parser/blob/master/src/xmlparser/OptionsBuilder.js)
distinguishes ordinary entity processing options. The checker does not equate
`processEntities: true` with XXE and does not perform a package-version audit.

YAML defaults deliberately follow the requested legacy js-yaml v3 policy. Modern
js-yaml versions have different schema behavior. This rule cannot infer the
installed package version and may conservatively flag a modern default `load`.

## Safe versus bypass matrix

| Guard or pattern                                                          | Decision | Reason                                                        |
| ------------------------------------------------------------------------- | -------- | ------------------------------------------------------------- |
| `JSON.parse(input)` or `yaml.safeLoad(input)`                             | Suppress | Data-only parser calls are outside executable sinks           |
| `yaml.load(input, {schema: yaml.JSON_SCHEMA})`                            | Suppress | Explicit supported safe schema                                |
| Safe schema overwritten through an option alias or a later unknown spread | Report   | Effective schema is unsafe or unknown                         |
| `noent: false`, `dtdload: false`, `nonet: true`                           | Suppress | External expansion and DTD loading are disabled               |
| `noent: true` with `nonet: true`                                          | Report   | A network restriction alone does not disable entity expansion |
| Boolean or object alias enabling expansion                                | Report   | Aliases preserve effective option values                      |
| `escapeStringRegexp(input)` or `lodash.escapeRegExp(input)`               | Suppress | Recognized complete pattern escaping                          |
| Exact global metacharacter replacement with a literal backslash plus `$&` | Suppress | Every regex metacharacter is escaped                          |
| Missing `g`, incomplete character class, or wrong replacement text        | Report   | Replacement does not establish complete escaping              |
| Removing only `*` or checking input length                                | Report   | Neither establishes literal-pattern semantics                 |
| Constant Set/Map membership with a rejecting branch                       | Suppress | Only finite known keys can reach the sink                     |
| Map lookup whose values are all constant                                  | Suppress | Selection cannot introduce a dynamic pattern                  |
| Mutated/tainted collection or a nonterminating rejection branch           | Report   | Membership does not prove a finite constant input             |
| Strict equality alternatives or a switch with a rejecting default         | Suppress | All reaching alternatives are constants                       |
| Loose equality, missing switch default, or reassignment after a guard     | Report   | A strict constant constraint is absent at the sink            |
| Locally shadowed escape helper                                            | Report   | Helper names alone do not prove a sanitizer                   |

Unknown local helper implementations are not inferred as sanitizers, and dynamic
module loading, cross-file value propagation, reflection/proxies, prototype
mutation and arbitrary interprocedural control flow are outside this local model.
Conservative parameter sources and loop invalidation can produce findings in
code that a whole-program proof could establish as safe. Suppression of a constant
regex only addresses pattern injection; it does not prove its runtime complexity.

## Validation

The tests in `test/js/test-js-deser-xxe-guard-checker.ts` inspect AST decisions for
both languages, verify the exact registration anchor after `antql_hasproperty`,
assert fallback/example configuration identity, and launch the real CLI four
times to compare complete SARIF reports and expected sink coordinates/CWEs.
Generated fixtures, reports and logs stay in gitignored
`logs/pr54-validation-artifacts` and never execute the fixture applications.

```sh
npx tsc --noEmit
npx tsc -p tsconfig.change-impact.json --noEmit
node -r tsx/cjs -e "const Mocha=require('mocha'); const m=new Mocha({timeout:240000}); m.addFile('test/js/test-js-deser-xxe-guard-checker.ts'); m.run(n=>{process.exitCode=n?1:0})"
npx prettier --check src/checker/taint/js/js-deser-xxe-guard-checker.ts src/checker/taint/js/js-deser-xxe-guards.ts resource/checker/checker-config.json resource/example-rule-config/rule_config_js_deser_xxe_guard.json test/js/test-js-deser-xxe-guard-checker.ts docs/guide/js-deser-xxe-guard-checker.md
git diff --check
```
