# Extended JS/TS enterprise and Node.js RuleConfig packs, batch 8

This opt-in extension adds exactly **60 new rules**: two packs of **6 sources, 18 sinks and 6 return-value sanitizers** each. Both use `taint_flow_js_input` with `JavaScriptAnalyzer`, which parses JavaScript and TypeScript. Enable the `sanitizer` checker to attach contextual evidence. The four additions require no changes to shared checker registries, manifests, analyzer code or existing examples.

## Complete 60-rule inventory

Argument indices are zero based. All sources use `TaintSource`, `scopeFile: "all"` and `scopeFunc: "all"`. All sinks use `FuncCallTaintSink`. Every sanitizer uses `FunctionCallSanitizer`, `SANITIZER.FILTER_BY_FUNCTIONCALL`, `args: ["0"]` and `argNum: 1`. Sanitizer IDs are local to their pack and are accepted only by the explicitly listed sink contexts.

### Node/server: 30 rules

File: `resource/example-rule-config/rule_config_js_node_server_ext8.json`.

| #   | Kind      | Selector                 | Arguments / scope                     | Attribute / sanitizer ID and context                                                                                               |
| --- | --------- | ------------------------ | ------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| N01 | Source    | `req.originalUrl`        | all files/functions                   | Express original URL before router rewriting                                                                                       |
| N02 | Source    | `req.hostname`           | all files/functions                   | Express hostname derived from request/proxy headers                                                                                |
| N03 | Source    | `ctx.request.rawBody`    | all files/functions                   | Koa raw body supplied by body-parser middleware                                                                                    |
| N04 | Source    | `request.raw.headers`    | all files/functions                   | Fastify underlying Node request headers                                                                                            |
| N05 | Source    | `request.info.referrer`  | all files/functions                   | Hapi referrer header                                                                                                               |
| N06 | Source    | `request.info.host`      | all files/functions                   | Hapi request host                                                                                                                  |
| N07 | Sink      | `fs.open`                | `0`                                   | `NodejsPathTraversal`; accepts `ext8.node.posix-basename`, `ext8.node.win32-basename`                                              |
| N08 | Sink      | `fs.opendir`             | `0`                                   | `NodejsPathTraversal`; accepts `ext8.node.posix-basename`, `ext8.node.win32-basename`                                              |
| N09 | Sink      | `fs.readdir`             | `0`                                   | `NodejsPathTraversal`; accepts `ext8.node.posix-basename`, `ext8.node.win32-basename`                                              |
| N10 | Sink      | `fs.stat`                | `0`                                   | `NodejsPathTraversal`; accepts `ext8.node.posix-basename`, `ext8.node.win32-basename`                                              |
| N11 | Sink      | `fs.watch`               | `0`                                   | `NodejsPathTraversal`; accepts `ext8.node.posix-basename`, `ext8.node.win32-basename`                                              |
| N12 | Sink      | `fs.createWriteStream`   | `0`                                   | `NodejsPathTraversal`; accepts `ext8.node.posix-basename`, `ext8.node.win32-basename`                                              |
| N13 | Sink      | `child_process.execFile` | `0`                                   | `NodejsCommandSelection`; no sanitizer accepted                                                                                    |
| N14 | Sink      | `child_process.fork`     | `0`                                   | `NodejsModuleSelection`; no sanitizer accepted                                                                                     |
| N15 | Sink      | `net.connect`            | `0`                                   | `NodejsSSRF`; no sanitizer accepted                                                                                                |
| N16 | Sink      | `net.createConnection`   | `0`                                   | `NodejsSSRF`; no sanitizer accepted                                                                                                |
| N17 | Sink      | `dns.resolve4`           | `0`                                   | `NodejsDnsTarget`; no sanitizer accepted                                                                                           |
| N18 | Sink      | `dns.lookup`             | `0`                                   | `NodejsDnsTarget`; no sanitizer accepted                                                                                           |
| N19 | Sink      | `tls.connect`            | `0`                                   | `NodejsSSRF`; no sanitizer accepted                                                                                                |
| N20 | Sink      | `vm.Script`              | `0`                                   | `NodejsCodeInjection`; no sanitizer accepted                                                                                       |
| N21 | Sink      | `worker_threads.Worker`  | `0`                                   | `NodejsWorkerModuleSelection`; no sanitizer accepted                                                                               |
| N22 | Sink      | `response.write`         | `0`                                   | `NodejsHTMLTextOutput`; accepts `ext8.node.html-escaper`, `ext8.node.bun-html`, `ext8.node.lodash-html`, `ext8.node.html-entities` |
| N23 | Sink      | `response.end`           | `0`                                   | `NodejsHTMLTextOutput`; accepts `ext8.node.html-escaper`, `ext8.node.bun-html`, `ext8.node.lodash-html`, `ext8.node.html-entities` |
| N24 | Sink      | `h.response`             | `0`                                   | `NodejsHTMLTextOutput`; accepts `ext8.node.html-escaper`, `ext8.node.bun-html`, `ext8.node.lodash-html`, `ext8.node.html-entities` |
| N25 | Sanitizer | `path.posix.basename`    | input `0`, return value, one argument | `ext8.node.posix-basename`: POSIX basename transformation; filesystem path review only                                             |
| N26 | Sanitizer | `path.win32.basename`    | input `0`, return value, one argument | `ext8.node.win32-basename`: Windows basename transformation; filesystem path review only                                           |
| N27 | Sanitizer | `htmlEscaper.escape`     | input `0`, return value, one argument | `ext8.node.html-escaper`: HTML text escaping                                                                                       |
| N28 | Sanitizer | `Bun.escapeHTML`         | input `0`, return value, one argument | `ext8.node.bun-html`: Bun HTML text escaping                                                                                       |
| N29 | Sanitizer | `lodash.escape`          | input `0`, return value, one argument | `ext8.node.lodash-html`: Lodash HTML text escaping                                                                                 |
| N30 | Sanitizer | `htmlEntities.encode`    | input `0`, return value, one argument | `ext8.node.html-entities`: html-entities default HTML special-character encoding                                                   |

### Web/data: 30 rules

File: `resource/example-rule-config/rule_config_js_web_data_ext8.json`.

| #   | Kind      | Selector                         | Arguments / scope                     | Attribute / sanitizer ID and context                                                                           |
| --- | --------- | -------------------------------- | ------------------------------------- | -------------------------------------------------------------------------------------------------------------- |
| W01 | Source    | `document.URL`                   | all files/functions                   | Browser document URL                                                                                           |
| W02 | Source    | `document.referrer`              | all files/functions                   | Browser referrer URL                                                                                           |
| W03 | Source    | `window.location.href`           | all files/functions                   | Browser current URL                                                                                            |
| W04 | Source    | `message.data`                   | all files/functions                   | MessageEvent payload                                                                                           |
| W05 | Source    | `operation.variables`            | all files/functions                   | GraphQL operation request variables                                                                            |
| W06 | Source    | `resolveInfo.variableValues`     | all files/functions                   | GraphQLResolveInfo variable values                                                                             |
| W07 | Sink      | `sequelize.literal`              | `0`                                   | `NodejsSqlInjection`; accepts `ext8.web.sqlstring-literal`, `ext8.web.sequelize-literal`                       |
| W08 | Sink      | `knex.whereRaw`                  | `0`                                   | `NodejsSqlInjection`; accepts `ext8.web.sqlstring-literal`, `ext8.web.sequelize-literal`                       |
| W09 | Sink      | `knex.orderByRaw`                | `0`                                   | `NodejsSqlInjection`; accepts `ext8.web.sqlstring-literal`, `ext8.web.sequelize-literal`                       |
| W10 | Sink      | `knex.havingRaw`                 | `0`                                   | `NodejsSqlInjection`; accepts `ext8.web.sqlstring-literal`, `ext8.web.sequelize-literal`                       |
| W11 | Sink      | `dataSource.query`               | `0`                                   | `NodejsSqlInjection`; accepts `ext8.web.sqlstring-literal`, `ext8.web.sequelize-literal`                       |
| W12 | Sink      | `repository.query`               | `0`                                   | `NodejsSqlInjection`; accepts `ext8.web.sqlstring-literal`, `ext8.web.sequelize-literal`                       |
| W13 | Sink      | `Prisma.raw`                     | `0`                                   | `NodejsSqlInjection`; accepts `ext8.web.sqlstring-literal`, `ext8.web.sequelize-literal`                       |
| W14 | Sink      | `User.find`                      | `0`                                   | `NodejsQuerySelectorInjection`; accepts `ext8.web.mongoose-filter`                                             |
| W15 | Sink      | `User.aggregate`                 | `0`                                   | `NodejsUntrustedAggregation`; no sanitizer accepted                                                            |
| W16 | Sink      | `redis.eval`                     | `0`                                   | `NodejsRedisScriptInjection`; no sanitizer accepted                                                            |
| W17 | Sink      | `redis.sendCommand`              | `0`                                   | `NodejsRedisCommandSelection`; no sanitizer accepted                                                           |
| W18 | Sink      | `Handlebars.precompile`          | `0`                                   | `NodejsTemplateInjection`; no sanitizer accepted                                                               |
| W19 | Sink      | `Mustache.render`                | `0`                                   | `NodejsTemplateInjection`; no sanitizer accepted                                                               |
| W20 | Sink      | `pug.compile`                    | `0`                                   | `NodejsTemplateInjection`; no sanitizer accepted                                                               |
| W21 | Sink      | `ejs.compile`                    | `0`                                   | `NodejsTemplateInjection`; no sanitizer accepted                                                               |
| W22 | Sink      | `document.writeln`               | `0`                                   | `NodejsHTMLTextOutput`; accepts `ext8.web.handlebars-html`, `ext8.web.mustache-html`, `ext8.web.entities-utf8` |
| W23 | Sink      | `element.insertAdjacentHTML`     | `1`                                   | `NodejsHTMLTextOutput`; accepts `ext8.web.handlebars-html`, `ext8.web.mustache-html`, `ext8.web.entities-utf8` |
| W24 | Sink      | `range.createContextualFragment` | `0`                                   | `NodejsHTMLTextOutput`; accepts `ext8.web.handlebars-html`, `ext8.web.mustache-html`, `ext8.web.entities-utf8` |
| W25 | Sanitizer | `Handlebars.escapeExpression`    | input `0`, return value, one argument | `ext8.web.handlebars-html`: Handlebars plain-string HTML text escaping                                         |
| W26 | Sanitizer | `Mustache.escape`                | input `0`, return value, one argument | `ext8.web.mustache-html`: Mustache default HTML text escaping                                                  |
| W27 | Sanitizer | `entities.escapeUTF8`            | input `0`, return value, one argument | `ext8.web.entities-utf8`: entities UTF-8 HTML escaping                                                         |
| W28 | Sanitizer | `sqlstring.escape`               | input `0`, return value, one argument | `ext8.web.sqlstring-literal`: MySQL-compatible SQL literal encoding; connection-mode assumptions apply         |
| W29 | Sanitizer | `sequelize.escape`               | input `0`, return value, one argument | `ext8.web.sequelize-literal`: Sequelize instance SQL literal encoding for its configured dialect               |
| W30 | Sanitizer | `mongoose.sanitizeFilter`        | input `0`, return value, one argument | `ext8.web.mongoose-filter`: Returned Mongoose query-filter object; never aggregation pipelines                 |

## Modeling boundaries and sanitizer evidence

The JS checker retains findings when a sanitizer matches and serializes the evidence in `matchedSanitizerTags`. A tag is contextual analysis evidence, not an automatic suppression or proof that the application is secure. Removing all sanitizer definitions must preserve every tainted fixture case and remove its tags. Removing all configured sources must remove all flows.

At the pinned engine base, each of the six captured sanitizer-return cases emits **two raw SARIF findings**, with respectively one and two copies of the same sanitizer ID. Each emits one untagged finding with sanitizer definitions removed. The tests preserve and assert this exact multiplicity and repeated evidence; they do not deduplicate or rewrite SARIF. Thus each pack produces **138 / 0 / 132 raw findings**, covering 132 tainted cases and 24 clean controls. This existing analyzer behavior is a reporting limitation; the rule additions do not change it.

- Filesystem rules inspect argument 0. Basename tags describe a path transformation. A trusted parent directory, rejection of empty/`.`/`..` names, the correct platform separator semantics, and symlink/race controls still matter. These tags never apply to HTML output, command/module selection or outbound network calls.
- `net.connect`, `net.createConnection` and `tls.connect` model the options-object overload in argument 0. The fixtures place the tainted host inside that object. Other positional overloads need their own rules. `child_process.execFile` tracks executable selection, and `fork`/`Worker` track module selection; these APIs do not all invoke a shell. `new vm.Script` and `new worker_threads.Worker` exercise real constructor matching.
- HTML tags apply to plain HTML text emitted by the listed response/DOM methods. They do not validate URL schemes, JavaScript/CSS contexts, template source, SQL or filesystem paths. Treat response methods as HTML sinks only in routes that emit HTML; JSON or plain-text response policies require separate review.
- `htmlEntities.encode` is matched only in its one-argument default mode; `html-entities` options that retain special characters are outside this model. Handlebars helpers must receive ordinary strings rather than trusted/SafeString wrappers; customized Mustache escaping is outside the model. `Bun.escapeHTML` requires the Bun runtime in an application; the analyzer itself runs under Node.
- SQL helper tags describe an ordinary string scalar encoded as a returned quoted literal used in a query such as `"SELECT " + escaped`. Object, array, raw/trusted wrapper and custom coercion inputs are outside this contract. The tags do not authorize dynamic SQL identifiers, arbitrary query fragments or a different SQL dialect. `sqlstring.escape` assumes its documented MySQL connection mode; `sequelize.escape` assumes a configured Sequelize instance and matching dialect. Prefer the query API's parameter bindings in application code.
- `mongoose.sanitizeFilter` is modeled through its captured return value at `User.find`. It does not sanitize aggregation pipelines, authorize the query, or support `$where`/trusted operator bypasses. The API also mutates its argument at runtime; this pack deliberately supplies return-value evidence only, so discarding the return has no modeled tag.
- `response`, `h`, `dataSource`, `repository`, `User`, `redis`, `element`, `range`, `message`, `operation` and `resolveInfo` are documented receiver conventions. Configure matching source bindings/receiver spellings for an application. `User` represents a Mongoose model; `redis` follows node-redis command signatures. Library namespace spellings are literal selectors; this pack does not claim automatic coverage of all import aliases or every overload.

The helper contracts are documented by [html-entities](https://github.com/mdevils/html-entities), [entities](https://github.com/fb55/entities), [Handlebars](https://handlebarsjs.com/api-reference/utilities.html), [Bun](https://bun.sh/guides/util/escape-html), [Mongoose](<https://mongoosejs.com/docs/api/mongoose.html#Mongoose.prototype.sanitizeFilter()>), and [SqlString](https://github.com/mysqljs/sqlstring).

## Seven-way historical deduplication

The audit reads **all 97 JSON files** in the seven references, across every language, plus all pre-existing JSON examples in the current checkout. The historical union contains **1,862 unique projections**. PR63 adds **108 unique projections** from its 60 rules, with zero intersections with history and zero internal collisions. Historical references naturally share baseline rules; the no-collision guarantee concerns the new PR63 rules against their complete union.

Each callable rule produces independent JSON-encoded tuples `["kind", kind, fsig]` and `["callee", calleeType ?? "", fsig]`; each property source produces `["source", path]`. Including the default/empty receiver makes the callee projection stricter than a nonempty-type-only check and catches reuse across rule kinds. Arguments, attributes, scopes, checker IDs, language and receiver type changes cannot evade the kind/signature projection. JSON tuple encoding avoids delimiter ambiguity.

The inventory digest is SHA-256 of sorted unique projection strings joined with LF, with no trailing LF. The content digest uses the same digest function over `basename:SHA256(normalized UTF-8 text)` for every file; BOM is removed and CRLF is normalized to LF. These are reproducible audit digests, not Git object hashes.

| Reference                                              | Files | Unique projections | Inventory SHA-256                                                  | Content SHA-256                                                    |
| ------------------------------------------------------ | ----: | -----------------: | ------------------------------------------------------------------ | ------------------------------------------------------------------ |
| baseline: `worktrees/baseline`                         |    11 |               1324 | `b76572ecd8b328b09a9ff85a9f919e28d9dbaa5023bd3b036721aadb7fb84ab9` | `f1db1cb4e6fdf5860277b4eb7d0d3c64bf19c1382f989f99da372b76af22830c` |
| PR4: `git show 1ca2046:resource/example-rule-config/…` |    12 |               1350 | `04f03eed1101667ebefa4f3eb32828eb8fe2a2a1f98ff058be8bb6f0a40b18de` | `46ec96356077d7790c6c68f5865752025c4ff17fe184cf3efdfa47fe386a188a` |
| PR29: `worktrees-wave12/pr29`                          |    14 |               1373 | `7f359be67a539da6bbde5a29ba146ee2b95f2dbad8bf582372840872826e7bb0` | `00b1f5689e3f9b5fac05d6828bb4824b4f76070a83cd06c32f4fecc33cce8789` |
| PR36: `worktrees-wave14/pr36`                          |    15 |               1440 | `b22f9a0de25c79a0f4a1b3fffdec1f18f383b00ddd00d3a8afa84d388cea5921` | `8428aff82e570628a2d7da728344e3ad80c11d2a1477206654401c142715cd8b` |
| PR43: `worktrees-wave16/pr43`                          |    15 |               1441 | `8acfe3a9639c219956fdc0e3bf380d1127ca414b28c374191c84474506cc907b` | `e7748c1708d9d1f1c69090e6bdf95894744ed0e3026a42f61d624311af9e3cd9` |
| PR51: `worktrees-wave18/pr51`                          |    15 |               1444 | `b761f2d53532a684dcd01c6ce0bc278b49e8c162d2eb70bd8b1de51c4d55dd65` | `1cb94c7ec08831f58bfdfeac143de6f70d4fb7b87c1ef53346e7e1bfd96a648c` |
| PR55: `worktrees-wave19/pr55`                          |    15 |               1441 | `8dd0549ae11244a2fb0dae17cc508d59ae27627bf7d69cd40e77acd07ad40fb7` | `bc0f5d6e94a4e32fee2a7e727d5c23e544299851a14e3560ddd7eacb97ba458e` |

The test embeds the complete baseline selector snapshot, per-reference additions/removals, file manifests and both digests. It verifies all seven portable snapshots even when the historical directories or PR4 commit are unavailable. When live references exist, every live JSON supplements the snapshot union; missing recorded selectors/files fail. `YASA_REQUIRE_ALL_REFERENCES=1` makes all seven live references mandatory. PR4 is read with `git ls-tree` and `git show`, without a checkout or writes.

Discovery defaults to two directories above the checkout. Override the common location with `YASA_PR63_REFERENCE_ROOT`, or individual repository roots with `YASA_BASELINE_ROOT`, `YASA_PR29_ROOT`, `YASA_PR36_ROOT`, `YASA_PR43_ROOT`, `YASA_PR51_ROOT` and `YASA_PR55_ROOT`. Explicit missing directories fail; unavailable implicit references fall back to their complete snapshots. Live additions are always audited rather than filtered to JS files.

## Exact validation commands

Run in the isolated PR63 checkout. On Windows use `npx.cmd` to avoid PowerShell script-execution policy conflicts. The dependency junction is temporary; its target is the already-installed shared dependency directory.

```powershell
$pr63Root = (Get-Location).Path
$pr63Artifacts = Join-Path $pr63Root 'logs/pr63-validation-artifacts'
New-Item -ItemType Directory -Force -Path $pr63Artifacts | Out-Null
$pr63Dependencies = Join-Path (Resolve-Path ../..).Path 'YASA-Engine/node_modules'
New-Item -ItemType Junction -Path (Join-Path $pr63Root 'node_modules') -Target $pr63Dependencies
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
$env:YASA_REQUIRE_ALL_REFERENCES = '1'
node --require tsx/cjs -e "const Mocha = require('mocha'); const runner = new Mocha({ reporter: 'dot' }); runner.addFile('test/rules-basic-handler/test-extended-js-enterprise-ruleconfigs-batch8.ts'); runner.run((failures) => { process.exitCode = failures ? 1 : 0 });"
npx.cmd prettier --check resource/example-rule-config/rule_config_js_node_server_ext8.json resource/example-rule-config/rule_config_js_web_data_ext8.json test/rules-basic-handler/test-extended-js-enterprise-ruleconfigs-batch8.ts docs/guide/extended-js-enterprise-ruleconfigs-batch8.md
git diff --check
```

The installed Mocha 8 CLI reaches an incompatible extensionless yargs module under Node 26.13.1. The command above uses the real Mocha runner and `tsx/cjs` directly, avoiding that CLI bootstrap. It executes the same suite and returns a nonzero exit status for failures. On a compatible Node version, `npx mocha --require tsx/cjs --reporter dot test/rules-basic-handler/test-extended-js-enterprise-ruleconfigs-batch8.ts` is the equivalent CLI command.

Each pack generates **156 inert source files**: 108 raw source/sink pairs, 18 literal-output controls with unrelated tainted values present, six captured sanitizer returns, six wrong-context returns, six discarded returns, six calls outside the one-argument contract, and six sanitized-constant controls. Exactly 78 files are JS and 78 are TS. Fixtures are never executed as applications and make no real filesystem, network, process or database calls. The suite validates RuleConfig loading, selector matching and analyzer taint/tag behavior; helper runtime correctness and framework integration require application tests. Fixture basenames have an unambiguous common prefix because the existing custom-entrypoint fallback uses substring matching.

The suite runs three fresh CLI processes per pack with full traces, external rules enabled and default rules disabled. The only ablations are removing `sources` or removing sanitizer definitions; checker IDs, sinks, entrypoints and fixture files remain identical. It checks successful exit, one completed summary, all 156 entrypoints, exact finding multiplicity per file, sink selector/attribute, exact source/sink lines, SARIF 2.1.0 code flows, and sanitizer ID/type/scenario/location/snippet.

These are the exact underlying CLI commands, replayable after the suite creates the project and configurations:

```powershell
$pr63Root = (Get-Location).Path
foreach ($pr63Pack in @('node_server', 'web_data')) {
  $pr63Run = (Get-Content -Raw "logs/pr63-validation-artifacts/$pr63Pack-latest.json" | ConvertFrom-Json).directory
  foreach ($pr63Variant in @('production', 'without-sources', 'without-sanitizers')) {
    $pr63Output = Join-Path $pr63Run $pr63Variant
    node --require tsx/cjs "$pr63Root/src/main.ts" --configFilePath "$pr63Output/cli.json" --ruleConfigFile "$pr63Output/rules.json" --entrypointMode ONLY_CUSTOM --report "$pr63Output" --intermediate-dir "$pr63Output/intermediate" "$pr63Run/project"
  }
}
```

CLI arguments, working directory, configurations, fixtures, SARIF, diagnostics, measurements, loader logs and portable/live audit results are retained under the gitignored `logs/pr63-validation-artifacts`. Each run has an exact machine-readable `command.json`.

## Measured validation

Environment: Windows, Node.js 26.13.1; real `JavaScriptAnalyzer`, Mocha 8 with `tsx/cjs`.

| Pack          | Entrypoints per scan | JS / TS | Clean controls | Production findings (tagged) | Sources removed | Sanitizers removed | CLI duration ms: production / no sources / no sanitizers |
| ------------- | -------------------: | ------: | -------------: | ---------------------------: | --------------: | -----------------: | -------------------------------------------------------- |
| `node_server` |                  156 | 78 / 78 |             24 |                     138 (12) |               0 |                132 | 14789 / 14239 / 14002                                    |
| `web_data`    |                  156 | 78 / 78 |             24 |                     138 (12) |               0 |                132 | 14253 / 13666 / 14497                                    |

Verification results: **382 Mocha tests passed** with all seven live references required; both required TypeScript checks and the additional strict typecheck of the new test passed; both real production-loader checks passed. All clean controls have zero findings in production and sanitizer-removal scans; source-removal scans produce zero findings for every case.

The clean-control result is measured only for the specified fixtures and is not an application-wide false-positive rate. Sanitized flows are retained with tags by this checker, so they are not counted as clean controls.

## Cleanup and delivery

Before committing, remove only this checkout's dependency junction and any root `report/` directory. Leave validation artifacts under ignored logs. Verify exactly four added files and zero modified existing files. Export the single commit with `git format-patch -1 --stdout --no-signature --no-stat`, and run `git apply --check --index` from the baseline checkout; that dry run does not apply the patch or alter its index.

本批次新增 60 条 JS/TS 规则，分为 Node 服务端与 Web/数据访问两包；每包 6 条来源、18 条汇点、6 条上下文返回值净化规则。测试同时读取七组历史参考并校验完整便携快照，执行六次真实 CLI 扫描。净化标签作为复核证据保留，不能替代应用场景、安全参数绑定或路径边界检查。
