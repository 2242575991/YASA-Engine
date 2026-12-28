# Extended JS/TS cloud-runtime and framework RuleConfig packs, batch 11

These two opt-in packs add 60 rules to `taint_flow_js_input`: 12 property sources, 36 argument-specific sinks and 12 contextual return-value sanitizers. Each pack contains exactly 6 sources, 18 sinks and 6 sanitizers. They use the existing production rule loaders and require no checker registration changes.

The cloud/runtime pack covers AWS, GCP, Azure, Deno, Socket.IO, WebSocket, gRPC, Electron, browser automation and Node HTTP/2, inspector, cluster and terminal output. The framework/storage/browser pack covers Next.js, Nuxt, SvelteKit, Remix, Astro, Apollo subscription context, MikroORM, Drizzle, Postgres.js, Elasticsearch, ClickHouse, ioredis, Nunjucks, Eta, LiquidJS and browser HTML insertion/parsing.

## Complete inventory

Arguments are zero-based. All property sources use `scopeFile: "all"` and `scopeFunc: "all"`. Sanitizers use input argument `0`, exactly one argument (`argNum: 1`), `FunctionCallSanitizer`, and `SANITIZER.FILTER_BY_FUNCTIONCALL`; evidence attaches to the captured return value. Receiver spellings below are literal application conventions, not automatic type or import-alias recognition.

### Cloud, edge and runtime: 30 rules

File: `resource/example-rule-config/rule_config_js_cloud_runtime_ext11.json`.

| #   | Kind      | Selector                               | Arguments / scope                       | Attribute or ID                 | Contract / accepted sanitizer IDs                                                                                                  |
| --- | --------- | -------------------------------------- | --------------------------------------- | ------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| C01 | Source    | `event.pathParameters`                 | all files/functions                     | —                               | AWS API Gateway route parameters                                                                                                   |
| C02 | Source    | `cloudEvent.data`                      | all files/functions                     | —                               | GCP/Eventarc CloudEvent payload                                                                                                    |
| C03 | Source    | `context.bindingData`                  | all files/functions                     | —                               | Azure Functions v3 trigger binding data                                                                                            |
| C04 | Source    | `socket.handshake.auth`                | all files/functions                     | —                               | Socket.IO client authentication payload                                                                                            |
| C05 | Source    | `socket.handshake.query`               | all files/functions                     | —                               | Socket.IO client handshake query                                                                                                   |
| C06 | Source    | `Deno.args`                            | all files/functions                     | —                               | Deno command-line arguments                                                                                                        |
| C07 | Sink      | `s3.GetObjectCommand`                  | `0`                                     | `NodejsCloudObjectSelection`    | AWS SDK v3 S3 object-key selection; no sanitizer IDs                                                                               |
| C08 | Sink      | `s3.PutObjectCommand`                  | `0`                                     | `NodejsCloudObjectWrite`        | AWS SDK v3 S3 write destination; whole options object; no sanitizer IDs                                                            |
| C09 | Sink      | `storage.bucket`                       | `0`                                     | `NodejsCloudBucketSelection`    | GCP Storage bucket selection; no sanitizer IDs                                                                                     |
| C10 | Sink      | `blobServiceClient.getContainerClient` | `0`                                     | `NodejsCloudContainerSelection` | Azure Blob container selection; no sanitizer IDs                                                                                   |
| C11 | Sink      | `WebSocket`                            | `0`                                     | `NodejsOutboundWebSocketTarget` | ws outbound WebSocket URL; no sanitizer IDs                                                                                        |
| C12 | Sink      | `grpc.Client`                          | `0`                                     | `NodejsGrpcTarget`              | gRPC client target; no sanitizer IDs                                                                                               |
| C13 | Sink      | `io.to`                                | `0`                                     | `NodejsSocketRoomSelection`     | Socket.IO recipient-room authorization review; no sanitizer IDs                                                                    |
| C14 | Sink      | `electron.shell.openExternal`          | `0`                                     | `NodejsExternalNavigation`      | Electron external protocol/URL navigation; no sanitizer IDs                                                                        |
| C15 | Sink      | `webContents.loadURL`                  | `0`                                     | `NodejsEmbeddedNavigation`      | Electron WebContents navigation; no sanitizer IDs                                                                                  |
| C16 | Sink      | `webContents.executeJavaScript`        | `0`                                     | `NodejsCodeInjection`           | Electron script source; no sanitizer IDs                                                                                           |
| C17 | Sink      | `page.goto`                            | `0`                                     | `NodejsBrowserNavigation`       | Puppeteer/Playwright page navigation; query tags require a fixed origin/path; `ext11.cloud.url-component`, `ext11.cloud.url-query` |
| C18 | Sink      | `page.setContent`                      | `0`                                     | `NodejsHTMLContent`             | Puppeteer/Playwright HTML content; `ext11.cloud.entities-text`, `ext11.cloud.html-attribute`                                       |
| C19 | Sink      | `page.evaluate`                        | `0`                                     | `NodejsCodeInjection`           | Puppeteer/Playwright string-expression overload; no sanitizer IDs                                                                  |
| C20 | Sink      | `http2.connect`                        | `0`                                     | `NodejsHttp2Target`             | Node HTTP/2 authority; no sanitizer IDs                                                                                            |
| C21 | Sink      | `http2stream.end`                      | `0`                                     | `NodejsHTMLContent`             | Node HTTP/2 stream serving text/html; `ext11.cloud.entities-text`, `ext11.cloud.html-attribute`                                    |
| C22 | Sink      | `inspector.open`                       | `1`                                     | `NodejsInspectorBinding`        | Node inspector host binding; no sanitizer IDs                                                                                      |
| C23 | Sink      | `cluster.setupPrimary`                 | `0`                                     | `NodejsClusterModuleSelection`  | Node cluster worker module in options.exec; no sanitizer IDs                                                                       |
| C24 | Sink      | `console.warn`                         | `0`                                     | `NodejsTerminalControlOutput`   | Terminal control-character review; not a general log-forgery model; `ext11.cloud.vt-controls`, `ext11.cloud.low-controls`          |
| C25 | Sanitizer | `querystring.escape`                   | input `0`, returned value, one argument | `ext11.cloud.url-component`     | Node default percent-encoding of a query component; fixed HTTPS origin/path                                                        |
| C26 | Sanitizer | `querystring.stringify`                | input `0`, returned value, one argument | `ext11.cloud.url-query`         | Node default query serialization; fixed keys and ordinary string scalar values                                                     |
| C27 | Sanitizer | `entities.encodeNonAsciiHTML`          | input `0`, returned value, one argument | `ext11.cloud.entities-text`     | entities plain HTML-text encoding                                                                                                  |
| C28 | Sanitizer | `xss.escapeAttrValue`                  | input `0`, returned value, one argument | `ext11.cloud.html-attribute`    | js-xss encoding of angle brackets and double quotes; double-quoted inert attribute only                                            |
| C29 | Sanitizer | `util.stripVTControlCharacters`        | input `0`, returned value, one argument | `ext11.cloud.vt-controls`       | Node removal of VT/ANSI control sequences; CR/LF and authorization remain separate                                                 |
| C30 | Sanitizer | `validator.stripLow`                   | input `0`, returned value, one argument | `ext11.cloud.low-controls`      | validator.js one-argument default removes ASCII controls below 32 and 127; excludes C1 controls                                    |

### Framework, storage and browser: 30 rules

File: `resource/example-rule-config/rule_config_js_framework_sink_ext11.json`.

| #   | Kind      | Selector                         | Arguments / scope                       | Attribute or ID                    | Contract / accepted sanitizer IDs                                                                                                    |
| --- | --------- | -------------------------------- | --------------------------------------- | ---------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| F01 | Source    | `nextRequest.nextUrl.pathname`   | all files/functions                     | —                                  | Next.js NextRequest URL pathname                                                                                                     |
| F02 | Source    | `route.query`                    | all files/functions                     | —                                  | Nuxt useRoute query data                                                                                                             |
| F03 | Source    | `event.params`                   | all files/functions                     | —                                  | SvelteKit RequestEvent route parameters                                                                                              |
| F04 | Source    | `loaderArgs.params`              | all files/functions                     | —                                  | Remix loader route parameters                                                                                                        |
| F05 | Source    | `Astro.params`                   | all files/functions                     | —                                  | Astro route parameters                                                                                                               |
| F06 | Source    | `apolloContext.connectionParams` | all files/functions                     | —                                  | Apollo/graphql-ws context connection parameters                                                                                      |
| F07 | Sink      | `NextResponse.rewrite`           | `0`                                     | `NodejsRewriteTarget`              | Next.js rewrite URL; no sanitizer IDs                                                                                                |
| F08 | Sink      | `navigateTo`                     | `0`                                     | `NodejsRedirectTarget`             | Nuxt navigation target; no sanitizer IDs                                                                                             |
| F09 | Sink      | `remix.redirect`                 | `0`                                     | `NodejsRedirectTarget`             | Remix redirect response; no sanitizer IDs                                                                                            |
| F10 | Sink      | `Astro.redirect`                 | `0`                                     | `NodejsRedirectTarget`             | Astro redirect target; no sanitizer IDs                                                                                              |
| F11 | Sink      | `mikroConnection.execute`        | `0`                                     | `NodejsMySQLRawQuery`              | MikroORM SQL connection configured for MySQL; `ext11.framework.mysql-identifier`, `ext11.framework.sql-integer`                      |
| F12 | Sink      | `drizzle.sql.raw`                | `0`                                     | `NodejsMySQLRawQuery`              | Drizzle raw fragment in an application configured for MySQL; `ext11.framework.mysql-identifier`, `ext11.framework.sql-integer`       |
| F13 | Sink      | `postgresClient.unsafe`          | `0`                                     | `NodejsPostgresRawQuery`           | Postgres.js unparameterized query; `ext11.framework.pg-identifier`, `ext11.framework.pg-literal`                                     |
| F14 | Sink      | `elastic.search`                 | `0`                                     | `NodejsSearchQueryString`          | Elasticsearch query_string options; object-level selector; no sanitizer IDs                                                          |
| F15 | Sink      | `clickhouse.query`               | `0`                                     | `NodejsClickHouseRawQuery`         | ClickHouse raw query in options.query; no sanitizer IDs                                                                              |
| F16 | Sink      | `ioredis.call`                   | `0`                                     | `NodejsRedisCommandSelection`      | ioredis command-name selection; no sanitizer IDs                                                                                     |
| F17 | Sink      | `ioredis.defineCommand`          | `1`                                     | `NodejsRedisScriptInjection`       | ioredis Lua source in argument 1 options.lua; no sanitizer IDs                                                                       |
| F18 | Sink      | `nunjucks.compile`               | `0`                                     | `NodejsTemplateInjection`          | Nunjucks template source; no sanitizer IDs                                                                                           |
| F19 | Sink      | `eta.renderString`               | `0`                                     | `NodejsTemplateInjection`          | Eta v3+ instance template source; no sanitizer IDs                                                                                   |
| F20 | Sink      | `liquid.parseAndRender`          | `0`                                     | `NodejsTemplateInjection`          | LiquidJS template source; capabilities depend on configuration; no sanitizer IDs                                                     |
| F21 | Sink      | `element.setHTMLUnsafe`          | `0`                                     | `NodejsHTMLContent`                | Element HTML insertion without sanitizer options; `ext11.framework.xss-text`, `ext11.framework.nunjucks-text`                        |
| F22 | Sink      | `shadowRoot.setHTMLUnsafe`       | `0`                                     | `NodejsHTMLContent`                | ShadowRoot HTML insertion without sanitizer options; `ext11.framework.xss-text`, `ext11.framework.nunjucks-text`                     |
| F23 | Sink      | `Document.parseHTMLUnsafe`       | `0`                                     | `NodejsHTMLContent`                | HTML parsing review; returned document is inert until used; `ext11.framework.xss-text`, `ext11.framework.nunjucks-text`              |
| F24 | Sink      | `domParser.parseFromString`      | `0`                                     | `NodejsHTMLContent`                | DOMParser text/html overload; parsing is not immediate script execution; `ext11.framework.xss-text`, `ext11.framework.nunjucks-text` |
| F25 | Sanitizer | `xss.escapeHtml`                 | input `0`, returned value, one argument | `ext11.framework.xss-text`         | js-xss angle-bracket escaping for ordinary HTML text only; not attribute values                                                      |
| F26 | Sanitizer | `nunjucks.lib.escape`            | input `0`, returned value, one argument | `ext11.framework.nunjucks-text`    | Nunjucks library HTML-text escaping for plain strings                                                                                |
| F27 | Sanitizer | `sqlstring.escapeId`             | input `0`, returned value, one argument | `ext11.framework.mysql-identifier` | MySQL identifier quoting; ordinary string input, no authorization or arbitrary SQL fragments                                         |
| F28 | Sanitizer | `pgFormat.ident`                 | input `0`, returned value, one argument | `ext11.framework.pg-identifier`    | pg-format PostgreSQL identifier quoting; ordinary string input                                                                       |
| F29 | Sanitizer | `pgFormat.literal`               | input `0`, returned value, one argument | `ext11.framework.pg-literal`       | pg-format PostgreSQL scalar literal quoting; ordinary string input                                                                   |
| F30 | Sanitizer | `lodash.toSafeInteger`           | input `0`, returned value, one argument | `ext11.framework.sql-integer`      | Lodash numeric coercion; use only as an unquoted numeric SQL expression                                                              |

## Matching and security boundaries

These rules identify flows for review. A source-to-sink report does not prove exploitation or missing authorization. The checker preserves sanitized flows and adds `matchedSanitizerTags`; it does not suppress findings or prove application safety. Untrusted cloud resource names and Socket.IO rooms require authorization checks, while network/browser targets require scheme, destination and redirect policies.

- `s3`, `grpc`, `electron`, `http2`, `inspector`, `cluster`, `querystring`, `entities`, `xss`, `util` and `validator` are namespace bindings. `WebSocket` is the `ws` constructor. `storage` is a GCP Storage instance and `blobServiceClient` is an Azure BlobServiceClient. `webContents`, `page`, `http2stream` and `io` are the documented instance receivers. Constructor fixtures exercise `new s3.GetObjectCommand`, `new s3.PutObjectCommand`, `new WebSocket` and `new grpc.Client` through the actual analyzer.
- `context.bindingData` follows Azure Functions' Node v3 programming model, not the Node v4 invocation-context shape. `Deno.args` is application input from the invoking environment. Property sources taint the selected property, including its descendants. Next.js, Nuxt, SvelteKit, Remix and Astro sources require the named handler/route bindings. `apolloContext.connectionParams` assumes the application explicitly forwards graphql-ws connection parameters into its Apollo context.
- Cloud SDK option sinks inspect the complete selected argument: S3 command options, `cluster.setupPrimary` options, and the framework Elasticsearch, ClickHouse and ioredis script options. They do not select individual nested fields. The fixtures put taint in `Key`, `exec`, `query.query_string.query`, `query`, and `lua`, respectively. Taint in other fields of those same objects can also produce a review finding. `storage.bucket`, Azure container selection and S3 command construction do not themselves send a request. `io.to` selects a room before emission. The pack does not infer policy checks or subsequent use.
- `inspector.open` selects argument 1 (host), with a fixed port in its positive fixtures. `ioredis.defineCommand` selects argument 1 (options), with Lua source inside that object. Clean controls vary the unselected port/name and retain fixed selected arguments. Other overloads and alternative receiver/import spellings need separate configuration.
- `page.evaluate` models the string-expression overload. Function callbacks and data arguments have different semantics. `page.setContent` and `http2stream.end` are HTML contexts only for pages or streams that serve HTML. Generic bytes, JSON, plain text, and arbitrary method aliases are outside that contract.

The cloud query tags require a fixed trusted HTTPS origin and path. `querystring.escape` is used only after a fixed `?q=` prefix; `querystring.stringify` receives `{ q: input }` and its result follows a fixed `?` prefix. Both use default encoding and ordinary string values. These transformations do not authorize a full URL, validate a destination or sanitize JavaScript source. The [Node querystring API](https://nodejs.org/api/querystring.html) specifies the encoding and default serialization behavior.

For cloud HTML, `entities.encodeNonAsciiHTML` supplies ordinary HTML text encoding. `xss.escapeAttrValue` supplies angle-bracket and double-quote encoding for a double-quoted inert attribute, as exercised by the fixture's fixed `<div title="...">` wrapper. For framework HTML, `xss.escapeHtml` escapes angle brackets for HTML text; it does not escape attribute quotes. `nunjucks.lib.escape` is an exposed library helper with plain-string input; pin/review its library version because it is not the top-level template-rendering API. None of these tags validate JavaScript, CSS, URL schemes, template source, unquoted attributes or attribute names. Contracts follow [entities](https://github.com/fb55/entities), [js-xss source](https://github.com/leizongmin/js-xss/blob/master/lib/default.js), and [Nunjucks source](https://github.com/mozilla/nunjucks/blob/master/nunjucks/src/lib.js).

`element.setHTMLUnsafe`, `shadowRoot.setHTMLUnsafe` and `Document.parseHTMLUnsafe` model the default no-options behavior. Configured browser Sanitizer/Trusted Types policies are not inferred. `domParser.parseFromString` is scoped by convention to its `text/html` overload. Parsing into a detached document is a review boundary rather than immediate script execution; later DOM use matters. [The HTML standard](https://html.spec.whatwg.org/multipage/dynamic-markup-insertion.html) defines these insertion/parsing methods and their default sanitization behavior.

`util.stripVTControlCharacters` provides VT/ANSI-sequence removal evidence, with CR/LF and other log policies left separate. `validator.stripLow` in its one-argument default removes ASCII controls below 32 and 127, including CR/LF, but does not remove all Unicode/C1 control sequences. Neither is an HTML/SQL/code sanitizer or a complete terminal/log safety policy. See [Node util](https://nodejs.org/api/util.html#utilstripvtcontrolcharactersstr) and [validator.js](https://github.com/validatorjs/validator.js#sanitizers).

`mikroConnection` is a MikroORM SQL connection configured for MySQL. The `drizzle.sql.raw` context likewise assumes a MySQL application; it constructs a raw fragment before execution. Only these MySQL contexts accept `sqlstring.escapeId` and `lodash.toSafeInteger`. The former quotes an ordinary string identifier, while the latter yields an unquoted numeric expression. The fixture embeds each in a fixed `SELECT` template, never arbitrary SQL syntax or a quoted string. Identifier escaping does not authorize which table or column may be accessed. [`sqlstring.escapeId`](https://github.com/mysqljs/sqlstring#escaping-query-identifiers), [Lodash numeric conversion](https://lodash.com/docs/4.17.21#toSafeInteger), and [Drizzle raw SQL](https://orm.drizzle.team/docs/sql#sqlraw) define these contracts.

`postgresClient` is a Postgres.js instance. Only its `unsafe` query context accepts `pgFormat.ident` and `pgFormat.literal`, from `pg-format`, for ordinary scalar strings in a matching PostgreSQL identifier or literal position. Neither accepts MySQL quoting, arbitrary fragments, raw/trusted wrappers, custom coercion objects or authorization claims. ClickHouse and Elasticsearch accept none of these SQL tags. Prefer bound parameters for query values; the clean controls pass tainted bound values to fixed MikroORM and Postgres.js query text and tainted Redis keys to a fixed command name. See [pg-format](https://github.com/datalanche/node-pg-format), [Postgres.js](https://github.com/porsager/postgres#unsafe-queries), and [ioredis](https://github.com/redis/ioredis#lua-scripting).

Template-source sinks accept no sanitizer IDs: escaped HTML data is still inappropriate as a trust signal for a template program. Nunjucks and Eta can evaluate template code, while LiquidJS capabilities depend on configured tags, filters and file access. See [Nunjucks API](https://mozilla.github.io/nunjucks/api.html), [Eta](https://github.com/bgub/eta), and [LiquidJS](https://liquidjs.com/api/classes/Liquid.html).

## Eight-way historical audit

The audit reads all 110 historical example JSON files across all languages, not only the added JS packs. Their union contains 1,970 unique projections. The new packs add 108 projections with zero intersections with that union and zero internal collisions. Historical references share baseline selectors; the freshness guarantee concerns the 60 new rules against the entire historical union.

Every callable rule independently contributes JSON tuples `["kind", kind, fsig]` and `["callee", calleeType ?? "", fsig]`; property sources contribute `["source", path]`. The empty receiver participates, so cross-kind signature reuse is also caught. Checker IDs, languages, arguments, attributes, scopes and changed receiver types do not bypass the kind/signature projection. Recursive traversal includes nested rule groups.

Inventory SHA-256 hashes sorted unique JSON-encoded projection strings joined by LF with no trailing LF. Content SHA-256 uses the same sorted-set digest over `basename:SHA256(normalized UTF-8 text)`; normalization removes a BOM and converts CRLF to LF. The test embeds the complete baseline inventory, per-reference additions/removals, file counts and normalized file-content hashes, reconstructs all eight portable inventories, and verifies every digest. Digests are audit identifiers, not Git object IDs.

| Reference                                              | Files | Projections | Inventory SHA-256                                                  | Content SHA-256                                                    |
| ------------------------------------------------------ | ----: | ----------: | ------------------------------------------------------------------ | ------------------------------------------------------------------ |
| baseline: `worktrees/baseline`                         |    11 |        1324 | `b76572ecd8b328b09a9ff85a9f919e28d9dbaa5023bd3b036721aadb7fb84ab9` | `f1db1cb4e6fdf5860277b4eb7d0d3c64bf19c1382f989f99da372b76af22830c` |
| PR4: `git show 1ca2046:resource/example-rule-config/…` |    12 |        1350 | `04f03eed1101667ebefa4f3eb32828eb8fe2a2a1f98ff058be8bb6f0a40b18de` | `46ec96356077d7790c6c68f5865752025c4ff17fe184cf3efdfa47fe386a188a` |
| PR29: `worktrees-wave12/pr29`                          |    14 |        1373 | `7f359be67a539da6bbde5a29ba146ee2b95f2dbad8bf582372840872826e7bb0` | `00b1f5689e3f9b5fac05d6828bb4824b4f76070a83cd06c32f4fecc33cce8789` |
| PR36: `worktrees-wave14/pr36`                          |    15 |        1440 | `b22f9a0de25c79a0f4a1b3fffdec1f18f383b00ddd00d3a8afa84d388cea5921` | `8428aff82e570628a2d7da728344e3ad80c11d2a1477206654401c142715cd8b` |
| PR43: `worktrees-wave16/pr43`                          |    15 |        1441 | `8acfe3a9639c219956fdc0e3bf380d1127ca414b28c374191c84474506cc907b` | `e7748c1708d9d1f1c69090e6bdf95894744ed0e3026a42f61d624311af9e3cd9` |
| PR51: `worktrees-wave18/pr51`                          |    15 |        1444 | `b761f2d53532a684dcd01c6ce0bc278b49e8c162d2eb70bd8b1de51c4d55dd65` | `1cb94c7ec08831f58bfdfeac143de6f70d4fb7b87c1ef53346e7e1bfd96a648c` |
| PR55: `worktrees-wave19/pr55`                          |    15 |        1441 | `8dd0549ae11244a2fb0dae17cc508d59ae27627bf7d69cd40e77acd07ad40fb7` | `bc0f5d6e94a4e32fee2a7e727d5c23e544299851a14e3560ddd7eacb97ba458e` |
| PR63: `worktrees-wave20/pr63`                          |    13 |        1432 | `209958414307b549b16eeec96ab82016cf56adbfe8908b7092857b1cb48f62c8` | `ecba6553a072c65b4e8322ca75cda86a8e8c7fbe0a5a5fba7263a7a57fdb2b1c` |

Historical union SHA-256: `904e80182b8f8c23a28efd163936bfdb05fe70fa2fbb30b16cb566a55eea4512`. New-rule projection SHA-256: `05be6f32734af98e1630a18a5e6fd10bc5d5b18a8fb96f61614a149c19cf0590`.

Live inspection includes every current JSON in all available historical roots, PR4's immutable Git tree, and pre-existing JSON examples in the current checkout. It unions newly discovered live projections with the snapshot and refuses to lose snapshot selectors or file names. Content drift is reported explicitly as `matchesSnapshotContent`; it cannot narrow the dedup audit. With `YASA_REQUIRE_ALL_REFERENCES=1`, any missing live reference fails instead of falling back silently. Without that switch, a normal standalone checkout uses the verified snapshots for unavailable historical roots. The portable test explicitly disables live access and validates the same eight inventories.

The default historical root is two directories above this checkout. Override it with `YASA_PR66_REFERENCE_ROOT`, or use individual `YASA_BASELINE_ROOT`, `YASA_PR29_ROOT`, `YASA_PR36_ROOT`, `YASA_PR43_ROOT`, `YASA_PR51_ROOT`, `YASA_PR55_ROOT`, and `YASA_PR63_ROOT`. Explicitly configured missing roots are errors. PR4 is read only using `git ls-tree` and `git show 1ca2046:...`.

## Real analyzer validation

Each pack is scanned three times through `src/main.ts` and the production `JavaScriptAnalyzer`: unchanged rules, sources removed, and sanitizers removed. Only custom fixture entrypoints are enabled, and defaults are disabled. Each project has 162 entrypoints, split evenly into 81 JavaScript and 81 TypeScript files:

- 108 raw flows covering all six sources against all 18 sinks.
- 24 sanitizer-related flows: six captured returns, six wrong sink contexts (including MySQL/PostgreSQL mismatch), six discarded returns, and six wrong-arity calls.
- 30 clean controls: 18 fixed sink inputs with unrelated taint, six clean sanitizer returns, and six valid overloads with taint in unselected arguments, including bound SQL values.

Fixtures are inert source text read by the analyzer; they are never executed. No SDK, network, shell, Redis, database, browser or Electron operation is performed. SARIF is read directly from the CLI output without manufacturing, filtering or deduplicating results. Every non-clean case asserts exact sink signature/attribute, source/sink file and line, code-flow endpoints, raw finding multiplicity, sanitizer ID/type/scenario and evidence location. Every clean case must have zero findings in production and sanitizer-removed scans. Diagnostics assert all 162 entrypoints completed with no skipped entrypoints and SARIF/summary count agreement.

At the pinned base, each captured sanitizer-return case produces two raw findings: one with one copy of its evidence tag and another with two copies. The sanitizer-removed case produces one untagged finding. Consequently each pack has **138 / 0 / 132** raw findings, including **12 tagged production findings**. This known engine reporting behavior is asserted as emitted and is outside this rule-only change. With no findings, this engine writes no `report.sarif`; the zero-source scan is verified through the completed diagnostic summary and the absence of results, not a fabricated empty SARIF. Nonempty reports must be SARIF **2.1.0**, with one run.

Measured on Windows with Node **v26.13.1**, engine base `eb812a9abfc8faf6fdb41627f3519aa7ce126201`, one worker, 4 GiB child heap limit, and all eight live references required:

| Pack           | Cases (JS / TS) | Clean controls | Production findings / tags | Sources removed | Sanitizers removed | CLI wall time: production / sources removed / sanitizers removed (ms) |
| -------------- | --------------- | -------------: | -------------------------- | --------------: | -----------------: | --------------------------------------------------------------------- |
| cloud_runtime  | 162 (81 / 81)   |             30 | 138 / 12                   |               0 |                132 | 23486 / 21725 / 21003                                                 |
| framework_sink | 162 (81 / 81)   |             30 | 138 / 12                   |               0 |                132 | 20205 / 21319 / 21520                                                 |

Programmatic Mocha: **394 passing, zero failures, zero pending** in 137,446 ms. Across six scans: 972 completed entrypoints, 60 distinct clean controls, 276 production findings, and 264 untagged sanitizer-removed findings. Both `tsc` checks, Prettier on all four added files, and `git diff --check` pass. Timings vary by machine; exact counts and evidence are asserted by the tests.

Artifacts stay under ignored `logs/pr66-validation-artifacts`: `dedup-live.json`, `dedup-portable.json`, loader logs, per-pack `*-latest.json`, fixture projects/case manifests, each scan's exact `command.json`, CLI transcript, `measurement.json`, diagnostics and unmodified SARIF. The suite creates unique per-run directories and never touches historical worktrees. Its custom entrypoint filenames are unambiguous for the base engine's substring filename matcher.

## Exact reproduction commands

Run from the repository root. On Windows PowerShell, use `npx.cmd` when execution policy prevents the `npx.ps1` shim. Reuse the existing dependency installation through a temporary junction; substitute your own dependency directory for the path below. No dependency lockfile or repository configuration changes are needed.

```powershell
New-Item -ItemType Directory -Path logs/pr66-validation-artifacts -Force | Out-Null
New-Item -ItemType Junction -Path node_modules -Target ../../YASA-Engine/node_modules
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
$env:YASA_REQUIRE_ALL_REFERENCES = '1'
@'
const Mocha = require('mocha')
const suite = new Mocha({ reporter: 'spec', timeout: 780000 })
suite.addFile('test/rules-basic-handler/test-extended-js-enterprise-ruleconfigs-batch11.ts')
suite.run(failures => { process.exitCode = failures ? 1 : 0 })
'@ | Set-Content -LiteralPath logs/pr66-validation-artifacts/reproduce.cjs -Encoding UTF8
node --require tsx/cjs logs/pr66-validation-artifacts/reproduce.cjs
npx.cmd prettier --check resource/example-rule-config/rule_config_js_cloud_runtime_ext11.json resource/example-rule-config/rule_config_js_framework_sink_ext11.json test/rules-basic-handler/test-extended-js-enterprise-ruleconfigs-batch11.ts docs/guide/extended-js-enterprise-ruleconfigs-batch11.md
git diff --check
```

After that test creates the projects and configs, replay the exact six CLI invocations using the generated paths. These are the same arguments and working directory recorded in each scan's `command.json`:

```powershell
$repo = (Get-Location).Path
foreach ($pack in @('cloud_runtime', 'framework_sink')) {
  $run = (Get-Content "logs/pr66-validation-artifacts/$pack-latest.json" -Raw | ConvertFrom-Json).directory
  foreach ($mode in @('production', 'without-sources', 'without-sanitizers')) {
    $out = Join-Path $run $mode
    $env:NODE_OPTIONS = '--max-old-space-size=4096'
    Push-Location -LiteralPath $out
    try {
      node --require tsx/cjs "$repo/src/main.ts" --configFilePath "$out/cli.json" --ruleConfigFile "$out/rules.json" --entrypointMode ONLY_CUSTOM --report "$out" --intermediate-dir "$out/intermediate" "$run/project"
      if ($LASTEXITCODE -ne 0) { throw "CLI failed: $pack / $mode" }
    } finally { Pop-Location }
  }
}
```

The generated CLI config sets `language: "javascript"`, `analyzer: "JavaScriptAnalyzer"`, `checkerIds: ["taint_flow_js_input", "sanitizer"]`, `checkerPackIds: []`, `loadDefaultRule: false`, `loadExternalRule: true`, `taintTraceOutputStrategy: "full"`, `loadContextEnvironment: false`, `saveContextEnvironment: false`, `miniSaveContextEnvironment: false`, `workerCount: 1` and `logLevel: "error"`. Each `rules.json` contains the original pack plus the 162 explicit `run` entrypoints; the two ablations change only `sources` or `sanitizers`.

Remove the temporary `node_modules` junction and any checkout-local `report/` before committing. Retain validation artifacts only under ignored `logs/pr66-validation-artifacts`. This change adds exactly two JSON files, this guide and the test suite; it modifies no existing files or shared manifests.
