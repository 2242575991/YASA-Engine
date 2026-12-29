# Extended JS/TS AI-agent and storage/RPC RuleConfigs: batch 14

This change adds 60 rules in two independent example packs and four new files.
Each pack has 6 sources, 18 sinks and 6 contextual return-value sanitizers.
It uses the existing JavaScriptAnalyzer and registered checkers without modifying
the engine, shared registries, historical rules or manifest.

## Complete 60-rule inventory

Arguments are zero-based. Sources are property reads scoped to all files/functions.
Sink arity is unrestricted (`argNum: -1`); sanitizer arity is exactly one.
Sanitizer IDs apply only to the explicitly associated sink context.

### ai_agent: 30 rules

`resource/example-rule-config/rule_config_js_ai_agent_ext14.json`

| #   | Kind      | Path / function signature               | Argument / sanitizer ID                    | Context and purpose                                                                                                                                                              |
| --- | --------- | --------------------------------------- | ------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| A01 | source    | `mcpToolRequest.params.arguments`       | property                                   | MCP tools/call arguments supplied by a remote client                                                                                                                             |
| A02 | source    | `mcpResourceResult.contents`            | property                                   | MCP resource contents returned by a remote server                                                                                                                                |
| A03 | source    | `openaiFunctionCall.arguments`          | property                                   | Model-produced function-call arguments                                                                                                                                           |
| A04 | source    | `anthropicToolUse.input`                | property                                   | Anthropic tool-use input object                                                                                                                                                  |
| A05 | source    | `langchainToolCall.args`                | property                                   | LangChain ToolCall arguments                                                                                                                                                     |
| A06 | source    | `bedrockToolUse.input`                  | property                                   | Amazon Bedrock tool-use input object                                                                                                                                             |
| A07 | sink      | `mcpClient.callTool`                    | `0`                                        | Remote MCP tool invocation; `NodejsAgentToolExecution`; return tags: `ext14.js.ai_agent.tool-call`                                                                               |
| A08 | sink      | `langchainTool.invoke`                  | `0`                                        | LangChain tool invocation; `NodejsAgentToolExecution`; return tags: `ext14.js.ai_agent.tool-call`                                                                                |
| A09 | sink      | `mcpClient.readResource`                | `0`                                        | Remote MCP resource URI selection; `NodejsAgentResourceSelection`; no sanitizer tag                                                                                              |
| A10 | sink      | `isolatedContext.eval`                  | `0`                                        | isolated-vm Context code evaluation; `NodejsAgentSandboxCode`; return tags: `ext14.js.ai_agent.sandbox-source`                                                                   |
| A11 | sink      | `isolate.compileScript`                 | `0`                                        | isolated-vm Isolate script compilation; `NodejsAgentSandboxCode`; return tags: `ext14.js.ai_agent.sandbox-source`                                                                |
| A12 | sink      | `quickjsContext.evalCode`               | `0`                                        | quickjs-emscripten code evaluation; `NodejsAgentSandboxCode`; return tags: `ext14.js.ai_agent.sandbox-source`                                                                    |
| A13 | sink      | `langchainSqlDatabase.run`              | `0`                                        | LangChain SQLDatabase raw SQL; `NodejsAgentRawSql`; return tags: `ext14.js.ai_agent.sql-statement`                                                                               |
| A14 | sink      | `lanceQuery.where`                      | `0`                                        | LanceDB SQL filter predicate; `NodejsAgentRawSql`; return tags: `ext14.js.ai_agent.sql-statement`                                                                                |
| A15 | sink      | `kysely.sql.raw`                        | `0`                                        | Kysely unescaped SQL fragment; `NodejsAgentRawSql`; return tags: `ext14.js.ai_agent.sql-statement`                                                                               |
| A16 | sink      | `duckdbConnection.run`                  | `0`                                        | DuckDB Node connection SQL execution; `NodejsAgentRawSql`; return tags: `ext14.js.ai_agent.sql-statement`                                                                        |
| A17 | sink      | `undiciPool.request`                    | `0`                                        | Undici Pool request path and options; `NodejsAgentOutboundRequest`; return tags: `ext14.js.ai_agent.outbound-request`                                                            |
| A18 | sink      | `ofetch.raw`                            | `0`                                        | ofetch raw-response outbound request; `NodejsAgentOutboundRequest`; return tags: `ext14.js.ai_agent.outbound-request`                                                            |
| A19 | sink      | `gotScraping`                           | `0`                                        | got-scraping outbound URL; `NodejsAgentOutboundRequest`; return tags: `ext14.js.ai_agent.outbound-request`                                                                       |
| A20 | sink      | `execaCommandSync`                      | `0`                                        | Execa command execution with an explicit shell; `NodejsAgentPosixShell`; return tags: `ext14.js.ai_agent.posix-shell-word`                                                       |
| A21 | sink      | `nodePty.spawn`                         | `0`                                        | node-pty executable selection; `NodejsAgentExecutableSelection`; no sanitizer tag                                                                                                |
| A22 | sink      | `pug.compileClient`                     | `0`                                        | Pug client template compilation; `NodejsAgentTemplateSource`; return tags: `ext14.js.ai_agent.template-source`                                                                   |
| A23 | sink      | `eta.compile`                           | `0`                                        | Eta template compilation; `NodejsAgentTemplateSource`; return tags: `ext14.js.ai_agent.template-source`                                                                          |
| A24 | sink      | `squirrelly.compile`                    | `0`                                        | Squirrelly template compilation; `NodejsAgentTemplateSource`; return tags: `ext14.js.ai_agent.template-source`                                                                   |
| A25 | sanitizer | `nodeAgentPolicy.allowedToolInput`      | `0` / `ext14.js.ai_agent.tool-call`        | Application contract: validate the complete tool input against the fixed tool schema and authorization policy; return a new approved value or throw.                             |
| A26 | sanitizer | `nodeAgentPolicy.allowedSandboxSource`  | `0` / `ext14.js.ai_agent.sandbox-source`   | Application contract: return only a source string from an approved finite program set, otherwise throw.                                                                          |
| A27 | sanitizer | `nodeAgentPolicy.allowedSqlStatement`   | `0` / `ext14.js.ai_agent.sql-statement`    | Application contract: return only an approved SQL statement or predicate for the configured database and principal, otherwise throw.                                             |
| A28 | sanitizer | `nodeAgentPolicy.allowedOutboundTarget` | `0` / `ext14.js.ai_agent.outbound-request` | Application contract: validate URL and resolved addresses against an outbound allowlist, including redirects and the configured Pool origin; return an approved target or throw. |
| A29 | sanitizer | `shellQuote.quote`                      | `0` / `ext14.js.ai_agent.posix-shell-word` | shell-quote POSIX quoting of one argument in a fixed command; excludes executable selection, cmd.exe and PowerShell.                                                             |
| A30 | sanitizer | `nodeAgentPolicy.allowedTemplateSource` | `0` / `ext14.js.ai_agent.template-source`  | Application contract: return only a template from an approved finite template set, otherwise throw.                                                                              |

### storage_rpc: 30 rules

`resource/example-rule-config/rule_config_js_storage_rpc_ext14.json`

| #   | Kind      | Path / function signature             | Argument / sanitizer ID                    | Context and purpose                                                                                                                                                                    |
| --- | --------- | ------------------------------------- | ------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| B01 | source    | `awsS3Event.Records`                  | property                                   | AWS S3 notification records, including remote object keys                                                                                                                              |
| B02 | source    | `azureQueueMessage.messageText`       | property                                   | Azure Storage queue message text                                                                                                                                                       |
| B03 | source    | `gcsObjectEvent.name`                 | property                                   | Cloud Storage event object name                                                                                                                                                        |
| B04 | source    | `connectRequest.message`              | property                                   | Connect RPC unary interceptor request message                                                                                                                                          |
| B05 | source    | `trpcResolver.input`                  | property                                   | tRPC resolver input after transport decoding                                                                                                                                           |
| B06 | source    | `grpcUnaryCall.request`               | property                                   | grpc-js unary server request payload                                                                                                                                                   |
| B07 | sink      | `s3.DeleteObjectCommand`              | `0`                                        | AWS SDK v3 object deletion command; `NodejsStorageObjectSelection`; return tags: `ext14.js.storage_rpc.object-key`                                                                     |
| B08 | sink      | `s3.CopyObjectCommand`                | `0`                                        | AWS SDK v3 object copy command; `NodejsStorageObjectSelection`; return tags: `ext14.js.storage_rpc.object-key`                                                                         |
| B09 | sink      | `blobClient.downloadToFile`           | `0`                                        | Azure Blob download destination path; `NodejsStorageFilesystemPath`; return tags: `ext14.js.storage_rpc.archive-path`                                                                  |
| B10 | sink      | `gcsFile.download`                    | `0`                                        | Google Cloud Storage local destination; `NodejsStorageFilesystemPath`; return tags: `ext14.js.storage_rpc.archive-path`                                                                |
| B11 | sink      | `tar.x`                               | `0`                                        | node-tar extraction destination; `NodejsStorageFilesystemPath`; return tags: `ext14.js.storage_rpc.archive-path`                                                                       |
| B12 | sink      | `unzipper.Extract`                    | `0`                                        | unzipper extraction destination; `NodejsStorageFilesystemPath`; return tags: `ext14.js.storage_rpc.archive-path`                                                                       |
| B13 | sink      | `yauzl.open`                          | `0`                                        | yauzl ZIP archive file selection; `NodejsStorageArchiveSelection`; no sanitizer tag                                                                                                    |
| B14 | sink      | `connect.createConnectTransport`      | `0`                                        | Connect Node outbound transport base URL; `NodejsRpcOutboundTarget`; return tags: `ext14.js.storage_rpc.rpc-target`                                                                    |
| B15 | sink      | `thrift.createConnection`             | `0`                                        | Thrift outbound host selection; `NodejsRpcOutboundTarget`; return tags: `ext14.js.storage_rpc.rpc-target`                                                                              |
| B16 | sink      | `jayson.Client.http`                  | `0`                                        | Jayson JSON-RPC HTTP endpoint; `NodejsRpcOutboundTarget`; return tags: `ext14.js.storage_rpc.rpc-target`                                                                               |
| B17 | sink      | `pgPromiseDatabase.any`               | `0`                                        | pg-promise raw query text; `NodejsStoragePostgresQuery`; return tags: `ext14.js.storage_rpc.pg-identifier`                                                                             |
| B18 | sink      | `typeormManager.query`                | `0`                                        | TypeORM manager raw query on PostgreSQL; `NodejsStoragePostgresQuery`; return tags: `ext14.js.storage_rpc.pg-identifier`                                                               |
| B19 | sink      | `nodeFsPromises.cp`                   | `1`                                        | Node fs/promises copy destination; `NodejsStorageFilesystemPath`; return tags: `ext14.js.storage_rpc.archive-path`                                                                     |
| B20 | sink      | `fsExtra.outputFile`                  | `0`                                        | fs-extra file output destination; `NodejsStorageFilesystemPath`; return tags: `ext14.js.storage_rpc.archive-path`                                                                      |
| B21 | sink      | `libxmljs2.parseXml`                  | `0`                                        | libxmljs2 XML input with entity processing enabled; `NodejsStorageXmlText`; return tags: `ext14.js.storage_rpc.xml-text`                                                               |
| B22 | sink      | `xpath.select`                        | `0`                                        | XPath selector expression; `NodejsStorageXPathExpression`; no sanitizer tag                                                                                                            |
| B23 | sink      | `htmlResponse.write`                  | `0`                                        | Node HTTP response HTML body; `NodejsStorageHtmlText`; return tags: `ext14.js.storage_rpc.html-text`                                                                                   |
| B24 | sink      | `unsafeHTML`                          | `0`                                        | Lit unsafeHTML directive; `NodejsStorageHtmlText`; return tags: `ext14.js.storage_rpc.html-text`                                                                                       |
| B25 | sanitizer | `nodeStoragePolicy.allowedObjectKey`  | `0` / `ext14.js.storage_rpc.object-key`    | Application contract: authorize the normalized object key within the fixed bucket and tenant prefix; return a new approved key or throw.                                               |
| B26 | sanitizer | `nodeStoragePolicy.confinedLocalPath` | `0` / `ext14.js.storage_rpc.archive-path`  | Application contract: enforce the configured local root, symlink policy and path normalization; return an approved path or throw. Archive member safety remains a separate obligation. |
| B27 | sanitizer | `nodeRpcPolicy.allowedEndpoint`       | `0` / `ext14.js.storage_rpc.rpc-target`    | Application contract: authorize scheme, host, port and resolved destination, including redirect policy; return an approved endpoint or throw.                                          |
| B28 | sanitizer | `pgPromise.as.name`                   | `0` / `ext14.js.storage_rpc.pg-identifier` | pg-promise identifier formatting for a PostgreSQL identifier position; excludes arbitrary SQL, XPath and authorization.                                                                |
| B29 | sanitizer | `xmlEscape`                           | `0` / `ext14.js.storage_rpc.xml-text`      | xml-escape for XML element text in a fixed document; excludes whole documents, XPath expressions and external entity policy.                                                           |
| B30 | sanitizer | `escapeGoat.htmlEscape`               | `0` / `ext14.js.storage_rpc.html-text`     | escape-goat HTML text encoding in a fixed element; excludes script, style, URL and template-source contexts.                                                                           |

## Manifest-driven global deduplication

The live audit reads every tracked baseline JSON, including configuration test
fixtures. It enumerates added/modified/renamed JSON directly from every manifest
commit with `git diff-tree`, reads each blob with `git show <commit>:<file>` from
`../../YASA-Engine`, discovers nested RuleConfigs and checks every example JSON
in `../pr71/resource/example-rule-config` when that directory exists. It never
uses a hand-selected subset of PRs or trusts the manifest file lists.

| Reference                                            | JSON files read | RuleConfig files | Rule observations |
| ---------------------------------------------------- | --------------: | ---------------: | ----------------: |
| Baseline, `eb812a9abfc8faf6fdb41627f3519aa7ce126201` |             554 |               22 |              1417 |
| All 70 manifest commits                              |             148 |               79 |              2080 |
| PR71 working directory, including both ext13 packs   |              13 |               13 |              1418 |
| Total audited observations                           |             715 |              114 |              4915 |

Coverage explicitly includes PR4, PR6 (#254), every PR12–PR60 commit, and
PR29/36/43/51/55/61/62/63/64/65/66/70. The baseline has one existing empty
non-RuleConfig JSON (`resource/checker/lib-arg-to-this-sid-blacklist.json`); it is
counted and recorded as invalid JSON rather than mistaken for a rule pack.

Historical observations project to **3,685 unique identities**.
Repeated historical definitions contribute once to that union. PR72 contributes
**120 new projections from 60 rules, with zero collisions** against that union
or between its two packs. Four independent checks reserve `(kind, fsig)`,
`(calleeType, fsig)` with an explicit empty receiver when absent,
`("source", path)` and sanitizer IDs. Checker IDs, attributes, argument indexes,
arity, scopes and language changes cannot disguise an existing identity.

Manifest SHA-256: `dfa647a42f2737f86f9a3617c69ba0ba65c1449ebffdbe0221b6a95e5d07961b`.

Portable inventory SHA-256: `946af46195bc78f79ddf51e69b676ff134ac4db52f69f4def14eed29c54d78c5`.

The test embeds all projected identities and one coverage/hash receipt for each
of the 70 commits, the baseline and observed PR71 directory. The fallback is
verified independently without live discovery. With a present manifest, all
required historical rows must be available and match their semantic receipts;
new commits and current PR71 files are discovered dynamically. Previously
observed optional PR71 identities stay reserved. Raw content hashes are retained
for review, while semantic hashes tolerate Windows checkout line endings.

## Measured JavaScript / TypeScript parity

Measured on Windows with Node v26.13.1 on 2026-12-29; all 721 Mocha tests passed.
Durations below are observed wall times in milliseconds and vary by machine.

| Pack / language   | Entries per scan | Production | Sources removed | Sanitizers removed | Tagged production results | Clean cases with findings | CLI times: production / no sources / no sanitizers (ms) |
| ----------------- | ---------------: | ---------: | --------------: | -----------------: | ------------------------: | ------------------------: | ------------------------------------------------------- |
| ai_agent / .js    |              162 |        138 |               0 |                132 |                        12 |                    0 / 30 | 17121 / 16860 / 17223                                   |
| ai_agent / .ts    |              162 |        138 |               0 |                132 |                        12 |                    0 / 30 | 16579 / 15716 / 17787                                   |
| storage_rpc / .js |              162 |        138 |               0 |                132 |                        12 |                    0 / 30 | 17383 / 15590 / 15236                                   |
| storage_rpc / .ts |              162 |        138 |               0 |                132 |                        12 |                    0 / 30 | 15289 / 14224 / 14604                                   |

Both languages exercise every source/sink pair and every control for each pack.
Across all four projects, production emits 552 raw results including 48 tagged
results; source ablation emits zero; sanitizer ablation emits 528. All 120 clean
fixtures remain clean in every variant. JS/TS finding and contextual-tag parity
is exact for both packs.

## Runtime schema and deployment

Each pack contains one RuleConfig with `checkerIds: ["taint_flow_js_input"]`:
six `TaintSource` property paths, eighteen `FuncCallTaintSink` signatures and six
`sanitizers.FunctionCallSanitizer` entries. Every function rule declares `args`
and `argNum`. Sink `argNum: -1` accepts optional overload arguments while keeping
the selected sensitive argument explicit. Sanitizers require exactly one
argument, `args: ["0"]`, `sanitizerType: "FunctionCallSanitizer"` and
`sanitizerScenario: "SANITIZER.FILTER_BY_FUNCTIONCALL"`.

Enable the existing `taint_flow_js_input` and `sanitizer` checkers, disable default
rule loading for an isolated scan, and provide application entrypoints. No
checker registration or engine change is required. Tests load the JSON unchanged
through the production RuleConfig, Checker and SanitizerChecker implementations
and check every sanitizer ID lookup against the canonical group.

Receiver names in these example packs are application bindings. Bind `mcpClient`
to an MCP SDK v1 Client, `langchainTool` to a LangChain tool, `langchainSqlDatabase`
to a LangChain SqlDatabase, `isolatedContext` and `isolate` to isolated-vm
instances, `quickjsContext` to a QuickJS context, `lanceQuery` to a LanceDB query
builder, `duckdbConnection` to a DuckDB Node connection and `eta` to an Eta
instance. Namespace bindings include Kysely, ofetch, Pug, Squirrelly, node-pty,
AWS SDK v3 S3, node-tar, unzipper, yauzl, Connect Node, Thrift, Jayson, fs-extra,
libxmljs2, xpath, pg-promise and escape-goat. `htmlResponse` is a Node HTTP
ServerResponse used for an HTML response; `unsafeHTML` is Lit's directive.
Adapt the bindings to an application's names and re-run the collision audit.

These are taint review boundaries. An SDK command constructor, an MCP resource
URI, an archive destination or a sandbox compiler does not by itself establish
an exploitable vulnerability. Undici Pool requests use a configured origin;
their path/options boundary is distinct from an unrestricted URL client.
`nodePty.spawn` selects an executable and has no shell quoting sanitizer.
The XML fixture explicitly enables entity processing; the rule does not infer
parser-option safety. Archive destination confinement does not validate archive
members or symlink entries. SQL dialect and tenant authorization remain part of
the application's policy.

The `nodeAgentPolicy`, `nodeStoragePolicy` and `nodeRpcPolicy` methods are
**application-defined policy contracts**, not SDK functions supplied by this PR.
Only enable their sanitizer models when the corresponding implementation
enforces the inventory's contract under a fixed, trusted policy and returns a
new approved value or throws. The analyzer tests establish matching and return
tag propagation; they do not execute or prove these policy implementations.

The four library encoders also have narrow contexts: `shellQuote.quote` receives
an array containing one string, and its output is used verbatim as one POSIX
shell word after a fixed command; it does not authorize a command or support
Windows command interpreters. `pgPromise.as.name` formats an identifier in a
fixed PostgreSQL statement. `xmlEscape` encodes element text inside a fixed XML
document. `escapeGoat.htmlEscape` encodes text inside a fixed HTML element. None
is a general sanitizer for another language, a complete URL, a SQL statement,
XPath, template source, script or style content. Only sinks with an explicit
matching `sanitizerIds` entry consume a tag.

Primary API references support these bindings and the narrow encoder contexts:
[MCP TypeScript Client](https://ts.sdk.modelcontextprotocol.io/client.html),
[LangChain SqlDatabase source](https://github.com/langchain-ai/langchainjs/blob/main/libs/langchain-classic/src/sql_db.ts),
[isolated-vm](https://github.com/laverdet/isolated-vm),
[Kysely SQL API](https://kysely-org.github.io/kysely-apidoc/interfaces/Sql.html),
[LanceDB filtering](https://docs.lancedb.com/oss/v0-42-0/search/filtering),
[Execa API](https://github.com/sindresorhus/execa/blob/main/docs/api.md),
[Pug API](https://pugjs.org/api/reference.html),
[Squirrelly compilation](https://squirrelly.js.org/docs/api/compilation),
[Connect Node transports](https://connectrpc.com/docs/node/using-clients/),
[Azure BlobClient](https://learn.microsoft.com/en-us/javascript/api/@azure/storage-blob/blobclient?view=azure-node-latest),
[Lit unsafeHTML](https://lit.dev/docs/templates/directives/#unsafehtml),
[shell-quote](https://github.com/ljharb/shell-quote),
[pg-promise formatting](https://vitaly-t.github.io/pg-promise/formatting.html),
[xml-escape](https://github.com/miketheprogrammer/xml-escape) and
[escape-goat](https://github.com/sindresorhus/escape-goat).

## Real CLI validation

The test generates separate monolingual `.js` and `.ts` projects for each pack.
Every project contains the same 162 configured `run` entrypoints: 108 source/sink
cross-products, 18 literal-input controls, 6 captured sanitizer returns, 6
wrong-context controls, 6 ignored-return controls, 6 wrong-arity controls, 6 clean
sanitized returns and 6 controls with taint outside the selected sink argument.
The 30 clean cases still read an unrelated configured source, preventing a
missing source or a dropped entrypoint from explaining their clean result.

Each project is scanned three times using the real `src/main.ts` CLI with
`--analyzer JavaScriptAnalyzer --report <dir> --workerCount 1`: production,
sources removed and sanitizers removed. Thus there are 648 distinct fixtures,
12 scans and 1,944 checked entrypoint executions. Fixtures are parsed as inert
source text and never execute their SDK calls, code strings, shell commands,
network requests or filesystem operations.

Every run must exit successfully, finish all 162 entrypoints, skip none, parse
all 162 files and report one worker. Source ablation must mark zero sources.
The test checks the completed diagnostics summary against the raw SARIF result
count. Nonempty reports must use SARIF 2.1.0. The unchanged base omits
`report.sarif` for zero findings; a completed zero-finding summary is required
in that case, so absence alone cannot pass a scan.

For each finding the test checks the exact sink signature and attribute, the
fixture filename and sink line, and the entire ordered code flow: source,
input assignment, optional captured-return assignment and sink. Line and column
ranges, affected symbols, trace tags and complete source snippets are compared.
Only the platform-dependent filename prefix is normalized. Captured returns
must carry the expected sanitizer ID, type, scenario, filename and call line.
Wrong-context, ignored-return and wrong-arity controls must remain untagged;
all clean cases must have zero findings in both production and sanitizer
ablation, and source ablation must have no findings anywhere.

At base `eb812a9abfc8faf6fdb41627f3519aa7ce126201`, sanitizer tags annotate a
finding rather than remove it. Each captured sanitizer return produces two raw
results with one and two copies of the same evidence tag. Tests preserve this
multiplicity: 138 production results, 12 tagged results and 132 results after
sanitizer removal per project. They never manufacture SARIF or collapse results
to obtain a preferred total. These counts verify this base's reporting behavior;
they are not a claim that an encoded flow is an exploitable vulnerability.

## Reproduction

Run from the repository root with dependencies installed. On Windows, use
`npx.cmd` when PowerShell's execution policy prevents loading `npx.ps1`.
The Mocha programmatic API avoids the Node v26 CLI loader issue:

```powershell
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
node --require tsx/cjs -e "const Mocha = require('mocha'); const m = new Mocha({timeout:1800000}); m.addFile('test/rules-basic-handler/test-extended-js-enterprise-ruleconfigs-batch14.ts'); m.run(failures => { process.exitCode = failures ? 1 : 0 });"
npx.cmd prettier --check resource/example-rule-config/rule_config_js_ai_agent_ext14.json resource/example-rule-config/rule_config_js_storage_rpc_ext14.json test/rules-basic-handler/test-extended-js-enterprise-ruleconfigs-batch14.ts docs/guide/extended-js-enterprise-ruleconfigs-batch14.md
```

In the contest workspace, set `$env:YASA_REQUIRE_ALL_REFERENCES = '1'` before
running Mocha to require live manifest history. `YASA_PR72_MANIFEST`,
`YASA_PR72_REPOSITORY` and `YASA_BASELINE_ROOT` override the workspace locations.
Without the contest manifest, the full portable snapshot remains active.
A present but incomplete manifest or unavailable required commit fails;
it never silently downgrades to a snapshot. PR71 is optional: previously
observed projections remain reserved if its working directory moves or changes.

Each test run writes `manifest-receipt.json`, `dedup-portable.json`,
`batch-projections.json`, four `*-latest.json` receipts and `parity.json` beneath
`logs/pr72-validation-artifacts/`. Each generated project has `cases.json` and
production/ablation directories with `rules.json`, `cli.json`, `command.json`,
`cli.log`, `measurement.json` and the engine's diagnostics/report outputs.
The receipts contain machine-local paths and timings and remain untracked.

For example, reproduce one generated scan as follows; change `ai_agent-js` to
`ai_agent-ts`, `storage_rpc-js` or `storage_rpc-ts`, and select an ablation
directory to reproduce another variant:

```powershell
$receipt = Get-Content logs/pr72-validation-artifacts/ai_agent-js-latest.json -Raw | ConvertFrom-Json
$scan = Join-Path $receipt.directory 'production'
node --require tsx/cjs src/main.ts --configFilePath "$scan/cli.json" --ruleConfigFile "$scan/rules.json" --analyzer JavaScriptAnalyzer --entrypointMode ONLY_CUSTOM --report "$scan/reproduced" --workerCount 1 --intermediate-dir "$scan/reproduced/intermediate" "$($receipt.directory)/project"
```
