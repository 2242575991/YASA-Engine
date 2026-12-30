# Extended JS/TS security RuleConfig packs — batch 20

## English

Two optional packs add 60 rules for `taint_flow_js_input`. Each contains six `TaintSource` paths, eighteen `FuncCallTaintSink` rules and six contextual `FunctionCallSanitizer` rules. This change adds four files without changing shared registration or engine files.

### Loading and matching

Select either pack through `--ruleConfigFile`:

- `resource/example-rule-config/rule_config_js_cloud_extended_ext20a.json`
- `resource/example-rule-config/rule_config_js_web_extended_ext20b.json`

Enable the existing `taint_flow_js_input` and `sanitizer` checkers. `JavaScriptAnalyzer` handles both JavaScript and TypeScript. To load both packs, concatenate their top-level arrays in an application-owned configuration.

```powershell
node --require tsx/cjs src/main.ts --analyzer JavaScriptAnalyzer --language javascript --checkerIds taint_flow_js_input,sanitizer --ruleConfigFile resource/example-rule-config/rule_config_js_cloud_extended_ext20a.json --report report/cloud20 path/to/project
```

The models use the receiver names and source paths in the inventory below. Bind SDK/framework objects to those names or adapt a private copy to the project. These are explicit syntactic models, not automatic package/type discovery. `argNum: -1` accepts different call arities; `args` lists zero-based monitored positions. Source scope is `all` files/functions. A sink flags untrusted input reaching a selected argument and requires review; a finding does not establish exploitability. Object-argument models do not distinguish individual SDK option properties. Storage name selection and secret resource selection are intentional sensitive boundaries.

### Contextual sanitizer contracts

`cloudBoundaryPolicy.*` and `webBoundaryPolicy.*` are application policy functions to implement and audit. This patch supplies their modeling contracts, not implementations or built-in SDK sanitizers. Each accepts one argument and tags only the returned value with `SANITIZER.FILTER_BY_FUNCTIONCALL`. Each ID is referenced by exactly three sinks in its context.

Task, identity, webhook and invocation policies need operation-specific schemas, tenant boundaries and permission checks. Storage/secret policies must validate resource destinations. Navigation policies must enforce scheme, origin and destination allowlists. HTML policies must return context-appropriate sanitized markup. Automation policies must return approved scripts or script descriptors. PDF/media policies must validate the input form, option allowlists and file/URL access for each consuming API. Archive policies must confine source paths to a trusted root. Sharing a context ID requires auditing each API contract; it does not make values interchangeable between APIs.

At the unchanged baseline, sanitizer evidence remains in raw SARIF findings. Captured returns produce two tagged findings, with one tag and two copies respectively. Wrong contexts, ignored returns and wrong arities produce untagged findings. Removing sanitizers therefore reduces raw multiplicity. Tests assert the raw behavior without suppressing or deduplicating findings.

### Historical deduplication and portable fallback

When `../../pr-deliverables/GIT_MANIFEST.json` exists, tests dynamically read every tracked baseline JSON and all added/modified/renamed JSON destinations in all 79 manifest commits, including PR77 and PR78. Paths come from `git diff-tree -M --diff-filter=AMR`, not the manifest's advisory file lists. Historical blobs are read with `git cat-file --batch`. Per-reference receipts record file counts, normalized content hashes, parse failures, rule counts and independent projection hashes.

The optional `../pr80` checkout is read only, including tracked and untracked nonignored JSON. Its captured keys remain reserved if it later changes. The embedded snapshot records 81 reference receipts, 1,270 JSON reads and 4,453 distinct historical projections. The new batch contributes 120 independent projections with zero collisions. Checks independently reserve `(kind, fsig)`, `(calleeType, fsig)`, `('source', path)` and sanitizer IDs. Changing attributes, arguments, scopes or checker IDs cannot disguise reuse.

Only an absent manifest permits the embedded gzip/base64 snapshot fallback. SHA-256 checks validate both compressed bytes and decoded JSON, followed by inventory uniqueness and digest checks. A present malformed, incomplete, relabeled or unreadable manifest fails. `YASA_REQUIRE_ALL_REFERENCES=1` forbids fallback. `YASA_PR81_MANIFEST`, `YASA_BASELINE_ROOT` and `YASA_PR81_REPOSITORY` support alternate reference locations.

The historical `resource/checker/lib-arg-to-this-sid-blacklist.json` is not strict JSON. Its content hash and parse failure are recorded in baseline/sibling receipts; it is not treated as a RuleConfig. Other scanned JSON is parsed normally.

Snapshot SHA-256 values:

- gzip: `945b05c4b917664424b8185d0fbd0a7e8a6dd5be0f893545e85600d384bd680d`
- decoded JSON: `4b43da0407cd89ef9764b2a89deab55fc1611c40ecacd822df89070a9daa78ce`

### Validation

The programmatic Mocha suite loads production packs through `Rules`, `Checker` and `SanitizerChecker`, validates the complete inventory and projections, and runs twelve real CLI scans: two packs × two languages × three modes (configured, sources removed, sanitizers removed).

Each monolingual project has 162 separately named entrypoints: 108 source–sink pairs, eighteen constant-input controls, thirty contextual/negative sanitizer cases and six other-argument controls. Fixtures are parsed as text; no SDK calls execute. The four projects each expect 138 configured raw findings (twelve tagged), zero without sources and 132 without sanitizers. Thirty clean controls remain empty. Assertions check individual rules/attributes, exact ordered source/assignment/sink traces, file/line/column locations, sanitizer IDs/evidence locations, completed scans, entrypoint/file counts and JS/TS parity.

Other-argument controls characterize the declared parameter boundary; they do not declare unmonitored parameters safe. In particular, user IDs, webhook application IDs, archive entry names and SDK option fields can require additional project policies.

```powershell
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
node -e "require('tsx/cjs');const Mocha=require('mocha');const m=new Mocha({reporter:'dot',timeout:1800000});m.addFile('test/rules-basic-handler/test-extended-js-security-ruleconfigs-batch20.ts');m.run(f=>{process.exitCode=f?1:0});"
npx.cmd prettier --check resource/example-rule-config/rule_config_js_cloud_extended_ext20a.json resource/example-rule-config/rule_config_js_web_extended_ext20b.json test/rules-basic-handler/test-extended-js-security-ruleconfigs-batch20.ts docs/guide/extended-js-security-ruleconfigs-batch20.md
```

Reports, commands and receipts are written under ignored `logs/pr81-validation-artifacts`. Review them before local cleanup. The temporary dependency junction may be removed with `[System.IO.Directory]::Delete('node_modules')`, without recursion.

## 中文

本批新增两个可选 JS/TS RuleConfig，共 60 条规则。每包包含 6 个输入源、18 个敏感调用和 6 个上下文净化规则，只使用已注册的 `taint_flow_js_input`。四个新增文件不修改引擎、checker 注册表或其他已有文件。

通过 `--ruleConfigFile` 指定 cloud 或 web JSON，并启用已有的 `taint_flow_js_input` 与 `sanitizer` checker。JavaScript 和 TypeScript 均使用 `JavaScriptAnalyzer`。同时加载两包时，可在项目自己的配置中合并顶层数组。规则依赖下表中的接收者变量名和输入路径，不会自动识别任意 SDK 别名或解析第三方类型。参数位置从零开始；对象参数规则不进一步区分 SDK 选项字段。命中表示需要审查的敏感数据流，并不直接证明存在漏洞。

`cloudBoundaryPolicy.*` 与 `webBoundaryPolicy.*` 必须由项目实现和审计。本补丁只提供建模契约，不提供净化函数实现，也不声明任意编码器能处理所有风险。cloud 策略约束任务、身份、webhook、存储目标、秘密资源和调用选项；web 策略约束导航、HTML、自动化脚本、PDF、媒体和归档路径。必须结合各 API 验证权限、租户、目标白名单、输入结构、文件及网络访问。同类上下文中的不同 API 仍需分别审核。

净化规则只接受一个参数并标记返回值，使用 `SANITIZER.FILTER_BY_FUNCTIONCALL`。每个 ID 仅由相应上下文的三个 sink 引用。忽略返回值、额外参数或错误上下文不会得到对应证据。当前基线引擎保留带净化证据的 SARIF 结果；正确捕获返回值会产生两条原始结果，测试按实际重复数量验证，不将证据解释为自动消除告警。

去重测试动态读取基线全部跟踪 JSON，以及清单中 PR1–PR79 全部提交的新增、修改、重命名目标 JSON，明确包含 PR77 和 PR78；存在的 PR80 相邻工作树只读扫描，包括非忽略的未跟踪 JSON。快照记录 81 份回执、1,270 次 JSON 读取和 4,453 个历史投影。独立检查 `(kind, fsig)`、`(calleeType, fsig)`、`('source', path)` 与 sanitizer ID，新增 120 个投影均无历史或批内冲突。

仅在清单不存在时允许使用内嵌 gzip/base64 快照；压缩内容、解压 JSON 和投影集合均经过 SHA-256 校验。清单存在但格式错误、不完整、PR 标签或提交不符时立即失败。`YASA_REQUIRE_ALL_REFERENCES=1` 强制使用实时引用。历史 blacklist 文件本身不是严格 JSON，回执保留其内容哈希及解析失败记录。

验证覆盖两个包 × JS/TS × 三种配置模式，共 12 次真实 CLI 扫描。每项目 162 个入口包含全部 108 个源到 sink 组合、18 个常量对照、30 个净化正反例和 6 个其他参数对照。每项目结果为：完整配置 138 条（12 条带证据）、删除来源 0 条、删除净化器 132 条，30 个干净对照无结果。测试同时验证精确规则、属性、污点路径、行列位置、净化 ID/位置、扫描完成和双语言一致性。其他参数对照仅验证配置边界，不代表未监控的用户 ID、webhook 应用 ID、归档条目名或选项字段天然安全。

所有 SDK 调用只存在于静态分析文本中，不实际执行。产物位于忽略目录 `logs/pr81-validation-artifacts`，审阅后可清理。下表列出全部 60 条规则；每个净化条目最后一列给出上下文 ID。

## Complete inventory / 完整规则清单

### cloud: 6 sources + 18 sinks + 6 sanitizers

| Kind      | Path / signature                                           | Arguments / context                                               |
| --------- | ---------------------------------------------------------- | ----------------------------------------------------------------- |
| Source    | `apiGatewayAuthorizerEvent.identitySource`                 | all scopes                                                        |
| Source    | `cloudflareQueueMessage.body`                              | all scopes                                                        |
| Source    | `pubsubMessage.attributes`                                 | all scopes                                                        |
| Source    | `eventBridgeEvent.detail`                                  | all scopes                                                        |
| Source    | `azureEventGridEvent.data`                                 | all scopes                                                        |
| Source    | `lambdaFunctionUrlEvent.cookies`                           | all scopes                                                        |
| Sink      | `cloudTasksClient.createTask`                              | 0; `NodejsCloudTaskOptions`; `ext20a.js.task-options`             |
| Sink      | `schedulerClient.createJob`                                | 0; `NodejsCloudTaskOptions`; `ext20a.js.task-options`             |
| Sink      | `workflowsExecutionsClient.createExecution`                | 0; `NodejsCloudTaskOptions`; `ext20a.js.task-options`             |
| Sink      | `cognitoIdentityServiceProvider.adminUpdateUserAttributes` | 0; `NodejsCloudIdentityOptions`; `ext20a.js.identity-options`     |
| Sink      | `auth0ManagementClient.users.update`                       | 1; `NodejsCloudIdentityOptions`; `ext20a.js.identity-options`     |
| Sink      | `firebaseAuth.setCustomUserClaims`                         | 1; `NodejsCloudIdentityOptions`; `ext20a.js.identity-options`     |
| Sink      | `svix.message.create`                                      | 1; `NodejsCloudWebhookOptions`; `ext20a.js.webhook-options`       |
| Sink      | `svix.endpoint.create`                                     | 1; `NodejsCloudWebhookOptions`; `ext20a.js.webhook-options`       |
| Sink      | `stripe.webhookEndpoints.create`                           | 0; `NodejsCloudWebhookOptions`; `ext20a.js.webhook-options`       |
| Sink      | `containerClient.getBlockBlobClient`                       | 0; `NodejsCloudStorageTarget`; `ext20a.js.storage-target`         |
| Sink      | `storageFile.move`                                         | 0; `NodejsCloudStorageTarget`; `ext20a.js.storage-target`         |
| Sink      | `s3.createPresignedPost`                                   | 0; `NodejsCloudStorageTarget`; `ext20a.js.storage-target`         |
| Sink      | `secretClient.setSecret`                                   | 0; `NodejsCloudSecretTarget`; `ext20a.js.secret-target`           |
| Sink      | `secretsManager.putSecretValue`                            | 0; `NodejsCloudSecretTarget`; `ext20a.js.secret-target`           |
| Sink      | `secretManagerServiceClient.accessSecretVersion`           | 0; `NodejsCloudSecretTarget`; `ext20a.js.secret-target`           |
| Sink      | `lambda.invoke`                                            | 0; `NodejsCloudInvocationOptions`; `ext20a.js.invocation-options` |
| Sink      | `apiGatewayManagementApi.postToConnection`                 | 0; `NodejsCloudInvocationOptions`; `ext20a.js.invocation-options` |
| Sink      | `sns.publish`                                              | 0; `NodejsCloudInvocationOptions`; `ext20a.js.invocation-options` |
| Sanitizer | `cloudBoundaryPolicy.approvedTaskOptions`                  | 0 to return; `ext20a.js.task-options`                             |
| Sanitizer | `cloudBoundaryPolicy.approvedIdentityOptions`              | 0 to return; `ext20a.js.identity-options`                         |
| Sanitizer | `cloudBoundaryPolicy.approvedWebhookOptions`               | 0 to return; `ext20a.js.webhook-options`                          |
| Sanitizer | `cloudBoundaryPolicy.allowedStorageTarget`                 | 0 to return; `ext20a.js.storage-target`                           |
| Sanitizer | `cloudBoundaryPolicy.allowedSecretTarget`                  | 0 to return; `ext20a.js.secret-target`                            |
| Sanitizer | `cloudBoundaryPolicy.approvedInvocationOptions`            | 0 to return; `ext20a.js.invocation-options`                       |

### web: 6 sources + 18 sinks + 6 sanitizers

| Kind      | Path / signature                             | Arguments / context                                           |
| --------- | -------------------------------------------- | ------------------------------------------------------------- |
| Source    | `h3Event.context.params`                     | all scopes                                                    |
| Source    | `astroRequest.url`                           | all scopes                                                    |
| Source    | `sveltePageData.form`                        | all scopes                                                    |
| Source    | `navigationEvent.destination.url`            | all scopes                                                    |
| Source    | `clipboardEvent.clipboardData`               | all scopes                                                    |
| Source    | `dropEvent.dataTransfer`                     | all scopes                                                    |
| Sink      | `h3.sendRedirect`                            | 1; `NodejsWebNavigationTarget`; `ext20b.js.navigation-target` |
| Sink      | `h3.proxyRequest`                            | 1; `NodejsWebNavigationTarget`; `ext20b.js.navigation-target` |
| Sink      | `h3.sendProxy`                               | 1; `NodejsWebNavigationTarget`; `ext20b.js.navigation-target` |
| Sink      | `morphdom`                                   | 1; `NodejsWebHtmlFragment`; `ext20b.js.html-fragment`         |
| Sink      | `jQuery.parseHTML`                           | 0; `NodejsWebHtmlFragment`; `ext20b.js.html-fragment`         |
| Sink      | `document.execCommand`                       | 2; `NodejsWebHtmlFragment`; `ext20b.js.html-fragment`         |
| Sink      | `browserContext.addInitScript`               | 0; `NodejsWebAutomationScript`; `ext20b.js.automation-script` |
| Sink      | `page.addScriptTag`                          | 0; `NodejsWebAutomationScript`; `ext20b.js.automation-script` |
| Sink      | `page.evaluateOnNewDocument`                 | 0; `NodejsWebAutomationScript`; `ext20b.js.automation-script` |
| Sink      | `pdfMake.createPdf`                          | 0; `NodejsWebPdfInput`; `ext20b.js.pdf-input`                 |
| Sink      | `pdfDocument.image`                          | 0; `NodejsWebPdfInput`; `ext20b.js.pdf-input`                 |
| Sink      | `htmlPdf.create`                             | 0; `NodejsWebPdfInput`; `ext20b.js.pdf-input`                 |
| Sink      | `ffmpegCommand.input`                        | 0; `NodejsWebMediaInput`; `ext20b.js.media-input`             |
| Sink      | `ffmpegCommand.inputOptions`                 | 0; `NodejsWebMediaInput`; `ext20b.js.media-input`             |
| Sink      | `imageMagick.convert`                        | 0; `NodejsWebMediaInput`; `ext20b.js.media-input`             |
| Sink      | `yazlZipFile.addFile`                        | 0; `NodejsWebArchivePath`; `ext20b.js.archive-path`           |
| Sink      | `admZip.addLocalFile`                        | 0; `NodejsWebArchivePath`; `ext20b.js.archive-path`           |
| Sink      | `unzipper.Open.file`                         | 0; `NodejsWebArchivePath`; `ext20b.js.archive-path`           |
| Sanitizer | `webBoundaryPolicy.allowedNavigationTarget`  | 0 to return; `ext20b.js.navigation-target`                    |
| Sanitizer | `webBoundaryPolicy.approvedHtmlFragment`     | 0 to return; `ext20b.js.html-fragment`                        |
| Sanitizer | `webBoundaryPolicy.approvedAutomationScript` | 0 to return; `ext20b.js.automation-script`                    |
| Sanitizer | `webBoundaryPolicy.approvedPdfInput`         | 0 to return; `ext20b.js.pdf-input`                            |
| Sanitizer | `webBoundaryPolicy.approvedMediaInput`       | 0 to return; `ext20b.js.media-input`                          |
| Sanitizer | `webBoundaryPolicy.confinedArchivePath`      | 0 to return; `ext20b.js.archive-path`                         |
