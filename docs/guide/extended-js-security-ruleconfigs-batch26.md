# Extended JS/TS security RuleConfig packs — batch 26

## English

Two optional packs add 60 rules for the existing `taint_flow_js_input` checker. `ext26a` covers payments, webhook dispatch, subscription billing, ledger postings, transaction signing and HSM operations. `ext26b` covers media transcoding, WebRTC negotiation, PDF rendering, Office conversion, outbound mail and archive processing. Each pack contains 6 `TaintSource` paths, 18 `FuncCallTaintSink` rules and 6 contextual `FunctionCallSanitizer` rules. This patch adds exactly four files.

### Loading and receiver contracts

Select one JSON with `--ruleConfigFile` and enable both existing checkers, `taint_flow_js_input` and `sanitizer`. Both `.js` and `.ts` use `JavaScriptAnalyzer`. To use both packs together, concatenate their top-level arrays in an application-owned configuration.

```powershell
node --require tsx/cjs src/main.ts --language javascript --analyzer JavaScriptAnalyzer --checkerIds taint_flow_js_input,sanitizer --ruleConfigFile resource/example-rule-config/rule_config_js_fintech_extended_ext26a.json --report report/fintech26 path/to/project
```

Alternative pack: `resource/example-rule-config/rule_config_js_media_doc_extended_ext26b.json`.

These configurations match explicit dotted receiver names and source paths. They model application integration adapters, including SDK-shaped adapters; they do not infer arbitrary SDK aliases or certify compatibility with particular SDK versions. Bind application objects to the documented names or adapt a private configuration to the actual API. In particular, `pkcs11Session.sign` is an application signing adapter, not a model of the native PKCS#11 `C_Sign` calling convention. `sesMailClient.sendEmail` and `cloudHsmSigningClient.sign` likewise describe application adapters, not AWS SDK v3 command constructors.

Sources are application-owned trust boundaries, scoped to all files/functions. They are not universal provider event schemas. Sink arguments are zero-based and object arguments are tracked as a whole. Every sink accepts variable arity (`argNum: -1`). All monitor argument 0 except `vaultTransitClient.sign` and `mailgunMessagesClient.create`, which monitor argument 1 after a key/domain context at argument 0. Other arguments may require additional application-specific rules. The tests parse inert fixture text; they never execute SDK calls, financial operations, cryptographic operations, mail delivery or archive extraction.

### Contextual return contracts

`fintechPolicy.*` and `mediaDocumentPolicy.*` must be implemented and audited by the application. This patch supplies modeling contracts, not policy implementations. Each policy accepts exactly one input and returns the approved value. `SANITIZER.FILTER_BY_FUNCTIONCALL` records evidence on that returned value. Each sanitizer ID is referenced by exactly three sinks in its own context; unrelated contexts do not inherit approval.

| Context   | Required policy contract                                                                                                                                                                          |
| --------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| payment   | Authenticate the account; authorize merchant, currency, amount and idempotency scope; enforce the consuming gateway's request schema.                                                             |
| webhook   | Verify the original provider signature using established libraries, check timestamp/replay and event identity, and bind the verified payload to the expected provider and tenant before dispatch. |
| billing   | Authorize customer/subscription ownership, price and plan identifiers, amounts and allowed lifecycle transitions.                                                                                 |
| ledger    | Enforce tenant/account ownership, balanced postings, currency precision, allowed accounts and unique transaction identifiers.                                                                     |
| signing   | Authorize the exact transaction/message, chain/domain, destination, amount and signing key before using an established signing implementation.                                                    |
| hsm       | Authorize key identity and operation, approved mechanism, caller/tenant binding and input schema before invoking the HSM adapter.                                                                 |
| transcode | Restrict input locations and protocols, worker resource limits and supported formats; separate media data from executable pipeline controls.                                                      |
| webrtc    | Validate negotiation/transport schemas, authenticate room/peer ownership and enforce ICE/network and resource policy.                                                                             |
| pdf       | Restrict document origins, external fetches, file access, renderer capabilities and resource limits.                                                                                              |
| office    | Restrict formats and paths, disable unapproved macros/external resources and run the converter with limited privileges.                                                                           |
| smtp      | Authorize sender/recipient and tenant, validate the mail schema and headers, and restrict attachments and transport options.                                                                      |
| archive   | Validate each normalized destination stays inside the approved extraction root; handle links, entry types, sizes and expansion limits.                                                            |

The current unchanged baseline retains findings with sanitizer evidence. Capturing an approved return produces two raw SARIF results with one and two copies of the evidence tag. A wrong context, ignored return or wrong arity produces no corresponding sanitizer evidence. Tests preserve this multiplicity. A flow finding calls for review; it does not prove exploitability. A sanitizer tag does not prove that an application's policy implementation is secure or automatically suppress the finding.

### Historical uniqueness and portable fallback

Live mode dynamically reads all 554 tracked baseline JSONs and every added, modified or renamed JSON destination in PR1–PR88, deriving paths from Git rather than the manifest's advisory file list. It checks baseline revision, all required PR labels and their commit IDs, and reads historical blobs in batches. Available sibling `../pr90` is scanned read-only, including non-ignored untracked JSONs.

The embedded receipt records 90 references, 1,282 JSON reads and 5,220 distinct historical projections. Two historical JSON files are not strict JSON; their paths and content hashes remain in the receipt. The new 60 rules contribute 120 distinct independent projections, with zero collisions against history or within the new batch. Projections are `(kind, fsig)`, `(calleeType, fsig)`, `('source', path)` and sanitizer ID. Changing a checker, attribute, scope, arguments or receiver cannot disguise the corresponding reused identity. This guarantee concerns the new batch; historical rules may already overlap.

Only an absent manifest permits the embedded gzip/base64 fallback. SHA-256 verifies compressed bytes, decoded JSON and the sorted identity set. A present but malformed/incomplete manifest, missing required PR, revision drift or unreadable reference fails immediately. Previously observed sibling identities remain reserved even if the checkout disappears. Existing sibling files are scanned again in fallback mode. `YASA_REQUIRE_ALL_REFERENCES=1` requires live references. Optional overrides are `YASA_PR89_MANIFEST`, `YASA_BASELINE_ROOT` and `YASA_PR89_REPOSITORY`.

### Verification and reproduction

The suite checks exact inventory/schema, negative collision cases, malformed and incomplete manifests, snapshot corruption, production rule loading and all sanitizer IDs. Two packs × two languages × configured / sources removed / sanitizers removed = 12 actual CLI scans. Each monolingual project has 162 distinct files and custom entrypoints: 108 source/sink combinations, 18 literal controls, 30 contextual sanitizer cases and 6 other-argument controls. Per project, expected raw counts are 138 configured findings (12 tagged), 0 with sources removed and 132 with sanitizers removed. All 30 clean controls remain empty. Exact sink rule/attribute, file, ordered trace, line/column, sanitizer evidence, completed scan statistics and JS/TS parity are asserted.

```powershell
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
node -e "require('tsx/cjs'); const Mocha = require('mocha'); const suite = new Mocha({timeout:1800000}); suite.addFile('test/rules-basic-handler/test-extended-js-security-ruleconfigs-batch26.ts'); suite.run(failures => { process.exitCode = failures ? 1 : 0; });"
npx.cmd prettier --check resource/example-rule-config/rule_config_js_fintech_extended_ext26a.json resource/example-rule-config/rule_config_js_media_doc_extended_ext26b.json test/rules-basic-handler/test-extended-js-security-ruleconfigs-batch26.ts docs/guide/extended-js-security-ruleconfigs-batch26.md
```

Artifacts use ignored `logs/pr89-validation-artifacts`. Set `YASA_PR89_MANIFEST` to a nonexistent path to exercise portable mode without changing the real manifest. Remove any temporary dependency junction with `[System.IO.Directory]::Delete('node_modules')`, without recursion.

## 中文

本批新增两个可选 JS/TS 规则包，共 60 条，使用现有 `taint_flow_js_input`。金融包覆盖支付网关、webhook 分发、订阅计费、账本记账、交易签名和 HSM；媒体文档包覆盖转码、WebRTC、PDF、Office、SMTP 邮件和归档处理。每包为 6 个输入源、18 个敏感调用及 6 个上下文净化规则，仅新增四个文件。

### 加载、适配和参数

通过上述命令的 `--ruleConfigFile` 选择金融或媒体文档 JSON，同时启用 `taint_flow_js_input`、`sanitizer`。JS 与 TS 均使用 `JavaScriptAnalyzer`。如需同时加载，在应用自有配置中合并两个顶层数组。

规则按显式变量名和点分路径匹配，建模应用的集成适配器，不自动推断任意 SDK 别名，也不承诺兼容特定 SDK 版本。需将应用对象绑定到清单名称，或按真实 API 修改私有配置。`pkcs11Session.sign` 是应用适配器，不是原生 `C_Sign` 参数模型；SES、CloudHSM 的名称也不表示 AWS SDK v3 命令构造器。十二个源路径是应用输入边界示例，不是通用事件结构。

参数从零计数，对象整体跟踪，sink 的 `argNum: -1` 允许不同调用参数数量。除 `vaultTransitClient.sign` 与 `mailgunMessagesClient.create` 跟踪参数 1 外，其余均跟踪参数 0；这两个适配器的参数 0 为密钥或邮件域上下文。其他参数仍需按应用风险补充规则。测试只分析静态文本，不执行 SDK、资金操作、签名、邮件或解压。

### 策略契约和解释

`fintechPolicy.*` 与 `mediaDocumentPolicy.*` 必须由应用实现并审计；本补丁不提供策略实现。策略只接收一个输入并返回审批后的值，`SANITIZER.FILTER_BY_FUNCTIONCALL` 仅为返回值记录证据。每个 ID 仅关联同一上下文的三个 sink，不跨场景生效。

金融策略分别约束商户/金额/币种/幂等域、使用成熟库验证 webhook 原始签名与时效及重放、订阅归属与允许状态迁移、租户账本与平衡分录、签名交易及链/域/密钥授权、HSM 密钥和机制及调用权限。媒体文档策略约束转码协议/格式/资源与管道控制、WebRTC 房间/对端/网络策略、PDF 外部资源与渲染权限、Office 宏/路径与转换器权限、邮件收发身份/头部/附件、归档路径归一化/链接/大小与膨胀限制。各消费 API 仍需单独进行格式与权限审核。

当前基线保留带净化证据的告警。捕获正确返回值产生两条原始 SARIF 结果，分别有一个和两个相同标签；错误上下文、忽略返回值或错误参数数量不产生对应证据。测试保留真实数量，不将标签解释为自动抑制告警或真实策略安全证明；数据流告警本身也不证明存在可利用漏洞。

### 去重、回退与验证

实时模式动态读取基线全部 554 个跟踪 JSON 和清单 PR1–PR88 全部提交的新增、修改、重命名目标 JSON，路径由 Git 推导，历史内容由 blob 批量读取；校验基线版本、PR 标签与提交。存在的 PR90 相邻工作树只读扫描，包含非忽略未跟踪 JSON。

快照记录 90 个引用、1,282 次 JSON 读取和 5,220 个历史投影；两份非严格 JSON 历史文件保留路径与内容哈希。新增规则的 120 个独立投影与历史及本批内部零冲突。投影分别为 `(kind, fsig)`、`(calleeType, fsig)`、`('source', path)` 和 sanitizer ID；不通过更改属性、参数、作用域等掩盖复用。本保证针对新增规则，不声称历史本身互不重叠。

仅当清单不存在时允许便携 gzip 回退，校验压缩数据、解压 JSON 与投影集合的 SHA-256。清单存在但格式错误、不完整、缺少 PR、提交漂移或读取失败立即失败。已观察到的相邻规则保持预留，回退时仍重扫存在的相邻工作树。`YASA_REQUIRE_ALL_REFERENCES=1` 禁止回退，其他路径可用 `YASA_PR89_MANIFEST`、`YASA_BASELINE_ROOT`、`YASA_PR89_REPOSITORY` 指定。

程序化 Mocha 检查清单、模式、去重负例、损坏快照、生产加载器及全部净化 ID。两包 × JS/TS × 完整配置/删除来源/删除净化器，共 12 次真实 CLI 扫描；每项目 162 个独立文件入口，含 108 个来源到 sink 组合、18 个常量对照、30 个净化正反例和 6 个其他参数对照。预期每项目完整配置 138 条结果（12 条带证据）、删除来源 0 条、删除净化器 132 条，30 个干净对照全部为空；逐一验证规则、属性、有序路径、行列、净化证据、完成统计与双语言一致性。英文部分提供完整复现命令；临时产物位于忽略目录 `logs/pr89-validation-artifacts`，依赖 junction 必须非递归删除。

## Complete inventory / 完整规则清单

### fintech: 6 sources + 18 sinks + 6 sanitizers

| Kind / 类型 | Path or signature / 路径或签名            | Arguments and context / 参数与上下文           |
| ----------- | ----------------------------------------- | ---------------------------------------------- |
| Source      | `paymentGatewayRequest.body`              | all scopes / 全作用域                          |
| Source      | `billingWebhookEnvelope.payload`          | all scopes / 全作用域                          |
| Source      | `subscriptionChangeRequest.body`          | all scopes / 全作用域                          |
| Source      | `ledgerPostingRequest.entries`            | all scopes / 全作用域                          |
| Source      | `transactionSigningRequest.message`       | all scopes / 全作用域                          |
| Source      | `hsmOperationRequest.parameters`          | all scopes / 全作用域                          |
| Sink        | `adyenCheckout.payments`                  | 0; `NodejsFintechPayment`; `ext26a.js.payment` |
| Sink        | `braintreeGateway.transaction.sale`       | 0; `NodejsFintechPayment`; `ext26a.js.payment` |
| Sink        | `squarePaymentsApi.createPayment`         | 0; `NodejsFintechPayment`; `ext26a.js.payment` |
| Sink        | `stripeWebhookRelay.forwardEvent`         | 0; `NodejsFintechWebhook`; `ext26a.js.webhook` |
| Sink        | `adyenNotificationRouter.dispatch`        | 0; `NodejsFintechWebhook`; `ext26a.js.webhook` |
| Sink        | `paddleWebhookProcessor.processEvent`     | 0; `NodejsFintechWebhook`; `ext26a.js.webhook` |
| Sink        | `stripeSubscriptionSchedules.create`      | 0; `NodejsFintechBilling`; `ext26a.js.billing` |
| Sink        | `chargebeeSubscription.create`            | 0; `NodejsFintechBilling`; `ext26a.js.billing` |
| Sink        | `recurlyClient.createSubscription`        | 0; `NodejsFintechBilling`; `ext26a.js.billing` |
| Sink        | `ledgerTransactionClient.postEntries`     | 0; `NodejsFintechLedger`; `ext26a.js.ledger`   |
| Sink        | `tigerBeetleClient.createTransfers`       | 0; `NodejsFintechLedger`; `ext26a.js.ledger`   |
| Sink        | `formanceLedgerClient.createTransaction`  | 0; `NodejsFintechLedger`; `ext26a.js.ledger`   |
| Sink        | `ethersTransactionSigner.signTransaction` | 0; `NodejsFintechSigning`; `ext26a.js.signing` |
| Sink        | `viemWalletClient.signTypedData`          | 0; `NodejsFintechSigning`; `ext26a.js.signing` |
| Sink        | `solanaTransactionSigner.signMessage`     | 0; `NodejsFintechSigning`; `ext26a.js.signing` |
| Sink        | `pkcs11Session.sign`                      | 0; `NodejsFintechHsm`; `ext26a.js.hsm`         |
| Sink        | `cloudHsmSigningClient.sign`              | 0; `NodejsFintechHsm`; `ext26a.js.hsm`         |
| Sink        | `vaultTransitClient.sign`                 | 1; `NodejsFintechHsm`; `ext26a.js.hsm`         |
| Sanitizer   | `fintechPolicy.approvedPayment`           | 0 → return; `ext26a.js.payment`                |
| Sanitizer   | `fintechPolicy.verifiedWebhookEvent`      | 0 → return; `ext26a.js.webhook`                |
| Sanitizer   | `fintechPolicy.approvedSubscription`      | 0 → return; `ext26a.js.billing`                |
| Sanitizer   | `fintechPolicy.balancedLedgerPosting`     | 0 → return; `ext26a.js.ledger`                 |
| Sanitizer   | `fintechPolicy.authorizedSigningPayload`  | 0 → return; `ext26a.js.signing`                |
| Sanitizer   | `fintechPolicy.authorizedHsmOperation`    | 0 → return; `ext26a.js.hsm`                    |

### media_doc: 6 sources + 18 sinks + 6 sanitizers

| Kind / 类型 | Path or signature / 路径或签名               | Arguments and context / 参数与上下文             |
| ----------- | -------------------------------------------- | ------------------------------------------------ |
| Source      | `transcodeJobRequest.input`                  | all scopes / 全作用域                            |
| Source      | `rtcNegotiationRequest.description`          | all scopes / 全作用域                            |
| Source      | `pdfRenderJobRequest.document`               | all scopes / 全作用域                            |
| Source      | `officeConversionRequest.input`              | all scopes / 全作用域                            |
| Source      | `outboundMailRequest.message`                | all scopes / 全作用域                            |
| Source      | `archiveExtractionRequest.entry`             | all scopes / 全作用域                            |
| Sink        | `mediaTranscoder.transcode`                  | 0; `NodejsMediaTranscode`; `ext26b.js.transcode` |
| Sink        | `ffmpegJobQueue.enqueue`                     | 0; `NodejsMediaTranscode`; `ext26b.js.transcode` |
| Sink        | `gstreamerPipelineRunner.run`                | 0; `NodejsMediaTranscode`; `ext26b.js.transcode` |
| Sink        | `rtcPeerConnection.setRemoteDescription`     | 0; `NodejsMediaWebrtc`; `ext26b.js.webrtc`       |
| Sink        | `mediasoupTransport.connect`                 | 0; `NodejsMediaWebrtc`; `ext26b.js.webrtc`       |
| Sink        | `janusSession.send`                          | 0; `NodejsMediaWebrtc`; `ext26b.js.webrtc`       |
| Sink        | `pdfRenderer.renderDocument`                 | 0; `NodejsDocumentPdf`; `ext26b.js.pdf`          |
| Sink        | `gotenbergPdfClient.convertHtml`             | 0; `NodejsDocumentPdf`; `ext26b.js.pdf`          |
| Sink        | `pdfiumRenderWorker.render`                  | 0; `NodejsDocumentPdf`; `ext26b.js.pdf`          |
| Sink        | `libreOfficeConverter.convert`               | 0; `NodejsDocumentOffice`; `ext26b.js.office`    |
| Sink        | `onlyOfficeConversionClient.convert`         | 0; `NodejsDocumentOffice`; `ext26b.js.office`    |
| Sink        | `unoconvWorker.convertDocument`              | 0; `NodejsDocumentOffice`; `ext26b.js.office`    |
| Sink        | `smtpTransport.sendMail`                     | 0; `NodejsDocumentMail`; `ext26b.js.smtp`        |
| Sink        | `sesMailClient.sendEmail`                    | 0; `NodejsDocumentMail`; `ext26b.js.smtp`        |
| Sink        | `mailgunMessagesClient.create`               | 1; `NodejsDocumentMail`; `ext26b.js.smtp`        |
| Sink        | `archiveExtractionWorker.extractEntry`       | 0; `NodejsDocumentArchive`; `ext26b.js.archive`  |
| Sink        | `zipEntryWriter.writeEntry`                  | 0; `NodejsDocumentArchive`; `ext26b.js.archive`  |
| Sink        | `tarEntryExtractor.extract`                  | 0; `NodejsDocumentArchive`; `ext26b.js.archive`  |
| Sanitizer   | `mediaDocumentPolicy.approvedTranscodeInput` | 0 → return; `ext26b.js.transcode`                |
| Sanitizer   | `mediaDocumentPolicy.approvedRtcDescription` | 0 → return; `ext26b.js.webrtc`                   |
| Sanitizer   | `mediaDocumentPolicy.approvedPdfDocument`    | 0 → return; `ext26b.js.pdf`                      |
| Sanitizer   | `mediaDocumentPolicy.approvedOfficeInput`    | 0 → return; `ext26b.js.office`                   |
| Sanitizer   | `mediaDocumentPolicy.approvedMailEnvelope`   | 0 → return; `ext26b.js.smtp`                     |
| Sanitizer   | `mediaDocumentPolicy.approvedArchiveEntry`   | 0 → return; `ext26b.js.archive`                  |
