# Extended JS/TS security RuleConfig packs — batch 35

## English

Two optional application adapter packs add 60 rules to `taint_flow_js_input`: MCP/sandbox and fintech/webhook. Each has 6 input paths, 18 sensitive calls and 6 contextual `FunctionCallSanitizer` contracts. Exactly four files are added.

### Loading and matching

Enable `taint_flow_js_input` and `sanitizer`, explicitly selecting a pack. Both `.js` and `.ts` use `JavaScriptAnalyzer`. Concatenate the top-level arrays to load both packs.

```powershell
node --require tsx/cjs src/main.ts --language javascript --analyzer JavaScriptAnalyzer --checkerIds taint_flow_js_input,sanitizer --ruleConfigFile resource/example-rule-config/rule_config_js_mcp_sandbox_extended_ext35a.json --report report/mcp-sandbox35 path/to/project
```

The alternative is `resource/example-rule-config/rule_config_js_fintech_webhook_extended_ext35b.json`. These dotted names are application-owned adapter contracts, not claims of SDK compatibility. Bind them to audited adapters or customize an application-owned configuration. Objects are tracked as a whole. Sinks use `argNum: -1`; indexes are zero-based. All monitor argument 0 except `sandboxPluginRegistry.installDescriptor` and `refundBeneficiaryBridge.replaceInstruction`, which monitor argument 1 after a fixed context argument.

### Complete inventory and required policy contracts

Each policy takes exactly one input and returns its approved value. Each sanitizer ID applies only to the three sinks in its row. Applications must implement and audit the policy. The analyzer models calls; it cannot establish that their implementation enforces these requirements.

### mcp_sandbox / ext35a

| Context     | Source                                | Three sinks                                                                                                                    | Policy / sanitizer ID                                                        | Required contract                                                                                                                             |
| ----------- | ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| tool        | `mcpInvocationEnvelope.arguments`     | `mcpExecutionBridge.invokeTool`<br>`mcpRelayBridge.forwardInvocation`<br>`mcpSessionToolRegistry.replaceHandler`               | `mcpSandboxAuthorization.approvedToolInvocation`<br>`ext35a.js.tool`         | Bind tool, tenant, session and arguments to the caller capability; reject unregistered tools and excess privileges.                           |
| resource    | `toolResourceFetchEnvelope.locator`   | `mcpResourceBridge.readResource`<br>`mcpPromptAssetBridge.resolveTemplate`<br>`mcpToolAssetGateway.loadResource`               | `mcpSandboxAuthorization.approvedResourceLocator`<br>`ext35a.js.resource`    | Canonicalize resource locators; allow approved schemes, hosts and workspace roots; enforce per-session read authorization.                    |
| interpreter | `interpreterCellEnvelope.program`     | `interpreterKernelBridge.runCell`<br>`interpreterNotebookBridge.evaluateCell`<br>`interpreterSessionGateway.submitProgram`     | `mcpSandboxAuthorization.approvedInterpreterCell`<br>`ext35a.js.interpreter` | Authorize code execution in the selected isolated runtime; restrict imports, network, credentials, CPU, memory and execution time.            |
| mount       | `sandboxMountEnvelope.binding`        | `sandboxVolumeBridge.attachMount`<br>`sandboxWorkspaceBridge.publishFile`<br>`sandboxArtifactBridge.exportPath`                | `mcpSandboxAuthorization.approvedWorkspaceBinding`<br>`ext35a.js.mount`      | Resolve paths inside the authorized workspace; reject traversal and symlink escapes; enforce mount mode and export permissions.               |
| container   | `containerExecEnvelope.specification` | `containerProcessBridge.startExec`<br>`containerTaskBridge.launchProcess`<br>`containerShellBridge.dispatchCommand`            | `mcpSandboxAuthorization.approvedContainerExec`<br>`ext35a.js.container`     | Bind container identity, executable, argument vector, environment and working directory to an approved execution policy; restrict privileges. |
| plugin      | `pluginActivationEnvelope.descriptor` | `dynamicExtensionBridge.importModule`<br>`pluginRuntimeBridge.activateDescriptor`<br>`sandboxPluginRegistry.installDescriptor` | `mcpSandboxAuthorization.approvedPluginDescriptor`<br>`ext35a.js.plugin`     | Pin trusted module origin and version; validate integrity with established libraries; authorize entrypoint and granted capabilities.          |

### fintech_webhook / ext35b

| Context | Source                                 | Three sinks                                                                                                                         | Policy / sanitizer ID                                                          | Required contract                                                                                                                                         |
| ------- | -------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| payment | `paymentIntentEnvelope.operation`      | `paymentAcquirerBridge.createIntent`<br>`paymentCaptureBridge.captureIntent`<br>`paymentRoutingBridge.submitAuthorization`          | `fintechWebhookAuthorization.approvedPaymentOperation`<br>`ext35b.js.payment`  | Bind merchant, customer, amount, currency, destination and idempotency key to the authorized payment intent.                                              |
| billing | `billingAdjustmentEnvelope.entry`      | `billingCreditBridge.applyAdjustment`<br>`billingSubscriptionBridge.replaceTerms`<br>`billingInvoiceBridge.finalizeEntry`           | `fintechWebhookAuthorization.approvedBillingAdjustment`<br>`ext35b.js.billing` | Authorize account and subscription ownership; validate invoice state, adjustment limits, tax treatment and idempotency.                                   |
| ledger  | `ledgerTransferEnvelope.posting`       | `ledgerJournalBridge.postTransfer`<br>`ledgerBalanceBridge.applyPosting`<br>`ledgerReconciliationBridge.commitPosting`              | `fintechWebhookAuthorization.approvedLedgerPosting`<br>`ext35b.js.ledger`      | Authorize tenant and accounts; enforce balanced entries, currency, posting period, transaction bounds and replay prevention.                              |
| webhook | `paymentWebhookEnvelope.delivery`      | `merchantWebhookBridge.dispatchDelivery`<br>`billingEventBridge.forwardNotification`<br>`webhookRetryBridge.scheduleDelivery`       | `fintechWebhookAuthorization.approvedWebhookDelivery`<br>`ext35b.js.webhook`   | Verify incoming events with established provider libraries; bind merchant and event identity, enforce replay limits, and allowlist outbound destinations. |
| oidc    | `oidcBrokerEnvelope.federation`        | `oidcMerchantBridge.exchangeFederation`<br>`billingIdentityBridge.attachFederation`<br>`paymentSessionBridge.acceptFederation`      | `fintechWebhookAuthorization.approvedOidcFederation`<br>`ext35b.js.oidc`       | Use established OIDC validation libraries; enforce issuer, audience, nonce, state, redirect allowlist and merchant principal binding.                     |
| refund  | `refundSettlementEnvelope.instruction` | `refundProcessorBridge.submitRefund`<br>`settlementPayoutBridge.releaseInstruction`<br>`refundBeneficiaryBridge.replaceInstruction` | `fintechWebhookAuthorization.approvedRefundSettlement`<br>`ext35b.js.refund`   | Bind original payment, refundable balance, beneficiary and currency; authorize payout destination and enforce approval limits and idempotency.            |

### Evidence semantics

Wrong context, ignored returns and wrong arity must not gain matching evidence. The unchanged baseline retains sanitized findings: a captured matching return produces two raw SARIF results with one and two copies of the evidence tag. Tags neither suppress results nor prove policy correctness. Findings indicate flows requiring review, not demonstrated exploits. Test fixtures are inert text parsed by the analyzer; tool execution, container operations, plugin loading, payments and network requests never execute. OIDC and webhook authentication contracts use established libraries.

### Historical uniqueness and portable fallback

Live mode reads all 554 tracked baseline JSONs and every added, modified or renamed JSON destination in all PR1–PR99 commits from `../../pr-deliverables/GIT_MANIFEST.json`. Git diffs determine paths independently of advisory manifest file lists. Required labels, commit revisions and baseline revision are checked. Available sibling `../pr103` is read-only scanned, including non-ignored untracked JSONs. Later manifest entries are also scanned.

The embedded gzip/base64 snapshot records 101 references, 1300 JSON reads and 6368 distinct historical projections. The 2 non-strict JSON reads retain paths and content hashes in per-reference receipts. The new 60 rules have 120 independent projections with zero internal or historical collisions. Independent keys are `(kind, fsig)`, `(calleeType, fsig)`, `(source, path)` and sanitizer `id`; changing scope, arguments or attributes cannot conceal reuse. Historical overlaps are outside this batch freshness guarantee.

Only an absent manifest enables fallback. A present malformed, incomplete or drifted manifest, or unreadable live reference, fails. SHA-256 verifies compressed bytes, decoded JSON and the sorted identity set. Available PR103 is rescanned during fallback; previously observed identities remain reserved if it disappears. `YASA_REQUIRE_ALL_REFERENCES=1` requires live history. Optional overrides: `YASA_PR102_MANIFEST`, `YASA_BASELINE_ROOT`, `YASA_PR102_REPOSITORY`.

- Compressed SHA-256: `3c11602baf0166295f54c54c71aaf60e0df3ffce1d5ed31545f0e263e597169a`
- Decoded JSON SHA-256: `8a099424c632c164e2570cdee1434fe0bb4d7a6a22e7527f016c81f5b385b1cb`

### Verification

Two packs × two languages × configured / sources removed / sanitizers removed = 12 real CLI scans. Each project contains 162 separate files and custom entrypoints: all 108 source/sink pairs, 18 literal controls, 30 sanitizer cases and 6 unmonitored-argument controls. Expected raw counts per project: configured 138 (12 tagged), sources removed 0, sanitizers removed 132. All 30 clean controls remain empty. Assertions check exact signatures, attributes, file/line/column, ordered traces, contextual evidence, completed scan statistics and JS/TS parity.

```powershell
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
$env:YASA_REQUIRE_ALL_REFERENCES="1"
node -e "require('tsx/cjs');const Mocha=require('mocha');const m=new Mocha({timeout:1800000});m.addFile('test/rules-basic-handler/test-extended-js-security-ruleconfigs-batch35.ts');m.run(f=>{process.exitCode=f?1:0});"
npx.cmd prettier --check resource/example-rule-config/rule_config_js_mcp_sandbox_extended_ext35a.json resource/example-rule-config/rule_config_js_fintech_webhook_extended_ext35b.json test/rules-basic-handler/test-extended-js-security-ruleconfigs-batch35.ts docs/guide/extended-js-security-ruleconfigs-batch35.md
```

Artifacts are under ignored `logs/pr102-validation-artifacts`. To exercise portable mode without changing the real manifest, unset `YASA_REQUIRE_ALL_REFERENCES` and point `YASA_PR102_MANIFEST` at a nonexistent relative path. Remove a temporary dependency junction only with `[System.IO.Directory]::Delete('node_modules')`, never recursively.

## 中文

本批仅新增四个文件，提供 MCP 工具服务/代码解释器沙箱/容器执行/动态插件与支付网关/计费账本/Webhook/OIDC 联邦两个可选规则包，共 60 条。每包有 6 个输入源、18 个敏感调用和 6 个上下文净化契约，使用现有 `taint_flow_js_input` 与 `sanitizer`。

按上述相对命令显式加载规则包，JS/TS 均使用 `JavaScriptAnalyzer`。点分名称是应用自有适配器契约，应绑定实际审计过的接口或定制私有配置；不推断第三方 SDK 别名。对象整体跟踪。除 `sandboxPluginRegistry.installDescriptor` 和 `refundBeneficiaryBridge.replaceInstruction` 跟踪参数 1 外，其余均跟踪参数 0，参数从零计数。

上表完整列出输入、调用、策略和 ID。MCP 包分别要求工具能力与会话授权、资源定位和读取权限、解释器隔离与资源限制、路径规范化及挂载权限、容器身份与执行参数限制、插件可信来源及能力授权。金融包要求支付金额和商户绑定、计费账户归属及额度、账本平衡与租户隔离、事件身份验证及重放防护与目标白名单、成熟 OIDC 库验证和主体绑定、退款余额及收款方和审批限制。应用负责实现并审计策略，每项仅接收一个输入并返回批准值，每个 ID 仅关联同一行三个调用。

错误上下文、忽略返回值或错误参数数量均不应得到匹配标签。基线保留带净化证据的告警：正确捕获返回值产生两条原始 SARIF，分别携带一份和两份标签；标签不能证明策略安全，也不自动抑制结果。测试仅分析静态文本，不执行敏感操作或外部请求。

实时去重动态读取基线全部跟踪 JSON、PR1–PR99 全部提交中新增/修改/重命名目标 JSON，以及存在的 PR103 相邻工作树。路径由 Git 推导，校验标签、版本与逐引用回执；后续清单新增项同样扫描。新增规则的 120 个身份投影与历史及内部零碰撞，原有历史重叠不属于本批唯一性承诺。

仅清单缺失时允许内嵌 gzip/base64 回退，压缩字节、解压 JSON 和排序投影集均通过 SHA-256 校验。清单损坏、缺项、版本漂移或历史不可读直接失败。回退仍扫描存在的 PR103 并保留快照身份。`YASA_REQUIRE_ALL_REFERENCES=1` 强制实时历史。覆盖变量、快照统计和校验和见英文说明；可将清单覆盖变量设为不存在的相对路径验证回退，无需修改真实清单。

上述验证覆盖两个 TypeScript 检查、程序化 Mocha 和四文件格式检查。两包 × 两语言 × 三模式共 12 次真实 CLI 扫描，每项目 162 个文件和入口；原始结果依次为 138 条（12 条带标签）、0 条、132 条，30 个干净对照均为零。测试验证精确调用、属性、位置、顺序轨迹、标签、扫描统计与语言一致性。工件写入忽略目录，依赖 junction 用非递归目录删除 API 清理。
