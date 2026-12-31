# Extended JS/TS security RuleConfig packs — batch 38

## English

Two optional application adapter packs add 60 rules to `taint_flow_js_input`: edge workers and observability/IoT. Each pack contains 6 sources, 18 sensitive calls and 6 contextual sanitizer contracts. Exactly four new files are added.

### Loading and matching

Enable `taint_flow_js_input` and `sanitizer`, explicitly selecting a pack. Both `.js` and `.ts` use `JavaScriptAnalyzer`. Concatenate the top-level arrays to load both packs.

```powershell
node --require tsx/cjs src/main.ts --language javascript --analyzer JavaScriptAnalyzer --checkerIds taint_flow_js_input,sanitizer --ruleConfigFile resource/example-rule-config/rule_config_js_edge_worker_extended_ext38a.json --report report/edge-worker38 path/to/project
```

The alternative is `resource/example-rule-config/rule_config_js_observability_iot_extended_ext38b.json`. Dotted names are application-owned adapter contracts; bind them to audited adapters or customize an application-owned configuration. They do not imply automatic SDK alias matching. Objects are tracked as a whole. Sinks use `argNum: -1` and zero-based indexes. All monitor argument 0 except `edgeRealtimeReplayBridge.openSubscription` and `ciArtifactReleaseBridge.attachAttestation`, which monitor argument 1 after a fixed context argument.

### Complete inventory and policy requirements

Every policy takes exactly one input and returns its approved value. Each ID applies only to the three sinks in its row. Applications must implement and audit these contracts; the analyzer models calls and cannot establish policy correctness.

### edge_worker / ext38a

| Context   | Source                                       | Three sinks                                                                                                                               | Policy / sanitizer ID                                              | Required contract                                                                                               |
| --------- | -------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------- |
| dispatch  | `edgeWorkerDispatchEnvelope.request`         | `edgeWorkerDispatchBridge.forwardRequest`<br>`edgeWorkerServiceBindingBridge.invokeService`<br>`edgeWorkerOriginBridge.routeRequest`      | `edgeWorkerPolicy.approvedDispatchRequest`<br>`ext38a.js.dispatch` | Bind tenant and worker identity to an allowed service, origin, method and request credentials.                  |
| wasm      | `wasmHostImportEnvelope.binding`             | `wasmHostImportBridge.attachBinding`<br>`wasmHostMemoryBridge.exposeRegion`<br>`wasmHostCapabilityBridge.installImport`                   | `edgeWorkerPolicy.approvedHostBinding`<br>`ext38a.js.wasm`         | Allow only reviewed host imports, bounded memory regions and caller-owned capabilities; deny ambient authority. |
| kv        | `edgeKvMutationEnvelope.record`              | `edgeKvMutationBridge.putRecord`<br>`edgeKvNamespaceBridge.deleteRecord`<br>`edgeKvBulkBridge.commitMutation`                             | `edgeWorkerPolicy.approvedKvMutation`<br>`ext38a.js.kv`            | Bind namespace and canonical key to the tenant; enforce write permission, size, retention and operation limits. |
| durable   | `durableActorCommandEnvelope.command`        | `durableActorDispatchBridge.sendCommand`<br>`durableActorStorageBridge.applyTransaction`<br>`durableActorAlarmBridge.scheduleCommand`     | `edgeWorkerPolicy.approvedDurableCommand`<br>`ext38a.js.durable`   | Authorize actor ownership, command type, transaction bounds, scheduling limits and replay identity.             |
| publish   | `edgeRealtimePublishEnvelope.message`        | `edgeRealtimeTopicBridge.publishMessage`<br>`edgeRealtimeChannelBridge.broadcastMessage`<br>`edgeRealtimeFanoutBridge.enqueueMessage`     | `edgeWorkerPolicy.approvedPublication`<br>`ext38a.js.publish`      | Bind producer, tenant and topic; validate message schema, size and rate, and prevent cross-tenant delivery.     |
| subscribe | `edgeRealtimeSubscribeEnvelope.subscription` | `edgeRealtimeSubscriptionBridge.attachListener`<br>`edgeRealtimeSessionBridge.joinChannel`<br>`edgeRealtimeReplayBridge.openSubscription` | `edgeWorkerPolicy.approvedSubscription`<br>`ext38a.js.subscribe`   | Authorize topic and session membership; constrain wildcard topics, replay range and subscriber lifetime.        |

### observability_iot / ext38b

| Context   | Source                                  | Three sinks                                                                                                                                        | Policy / sanitizer ID                                                        | Required contract                                                                                                                                    |
| --------- | --------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------- |
| collector | `otelCollectorIngressEnvelope.pipeline` | `otelCollectorPipelineBridge.installPipeline`<br>`otelCollectorReceiverBridge.attachReceiver`<br>`otelCollectorProcessorBridge.applyConfiguration` | `observabilityIotPolicy.approvedCollectorPipeline`<br>`ext38b.js.collector`  | Authorize pipeline ownership and reviewed receiver/processor types; restrict listeners, resource limits and secret references.                       |
| exporter  | `otelExporterRouteEnvelope.destination` | `otelExporterRouteBridge.setDestination`<br>`otelExporterTransportBridge.sendBatch`<br>`otelExporterCredentialBridge.bindDestination`              | `observabilityIotPolicy.approvedExporterDestination`<br>`ext38b.js.exporter` | Allow approved endpoint schemes and hosts; bind credentials and tenant, enforce TLS with established libraries, and redact sensitive telemetry.      |
| mqtt      | `iotMqttCommandEnvelope.publication`    | `iotMqttPublishBridge.sendCommand`<br>`iotMqttRetainedBridge.replacePublication`<br>`iotMqttBrokerRouteBridge.forwardPublication`                  | `observabilityIotPolicy.approvedMqttPublication`<br>`ext38b.js.mqtt`         | Bind device identity to permitted topic and operation; constrain wildcards, retained state, QoS, payload size and command expiry.                    |
| twin      | `iotDeviceTwinEnvelope.patch`           | `iotDeviceTwinDesiredBridge.applyPatch`<br>`iotDeviceTwinRegistryBridge.replaceDocument`<br>`iotDeviceTwinJobBridge.enqueuePatch`                  | `observabilityIotPolicy.approvedTwinPatch`<br>`ext38b.js.twin`               | Authorize device and tenant ownership, mutable fields, schema, version precondition and bounded device jobs.                                         |
| browser   | `headlessAutomationEnvelope.navigation` | `headlessAutomationPageBridge.navigate`<br>`headlessAutomationScriptBridge.evaluateAction`<br>`headlessAutomationDownloadBridge.saveArtifact`      | `observabilityIotPolicy.approvedBrowserAction`<br>`ext38b.js.browser`        | Allow reviewed navigation and action descriptors; constrain origins, scripts, browser permissions, credentials and download roots.                   |
| signer    | `ciArtifactSigningEnvelope.statement`   | `ciArtifactSigningBridge.signStatement`<br>`ciArtifactAttestationBridge.publishStatement`<br>`ciArtifactReleaseBridge.attachAttestation`           | `observabilityIotPolicy.approvedSigningStatement`<br>`ext38b.js.signer`      | Bind immutable artifact digest, repository, workflow identity and release authorization; use established signing libraries and approved key custody. |

### Evidence semantics

Wrong context, ignored returns and wrong arity must not gain matching evidence. The unchanged baseline retains findings with sanitizer evidence: a captured matching return emits two raw SARIF results carrying one and two copies of the contextual tag. Tags do not suppress findings or prove that the policy implementation is safe. Clean literal returns and unmonitored argument controls must stay empty. Fixtures are inert source text parsed by the analyzer; worker dispatch, WebAssembly host imports, storage writes, MQTT, browser actions and signing never execute.

### Historical uniqueness and portable fallback

Live mode reads all 554 tracked baseline JSONs and every added, modified or renamed JSON destination in all PR1–PR103 commits from `../../pr-deliverables/GIT_MANIFEST.json`. Paths come from Git diffs, independently of advisory manifest file lists. Required labels, commit revisions and the baseline revision are checked. Available sibling `../pr107` is scanned read-only, including non-ignored untracked JSONs. Later manifest entries are also scanned.

The embedded gzip/base64 snapshot contains 105 reference receipts, 1304 JSON reads and 6620 distinct historical projections. The 2 non-strict JSON reads retain names and content hashes in per-reference receipts. The new 60 rules have 120 independent projections with zero internal or historical collisions. Projections are `(kind, fsig)`, `(calleeType, fsig)`, `(source, path)` and sanitizer `id`. Scope, arguments and attributes cannot conceal reuse. Existing historical overlaps are outside this batch freshness guarantee.

Only an absent manifest enables fallback. A present malformed, incomplete or drifted manifest, or unreadable live reference, fails. SHA-256 verifies compressed bytes, decoded JSON and the sorted identity set. Available PR107 is rescanned during fallback, and previously observed identities remain reserved if it disappears. `YASA_REQUIRE_ALL_REFERENCES=1` requires live history. Optional overrides: `YASA_PR108_MANIFEST`, `YASA_BASELINE_ROOT`, `YASA_PR108_REPOSITORY`.

- Compressed SHA-256: `afdadf76f64d930cc7d69e3a0ef14b84f3f21e29f966511cba418a180b240bdb`
- Decoded JSON SHA-256: `7ecadd20044a5319e9e13346479f7e5d38350a2901bceea22813cdf41dea2714`

### Verification

Two packs × two languages × configured / sources removed / sanitizers removed = 12 real CLI scans. Each project has 162 distinct files and custom entrypoints: all 108 source/sink pairs, 18 literal controls, 30 sanitizer cases and 6 unmonitored-argument controls. Expected raw counts per project: configured 138 (12 tagged), sources removed 0, sanitizers removed 132. All 30 clean controls stay empty. Assertions check exact signatures, attributes, file/line/column, ordered traces, contextual evidence, completed scan statistics and JS/TS parity.

```powershell
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
$env:YASA_REQUIRE_ALL_REFERENCES="1"
node -e "require('tsx/cjs');const Mocha=require('mocha');const m=new Mocha({timeout:1800000});m.addFile('test/rules-basic-handler/test-extended-js-security-ruleconfigs-batch38.ts');m.run(f=>{process.exitCode=f?1:0});"
npx.cmd prettier --check resource/example-rule-config/rule_config_js_edge_worker_extended_ext38a.json resource/example-rule-config/rule_config_js_observability_iot_extended_ext38b.json test/rules-basic-handler/test-extended-js-security-ruleconfigs-batch38.ts docs/guide/extended-js-security-ruleconfigs-batch38.md
```

Artifacts are under ignored `logs/pr108-validation-artifacts`. To exercise portable mode without changing the real manifest, unset `YASA_REQUIRE_ALL_REFERENCES` and set `YASA_PR108_MANIFEST` to a nonexistent relative path. Remove a temporary dependency junction only with `[System.IO.Directory]::Delete('node_modules')`, never recursively.

## 中文

本批仅新增四个文件，提供边缘计算 Worker / WebAssembly 宿主桥接 / KV 与持久化 Actor / 实时发布订阅，以及 OpenTelemetry 采集导出 / IoT MQTT 与设备影子 / 无头浏览器 / CI 制品签名两个可选规则包，共 60 条。每包包含 6 个输入源、18 个敏感调用、6 个上下文净化契约，使用现有检查器。

按上述相对路径命令显式加载，JS/TS 均使用 JavaScriptAnalyzer。表中点分名称是应用自有适配器契约，需要绑定并审计实际接口。除订阅回放与制品证明关联调用跟踪参数 1 外，其余跟踪参数 0；参数从零计数。每项策略接收一个输入并返回批准值，ID 仅关联同一行三个调用。

上表完整列出输入、调用、策略及所需安全约束。边缘计算包要求租户与 Worker 调度授权、宿主导入能力与内存边界、KV 命名空间权限、持久化 Actor 命令与事务限制、消息发布权限和订阅隔离。观测与 IoT 包要求管道组件及监听权限、导出目标和凭据约束、MQTT 主题及命令权限、设备影子字段与版本约束、浏览器来源与动作及下载边界、签名制品摘要和工作流身份及发布授权。签名与 TLS 使用成熟库。应用负责实现并审计策略，分析器不能证明策略正确。

基线保留携带净化证据的告警：捕获正确上下文返回值产生两条原始 SARIF，分别含一份和两份标签。标签不自动抑制告警。错误上下文、忽略返回值、错误参数数量不能获得匹配标签；字面量返回值与非跟踪参数对照保持为空。测试只分析静态文本，不执行网络、存储、浏览器或签名操作。

实时去重读取基线全部跟踪 JSON、PR1–PR103 全部提交的新增/修改/重命名目标 JSON，以及存在的 PR107 相邻工作树。Git 独立推导文件路径，并校验版本和逐引用内容回执。四类身份投影分别比较，本批 120 个投影与历史及内部均无碰撞；历史已有重叠不属于本批保证。

仅清单缺失允许内嵌 gzip/base64 回退，压缩字节、解压 JSON 和排序投影集均进行 SHA-256 校验。清单损坏、缺项、版本漂移或引用不可读直接失败；回退仍扫描存在的 PR107，并保留快照身份。强制实时变量、覆盖变量、快照统计与校验和见英文说明。无需修改真实清单即可通过不存在的覆盖路径验证回退。

验证包含两个 TypeScript 检查、程序化 Mocha 与四文件格式检查。两包 × 两语言 × 三模式共 12 次真实 CLI 扫描，每项目 162 文件和入口；原始结果依次为 138 条（12 条带标签）、0 条、132 条，30 个干净对照均为空。断言检查精确调用、属性、位置、顺序轨迹、上下文标签、扫描完成统计和语言一致性。临时工件写入忽略目录，依赖 junction 只能用上述非递归 API 清理。
