# Extended JS/TS security RuleConfig packs — batch 29

## English

Two optional packs add 60 rules to the existing `taint_flow_js_input` checker. The IoT/edge pack covers edge device control, MQTT, OPC-UA, Modbus, firmware OTA and serial gateways. The observability/admin pack covers telemetry export, OpenTelemetry exporter configuration, profilers, feature flags, IAM administration and audit sinks. Each pack has 6 `TaintSource` paths, 18 `FuncCallTaintSink` rules and 6 contextual `FunctionCallSanitizer` rules. This change adds exactly four files.

### Loading and matching

Enable the existing `taint_flow_js_input` and `sanitizer` checkers. Select one pack with `--ruleConfigFile`; concatenate the top-level arrays in an application-owned configuration to load both. Both `.js` and `.ts` use `JavaScriptAnalyzer`.

```powershell
node --require tsx/cjs src/main.ts --language javascript --analyzer JavaScriptAnalyzer --checkerIds taint_flow_js_input,sanitizer --ruleConfigFile resource/example-rule-config/rule_config_js_iot_edge_extended_ext29a.json --report report/iot-edge29 path/to/project
```

Alternative: `resource/example-rule-config/rule_config_js_observability_admin_extended_ext29b.json`.

All dotted receivers and source paths are explicit application adapter contracts. They do not infer arbitrary SDK aliases or guarantee compatibility with particular SDK versions. Source paths describe application-owned input boundaries and apply to all files/functions. Bind application objects to these names or adjust a private configuration to the actual APIs. These are static data-flow models: a finding warrants review and does not establish exploitability. Test fixtures are inert source text analyzed by the CLI; adapter calls never execute.

Sink arguments are zero-based and object arguments are tracked as a whole. All sinks allow variable arity (`argNum: -1`). They monitor argument 0 except `serialPortGateway.writeFrame` and `auditArchiveGateway.persist`, which monitor argument 1 after a fixed port/archive context at argument 0. Review other sensitive arguments separately.

### Contextual policy contracts

`iotEdgePolicy.*` and `observabilityAdminPolicy.*` must be implemented and audited by the application. This patch provides modeling contracts, not validator implementations. Each policy must accept exactly one input and return the approved value. Each sanitizer ID is referenced by exactly three sinks in its own context. Wrong contexts, ignored returns and wrong arities must not inherit that approval.

| Pack / context                  | Policy function                                       | Required contract                                                                                                            |
| ------------------------------- | ----------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| iot_edge / edge                 | `iotEdgePolicy.authorizedTwinUpdate`                  | Authorize device and tenant, allowed twin keys, commands and configuration schemas.                                          |
| iot_edge / mqtt                 | `iotEdgePolicy.approvedMqttPayload`                   | Bind broker, tenant, topic and QoS to caller privileges; restrict retained messages and payload schema.                      |
| iot_edge / opcua                | `iotEdgePolicy.authorizedOpcUaWrite`                  | Authorize endpoint, namespace, node and method, and enforce typed values and write limits.                                   |
| iot_edge / modbus               | `iotEdgePolicy.approvedModbusWrite`                   | Restrict unit, function, register range, coil values, timing and operational bounds.                                         |
| iot_edge / ota                  | `iotEdgePolicy.verifiedOtaManifest`                   | Use established verification libraries for firmware authenticity; bind device, version, rollback policy and artifact origin. |
| iot_edge / serial               | `iotEdgePolicy.approvedSerialFrame`                   | Authorize port and protocol, bound frame lengths, and constrain device commands and framing.                                 |
| observability_admin / telemetry | `observabilityAdminPolicy.redactedTelemetryBatch`     | Authorize tenant and destination; redact secrets and personal data and bound telemetry size.                                 |
| observability_admin / exporter  | `observabilityAdminPolicy.approvedExporterOptions`    | Allow approved exporter endpoints, protocols, headers and credentials with network and TLS policy.                           |
| observability_admin / profiler  | `observabilityAdminPolicy.authorizedProfilerSettings` | Authorize target, session, sampling, duration and destination; restrict sensitive heap and stack data.                       |
| observability_admin / flags     | `observabilityAdminPolicy.approvedFlagChange`         | Authorize project and environment, validate flag schema and targeting, and enforce rollout bounds.                           |
| observability_admin / iam       | `observabilityAdminPolicy.authorizedIamChange`        | Bind tenant, principal and resource; enforce least privilege, allowed roles and approval requirements.                       |
| observability_admin / audit     | `observabilityAdminPolicy.validatedAuditRecord`       | Bind actor, tenant, event identity and timestamp; validate schema, redact secrets and constrain archive destinations.        |

The unchanged baseline retains findings carrying sanitizer evidence. A captured, correctly matched return emits two raw SARIF results, with one and two copies of its evidence tag. These tests assert that raw multiplicity. A sanitizer tag neither proves the policy implementation secure nor automatically suppresses a finding. Firmware authenticity verification uses established libraries; these rules do not implement cryptographic algorithms.

### Historical uniqueness and portability

Live mode dynamically reads all 554 tracked JSONs in the baseline and every added, modified or renamed JSON destination across PR1–PR89. Paths come from Git diffs, not the manifest's advisory file list. Baseline revision, required PR labels and commit IDs are verified. Both available siblings, `../../worktrees-wave27/pr90` and `../pr91`, are scanned read-only, including non-ignored untracked JSONs.

The embedded snapshot records 92 references, 1,842 JSON reads and 5,604 distinct historical projections. There are 3 non-strict-JSON reads across these references; their paths and content hashes are retained in the receipts. The new batch contributes 120 independent identity projections with zero internal or historical collisions. Projections are `(kind, fsig)`, `(calleeType, fsig)`, `('source', path)` and sanitizer `id`. Changing scope, arguments, attributes, checker IDs or receivers cannot disguise the corresponding reused identity. Historical rules may already overlap; the uniqueness guarantee concerns this new batch.

Only an absent manifest enables the portable gzip/base64 fallback. SHA-256 verifies the compressed bytes, decoded JSON and sorted identity set. A present but malformed or incomplete manifest, missing PR, revision drift or unreadable reference fails instead. Existing siblings are rescanned in fallback mode and all previously observed sibling identities remain reserved. Set `YASA_REQUIRE_ALL_REFERENCES=1` to require live history. Optional overrides: `YASA_PR92_MANIFEST`, `YASA_BASELINE_ROOT`, `YASA_PR92_REPOSITORY`.

- Compressed SHA-256: `6f8bfb50cf43ac075b4285b36656cb4e84092914111e26c871d8c9b3e0ff7331`
- Decoded JSON SHA-256: `b32b6655ccdefa53768277a51ec6444f87c7fe23b3b0cf0f5b9ce640a0217dfd`

### Verification

The suite checks exact inventory/schema, production RuleConfig/Checker/SanitizerChecker loading, all sanitizer IDs, independent collision projections, malformed/incomplete manifests, snapshot corruption and fallback selection. Two packs × two languages × configured / sources removed / sanitizers removed = 12 actual CLI scans. Every project contains 162 custom entrypoints in distinct files: 108 source/sink combinations, 18 literal controls, 30 sanitizer cases and 6 other-argument controls. Each configured project expects 138 raw findings (12 tagged), sources removed expects 0, and sanitizers removed expects 132. All 30 clean controls stay empty. Tests assert sink identity and attribute, ordered traces, exact file/line/column, sanitizer evidence, completed scan statistics and JS/TS parity.

```powershell
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
$env:YASA_REQUIRE_ALL_REFERENCES="1"
node -e "require('tsx/cjs');const Mocha=require('mocha');const m=new Mocha({timeout:1800000});m.addFile('test/rules-basic-handler/test-extended-js-security-ruleconfigs-batch29.ts');m.run(f=>{process.exitCode=f?1:0});"
npx.cmd prettier --check resource/example-rule-config/rule_config_js_iot_edge_extended_ext29a.json resource/example-rule-config/rule_config_js_observability_admin_extended_ext29b.json test/rules-basic-handler/test-extended-js-security-ruleconfigs-batch29.ts docs/guide/extended-js-security-ruleconfigs-batch29.md
```

Artifacts are written under ignored `logs/pr92-validation-artifacts`. To exercise fallback without changing the manifest, unset `YASA_REQUIRE_ALL_REFERENCES` and set `YASA_PR92_MANIFEST` to a nonexistent path. Remove a temporary dependency junction with `[System.IO.Directory]::Delete('node_modules')`, never recursively.

## 中文

本批仅新增四个文件，提供两个可选 JS/TS 规则包，共 60 条。IoT/边缘包覆盖设备控制、MQTT、OPC-UA、Modbus、固件 OTA 和串口网关；可观测性/管理包覆盖遥测导出、OpenTelemetry 导出器、性能剖析器、特性开关、IAM 管理及审计落盘。每包均为 6 个输入源、18 个敏感调用、6 个上下文净化规则，使用现有 taint_flow_js_input。

### 加载与适配

按上述命令通过 --ruleConfigFile 选择规则包，同时启用 taint_flow_js_input 和 sanitizer。JS/TS 均使用 JavaScriptAnalyzer；同时加载时在应用自有配置中合并两个顶层数组。所有点分路径和接收者名称都是应用适配器契约，不推断任意 SDK 别名，不保证特定 SDK 版本兼容。输入源表示应用自有信任边界，作用于所有文件和函数。应按实际接口绑定名称或修改私有配置。测试仅分析静态文本，不执行设备操作、固件更新、管理变更或外部网络调用。

参数从零计数，对象整体跟踪，sink 的 argNum 为 -1，允许可变参数。除 serialPortGateway.writeFrame 与 auditArchiveGateway.persist 跟踪参数 1 外，其他均跟踪参数 0；前两者参数 0 为端口或归档上下文。其他敏感参数需另行审核。

### 策略语义

应用需自行实现并审计 iotEdgePolicy._ 与 observabilityAdminPolicy._。每个策略仅接收一个输入，返回批准后的值；每个净化 ID 仅关联同一上下文的三个 sink。设备策略约束租户、设备和允许的控制参数；MQTT 策略绑定代理、主题、QoS 和载荷；OPC-UA 策略限制端点、节点和类型；Modbus 策略限制单元、寄存器和操作范围；OTA 策略使用成熟验证库校验固件真实性并约束设备、版本、回滚和来源；串口策略限制端口、协议、帧长度和命令。

管理策略分别约束遥测数据脱敏与目的地、导出器端点及网络/TLS/凭据、剖析目标和时长及敏感堆栈、特性开关环境与发布边界、IAM 主体和资源及最小权限、审计记录身份及时间戳和归档目的地。上表列出全部十二项契约。本补丁不提供策略实现，标签不能证明真实策略安全。当前基线保留带净化证据的告警：正确捕获返回值产生两条原始 SARIF，分别含一个和两个相同标签；错误上下文、忽略返回值和错误参数数量不应获得对应标签。测试保留真实数量，不把标签解释为自动抑制或可利用性证明。

### 去重与回退

实时模式读取基线全部 554 个跟踪 JSON，以及清单 PR1–PR89 全部提交的新增、修改、重命名目标 JSON，使用 Git 推导路径、批量读取历史 blob，校验基线版本、PR 标签及提交；只读扫描可用的 PR90 和 PR91 相邻工作树。快照包含 92 个引用、1842 次 JSON 读取、5604 个历史独立投影；3 次非严格 JSON 读取保留路径及内容哈希。新增 60 条规则的 120 个投影与历史及内部均零碰撞。投影独立检查规则类型/签名、接收者类型/签名、源路径、净化 ID；修改属性、参数或作用域不能掩盖重复。

只有清单不存在才可使用内嵌 gzip/base64 快照，压缩字节、解压 JSON 和投影集合均用 SHA-256 校验。清单损坏、不完整、缺少 PR、提交漂移、历史不可读均直接失败。回退仍重新扫描存在的相邻工作树，并保留已观察的历史身份。YASA_REQUIRE_ALL_REFERENCES=1 强制实时历史；其余环境变量见英文说明。

### 验证与复现

上述命令检查两个 TypeScript 配置、程序化 Mocha 与四文件 Prettier。两个规则包 × 两种语言 × 三种模式共 12 次真实 CLI 扫描。每个项目有 162 个文件及自定义入口，包含 108 个源/调用组合、18 个字面量对照、30 个净化案例和 6 个其他参数对照；原始结果分别为配置态 138 条（12 条带标签）、移除输入源 0 条、移除净化规则 132 条，30 个干净对照保持零告警。测试验证精确调用、属性、文件/行列、顺序轨迹、标签、扫描统计与 JS/TS 一致性。工件位于忽略目录 logs/pr92-validation-artifacts；可将清单覆盖变量指向不存在的路径来复现回退，不修改真实清单。临时依赖 junction 仅用非递归目录删除 API 清理。

## Complete inventory / 完整规则清单

All sink entries below monitor argument 0 unless annotated `(arg 1)`. 每个上下文的三个 sink 只引用本行净化 ID。

### iot_edge / ext29a

| Source / 输入源               | Context / 上下文 | Three sinks / 三个敏感调用                                                                               | Sanitizer ID / 净化 ID |
| ----------------------------- | ---------------- | -------------------------------------------------------------------------------------------------------- | ---------------------- |
| `edgeTwinUpdateRequest.patch` | edge             | `edgeDeviceTwin.patchReported`<br>`edgeCommandDispatcher.invoke`<br>`edgeGatewayConfig.apply`            | `ext29a.js.edge`       |
| `mqttIngressEnvelope.payload` | mqtt             | `mqttEdgePublisher.publishPayload`<br>`mqttCommandBridge.enqueue`<br>`mqttRetainedStore.replace`         | `ext29a.js.mqtt`       |
| `opcUaWriteRequest.value`     | opcua            | `opcUaWriteAdapter.writeValue`<br>`opcUaMethodGateway.call`<br>`opcUaAddressSpace.applyPatch`            | `ext29a.js.opcua`      |
| `modbusWriteRequest.values`   | modbus           | `modbusWriteAdapter.writeRegisters`<br>`modbusCoilGateway.write`<br>`modbusTransactionQueue.enqueue`     | `ext29a.js.modbus`     |
| `firmwareOtaRequest.manifest` | ota              | `firmwareOtaManager.schedule`<br>`firmwareManifestStore.activate`<br>`edgeBootSlotController.stage`      | `ext29a.js.ota`        |
| `serialGatewayRequest.frame`  | serial           | `serialFrameDispatcher.send`<br>`serialProtocolBridge.forward`<br>`serialPortGateway.writeFrame` (arg 1) | `ext29a.js.serial`     |

### observability_admin / ext29b

| Source / 输入源                    | Context / 上下文 | Three sinks / 三个敏感调用                                                                                            | Sanitizer ID / 净化 ID |
| ---------------------------------- | ---------------- | --------------------------------------------------------------------------------------------------------------------- | ---------------------- |
| `telemetryExportRequest.batch`     | telemetry        | `telemetryBatchRouter.exportBatch`<br>`traceExportGateway.send`<br>`metricExportRelay.flush`                          | `ext29b.js.telemetry`  |
| `otelExporterRequest.options`      | exporter         | `otelExporterRegistry.configure`<br>`otelCollectorGateway.setEndpoint`<br>`otelExportPipeline.replaceOptions`         | `ext29b.js.exporter`   |
| `profilingControlRequest.settings` | profiler         | `continuousProfilerController.startSession`<br>`profilingAgentGateway.configure`<br>`heapSnapshotExportQueue.enqueue` | `ext29b.js.profiler`   |
| `featureFlagAdminRequest.patch`    | flags            | `featureFlagAdminClient.upsertFlag`<br>`flagTargetingGateway.replaceRules`<br>`flagEnvironmentController.publish`     | `ext29b.js.flags`      |
| `iamBackplaneRequest.change`       | iam              | `iamRoleBackplane.updateBinding`<br>`serviceAccountAdminGateway.patch`<br>`tenantPermissionController.replacePolicy`  | `ext29b.js.iam`        |
| `auditSinkRequest.record`          | audit            | `auditTrailWriter.appendRecord`<br>`securityAuditRouter.forward`<br>`auditArchiveGateway.persist` (arg 1)             | `ext29b.js.audit`      |
