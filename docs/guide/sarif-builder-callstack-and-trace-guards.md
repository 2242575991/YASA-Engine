# SARIF builder callstack and trace guards / SARIF 构建器调用栈与轨迹保护

## English

YASA's `src/engine/analyzer/common/sarif.ts` builds locations, code flows and
callstacks for the SARIF 2.1.0 report wrapper. Synthetic AST nodes and incomplete
checker payloads can reach these builders without hashes or complete arrays.
The builders now handle these boundary cases while keeping valid report output
unchanged.

### Callstacks

`prepareCallstackElements(callstack, sinkNode)` accepts an array of closure or
scope frames. A non-array callstack contributes no method frames. Sparse and
nullish entries are skipped. Supported frames (`vtype: 'fclos'` or `'scope'`)
contribute `{ type: 0, nodeHash }` only when `ast.node._meta.nodehash` is a
non-empty string. Valid ordering and duplicate hashes are preserved.

A sink contributes `{ type: 1, nodeHash }` only when `sinkNode._meta.nodehash`
is a non-empty string. A valid sink is still included when its callstack is
missing or malformed. An unhashed synthetic sink contributes no callstack entry.
This matches the non-empty hashes produced by `src/util/ast-util.ts` and the
hash expectations in the existing SARIF code-flow quality test.

```ts
const { prepareCallstackElements } = require('./src/engine/analyzer/common/sarif')

prepareCallstackElements([null], {}) // []
prepareCallstackElements(undefined, { _meta: { nodehash: 'sink' } })
// [{ type: 1, nodeHash: 'sink' }]
```

Previously the first call threw a `TypeError`. With an empty input array and an
unhashed sink, the old implementation produced `{ type: 1, nodeHash: undefined }`;
JSON serialization then removed `nodeHash` from that entry.

### Traces, snippets and results

- `prepareTrace` treats non-array inputs as empty traces and skips sparse,
  nullish and primitive entries. Retained locations receive contiguous labels
  `Step 0`, `Step 1`, and so on. Valid locations keep their physical location and
  properties, including locations whose physical location is optional. The empty
  envelope remains `[{ threadFlows: [{ locations: [] }] }]`.
- `prepareLocation` keeps string snippets unchanged. Other values use
  `String(snippetText ?? '')`: null and undefined become `''`, `42` becomes
  `'42'`, and `false` becomes `'false'`. Coordinates, URIs, hashes, affected names
  and property bags retain their existing handling.
- `prepareResult` defaults nullish callstack arrays to `[]`. A non-array
  sanitizer-tag collection is treated as empty; nullish and primitive entries
  are omitted from tag arrays. Valid tag objects use the existing sanitizer
  formatter. Its empty result stays `''`, preserving the established caller
  contract. Valid sanitizer objects retain the formatter's existing expectations
  for their nested AST and sanitizer callstack fields.

The builders create new output arrays and leave caller-owned arrays unchanged.
The report wrapper continues to use `version: '2.1.0'`, the same tool metadata,
and the existing graphs, result and code-flow structure.

### Verification

The dedicated test file covers malformed inputs, sparse arrays, hash validation,
ordering, frozen inputs, snippet conversion, sanitizer formatting, optional
properties and serialization through `TaintOutputStrategy`:

```sh
node -e "require('tsx/cjs'); const Mocha = require('mocha'); const m = new Mocha(); m.addFile('test/checker/test-sarif-builder-guards.ts'); m.run(n => { process.exitCode = n ? 1 : 0 })"
npx tsc --noEmit
npx tsc -p tsconfig.change-impact.json --noEmit
npx prettier --check src/engine/analyzer/common/sarif.ts test/checker/test-sarif-builder-guards.ts docs/guide/sarif-builder-callstack-and-trace-guards.md
```

For a real CLI comparison, run the same input and rule configuration before and
after the change with `node --require tsx/cjs src/main.ts <input> --analyzer
JavaScriptAnalyzer --checkerIds taint_flow_test --ruleConfigFile
resource/example-rule-config/rule_config_test.json --report <dir> --workerCount 1`.
A harmless fixture such as
`function sample() { const value = __taint_src; __taint_sink(value); } sample();`
produces findings whose valid SARIF output can be compared directly. Keep
baseline test failures recorded separately when comparing the wider test suite.

## 中文

`src/engine/analyzer/common/sarif.ts` 为 SARIF 2.1.0 报告构造位置、轨迹和调用栈。
合成 AST 节点或不完整的 checker 数据可能缺少哈希，数组中也可能存在空项。
本修复在构建器边界处理这些输入，并保留有效报告的现有格式。

### 调用栈

`prepareCallstackElements` 仅遍历数组，跳过稀疏项及 `null`、`undefined` 帧。
`fclos` 和 `scope` 帧的 `ast.node._meta.nodehash` 必须是非空字符串，才能输出
`type: 0`。有效帧的原始顺序和重复哈希均保留。

sink 的 `_meta.nodehash` 同样必须是非空字符串，才能追加 `type: 1`。
即使调用栈缺失，有效 sink 仍会输出；无哈希的合成 sink 则不会生成缺少
`nodeHash` 的调用栈项。上游 AST 哈希生成器及现有 SARIF 质量测试均采用非空哈希。

旧实现会在读取空帧或遍历非数组对象时抛出 `TypeError`，还会为无哈希 sink
生成 `{ type: 1, nodeHash: undefined }`，导致 JSON 序列化后丢失 `nodeHash`。

### 轨迹、代码片段及结果

- `prepareTrace` 将非数组输入视为空轨迹，跳过稀疏项、空项及基本类型项。
  保留下来的位置从 `Step 0` 连续编号。有效位置的 `physicalLocation` 和
  `properties` 保持不变，空轨迹仍使用原有 `threadFlows` 包装。
- `prepareLocation` 原样保留字符串片段；其他值按 `String(snippetText ?? '')`
  转换，因此空值变为 `''`，数字和布尔值转换为相应字符串。位置坐标、URI、
  哈希、受影响节点名及属性袋继续遵循现有处理方式。
- `prepareResult` 将空调用栈默认设为 `[]`。非数组 sanitizer 集合视为空集合，
  数组中的空项及基本类型项会被跳过。有效对象仍交给现有格式化器，空集合的
  输出继续为 `''`，保证调用方兼容。有效 sanitizer 对象内部的 AST 与调用栈字段
  仍遵循原格式化器的结构约定。

构建器不会修改调用方持有的数组。SARIF 版本、工具元数据、graphs、results 和
codeFlows 的现有组织方式保持一致。

### 验证

`test/checker/test-sarif-builder-guards.ts` 覆盖空值及非数组输入、稀疏数组、哈希校验、
顺序和重复项、冻结输入、代码片段转换、sanitizer 格式、可选属性，以及真实
`TaintOutputStrategy` 的序列化路径。上面的命令可执行专项测试、两项类型检查及
格式检查。Windows 环境可使用 `npx.cmd`。

真实 CLI 对照应对同一输入分别使用修复前后版本，均指定 `--report <dir>` 和
`--workerCount 1`，比较 `report.sarif`。上述无害 JS 示例也可保存为 `.ts`，验证
JS/TS 两条路径。全量套件中的基线失败应单独记录，并核对是否出现新增失败。
