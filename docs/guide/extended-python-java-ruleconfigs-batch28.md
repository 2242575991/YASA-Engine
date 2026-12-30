# Extended Python and Java RuleConfigs, batch 28 / Python 与 Java 扩展规则第 28 批

These opt-in packs add 60 rules on unmodified baseline
`eb812a9abfc8faf6fdb41627f3519aa7ce126201`: each language has six return-value
sources, 18 call sinks and six contextual return-value sanitizers. Python uses
`checkerIds: ["taint_flow_python_input"]` and grouped `FunctionCallSanitizer`
rules. Java uses `checkerIds: ["taint_flow_java_input"]` and the native flat
`sanitizers` array consumed directly by the baseline JavaAnalyzer.

本批新增 60 条可选规则，Python、Java 各 30 条：6 条 source、18 条 sink、
6 条限定上下文的 sanitizer。仅新增两个规则文件、一个测试文件和本文档；
加载规则无需修改引擎或 checker 注册文件，也不依赖其他批次的引擎修改。

## Load and interpret / 加载与解释

Create a temporary CLI config outside tracked files:

```json
{
  "language": "java",
  "analyzer": "JavaAnalyzer",
  "checkerIds": ["taint_flow_java_input", "sanitizer"],
  "checkerPackIds": [],
  "loadDefaultRule": false,
  "loadExternalRule": true,
  "workerCount": 1
}
```

Windows PowerShell, from the checkout root / 在工作树根目录执行：

```powershell
node --require tsx/cjs src/main.ts --configFilePath <java-cli.json> `
  --ruleConfigFile resource/example-rule-config/rule_config_java_extended_ext28.json `
  --report <java-report> --workerCount 1 <java-project>
```

For Python, use `language: "python"`, `analyzer: "PythonAnalyzer"` and
`checkerIds: ["taint_flow_python_input", "sanitizer"]` in the temporary config.
With Linux Node and executable uast4py, run in WSL:

```bash
node --require tsx/cjs src/main.ts --configFilePath <python-cli.json> \
  --ruleConfigFile resource/example-rule-config/rule_config_python_extended_ext28.json \
  --uastSDKPath "$YASA_UAST4PY" --report <python-report> --workerCount 1 <python-project>
```

Use normal application entrypoint collection. Tests add explicit entrypoints only
to temporary pack copies and use `--entrypointMode ONLY_CUSTOM`. Arguments are
zero-based, excluding the receiver. Sources use `scopeFile: "all"` and
`scopeFunc: "all"`.

Python matches lexical names: `request.query` is an aiohttp query multidict and
`form_data` is the result of `await request.post()`, restricted here to text form
fields. Flask `response` is a separate Response object with HTML content type;
the combined fixture parameters model independent framework boundaries. Adapt
lexical signatures to application variable names. `getall` does not validate
parameter cardinality. FileInput, iglob and dircmp perform I/O lazily; their call
rules identify input boundaries without proving subsequent consumption.

Java matches exact declared receiver types. Spring reactive body/form/multipart
sources tag returned containers and propagate derived values. Fixtures use
`.block()` to make static flows explicit; production reactive code should compose
publishers appropriately. Multipart headers are client input. The rules do not
claim that an arbitrary decoded object is a string.

Python 按限定变量名匹配，`form_data` 应来自 `await request.post()` 的文本表单值。
aiohttp 与 Flask 分别描述入口和输出边界，不要求应用同时使用两个框架。
Java 按声明类型匹配；测试中的 `.block()` 仅用于静态样例，不是生产异步代码建议。
文件比较、计数和元数据查询属于可选的敏感文件边界，告警本身不等于已证明漏洞。
平台模块、权限、路径授权与符号链接策略仍需按应用实际情况判断。

## Contextual numeric rendering / 数值渲染上下文

Python sanitizers cover `numpy.int8/int16/int32/int64/float32/float64` with one
string argument and trusted built-in `str` rendering. Only the HTML body sink
`response.set_data` references their `ext28.py.*` IDs. Java covers the six
one-argument Commons Lang NumberUtils factories in the inventory, rendered by
trusted `String.valueOf`; only GWT `Element.setInnerHTML` references their
`ext28.java.*` IDs. Numerical strings, including fixed NaN/Infinity spellings,
are suitable as HTML text under these assumptions.

Sanitizers tag returned values. Discarding the return, using another receiver,
qualifier or arity, or passing numeric text to file sinks does not receive the
contextual tag. The baseline retains tagged findings. These rules do not establish
path authorization, script/attribute/URL escaping, finite values, numeric ranges,
precision, conversion success or business validity. Imports, built-ins and
renderers must be trusted and unshadowed. NumPy array/custom-object inputs and
custom rendering are outside the string-to-scalar claim. NumberUtils factories
may throw for malformed or out-of-range input; applications must handle errors.

十二条 sanitizer 只声明“字符串转换成数值，再经可信函数渲染为 HTML 文本”的
限定场景；不证明转换成功、业务有效或路径获授权。NumPy 数组、自定义对象、
被替换的导入、额外拼接的不可信 HTML 以及脚本、属性和 URL 上下文均不在保证内。
基线保留告警并附加标签，测试直接检查原始标签和路径，不去重或改写结果。

## Historical collision audit / 历史去重

Tests dynamically read every tracked JSON in `../../worktrees/baseline` and every
added/modified/renamed JSON version from all PR1–PR89 commits in
`../../pr-deliverables/GIT_MANIFEST.json`. Actual changes are enumerated using
`git diff-tree --diff-filter=AMR -M -r -z` and read using `git show`; manifest
`files` lists never limit coverage. Existing `../../worktrees-wave27/pr90` and
`../pr92` are scanned read-only, including nonignored untracked JSONs. Linux Git
resolves Windows worktree pointers without rewriting them. The known empty
optional blacklist is counted but not parsed; other malformed JSON fails.

Independent projections are `(kind, fsig)`, `(calleeType, fsig)`, `('source', path)`
and sanitizer `id`. Empty and omitted receivers normalize identically. Language,
receiver, scope, attribute or argument changes cannot disguise a kind/signature
collision. The 60 new rules yield 132 projections with zero internal or historical
collisions.

The portable gzip snapshot captures 92 reference rows: baseline, all 89 commits
and both available siblings. It covers 1,840 JSON versions, 174 rule-bearing
document versions, 7,231 rule records and 5,468 distinct projections. Rule-document
SHA-256 receipts and an inventory digest are preserved; the decompressed snapshot
SHA-256 is verified before use. Baseline/commit receipts are checked against live
reads. Siblings are scanned live for new rules; captured identities remain reserved
even if a sibling disappears.

Only an absent manifest permits automatic snapshot fallback. A present incomplete
manifest, unavailable commit or changed historical rule-bearing JSON fails.
`YASA_REQUIRE_ALL_REFERENCES=1` requires live history. Fallback cannot audit later
unavailable sibling changes. Override paths with `YASA_PR91_MANIFEST`,
`YASA_PR91_REPOSITORY`, `YASA_BASELINE_ROOT`, `YASA_PR90_ROOT`, `YASA_PR92_ROOT`.

动态覆盖基线全部跟踪 JSON、PR1–PR89 实际 JSON 改动和存在的兄弟工作树。
四类投影独立去重。清单缺失时才使用经 SHA-256 验证的 gzip 快照；清单存在但
不完整、历史对象缺失或历史规则改变时立即失败。实时模式继续覆盖兄弟分支新规则，
快照只证明已捕获状态。

## Reproduce validation / 复现验证

Install dependencies normally, or temporarily junction `node_modules` to the
existing `../../YASA-Engine/node_modules` installation. Run on Windows:

```powershell
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
$env:YASA_EXT28_LANGUAGE = 'java'
$env:YASA_REQUIRE_ALL_REFERENCES = '1'
node --require tsx/cjs -e "const Mocha=require('mocha'); const m=new Mocha({timeout:900000,reporter:'json'}); m.addFile('test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch28.ts'); m.run(n=>{process.exitCode=n?1:0});"
```

The selector accepts `java`, `python`, `schema`. Leaving it unset runs both native
analyzers and requires both parser environments. The suite exports
`logs/pr91-validation-artifacts/run-linux.sh`. Prepare exact checkout inputs:

```powershell
@'
import hashlib,json,pathlib,tarfile
root=pathlib.Path.cwd(); out=root/'logs/pr91-validation-artifacts'; hashes={}
with tarfile.open(out/'linux-inputs.tar.gz','w:gz') as archive:
    for name in ['src','resource','package.json','tsconfig.json',
                 'test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch28.ts']:
        target=root/name; archive.add(target,arcname=name)
        for file in ([target] if target.is_file() else target.rglob('*')):
            if file.is_file():
                hashes[file.relative_to(root).as_posix()]=hashlib.sha256(file.read_bytes()).hexdigest()
(out/'linux-input-sha256.json').write_text(json.dumps(hashes,indent=2),encoding='utf-8')
'@ | python -
wsl.exe -d Ubuntu-24.04 -u root -- bash logs/pr91-validation-artifacts/run-linux.sh
```

The relative default archive is
`../../worktrees-wave20/pr61/logs/pr61-validation-artifacts/linux-runtime.tar.gz`.
Override with `YASA_LINUX_RUNTIME_ARCHIVE` when needed. The exported harness mounts
private tmpfs, extracts Linux `node_modules` and `tools`, verifies every copied
input against checkout and extracted bytes, runs `chmod +x` for `tools/node`,
`tools/esbuild`, `tools/uast4py`, and sets
`NODE_PATH="$track/YASA-Engine/node_modules"`. `YASA_LINUX_UAST4PY` can supply an
existing parser. `trap cleanup EXIT` preserves reports, unmounts tmpfs and writes
a cleanup receipt; unmount failure fails the run. Runtime data stays out of patches.

Both suites load all 60 rules through actual checker/sanitizer loaders. Each native
CLI matrix covers every source, sink and sanitizer, constant and reassignment
controls, ignored returns, wrong contexts, qualifiers/receivers, arity mismatches
and selected comparison/copy paths. Three scans compare production, removed
sources and removed sanitizers. Assertions check exact findings/tags, SARIF 2.1.0,
sink lines, entrypoints and source-to-sink code flows. Fixture programs are never
executed. For empty findings the baseline omits SARIF; tests require a completed
scan summary with an explicit zero count.

Validation on this baseline passed 262 Windows tests, 261 WSL tests and 185
portable-fallback tests (708 total). Java has 76 entrypoints, 28 clean controls,
48 production findings and six tagged findings. Python has 75 entrypoints,
27 clean controls, 54 production findings and twelve tagged traces. Baseline
Python exposes two raw traces for each sanitized rendering, with one and two
observations of the same tag. Removing sanitizers yields 48 untagged findings
per language; removing sources yields zero. Assertions preserve these exact
baseline results rather than deduplicating them.

本基线验证共通过 708 项测试：Windows 262、WSL 261、便携回退 185。
Python 每条数值渲染样例保留两条原始追踪及相应标签；两个语言移除 source 后均为
零告警，移除 sanitizer 后均为 48 条无标签告警。

For portable validation, preserve environment values, set
`YASA_EXT28_LANGUAGE=schema`, point `YASA_PR91_MANIFEST` at an absent temporary path,
unset `YASA_REQUIRE_ALL_REFERENCES`, run the same Mocha command, then restore the
environment. This does not change the real manifest.

```powershell
npx.cmd prettier --check resource/example-rule-config/rule_config_python_extended_ext28.json resource/example-rule-config/rule_config_java_extended_ext28.json test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch28.ts docs/guide/extended-python-java-ruleconfigs-batch28.md
git diff --check
git diff --cached --check
# Delete only the temporary junction, never its dependency target:
[System.IO.Directory]::Delete((Join-Path (Get-Location) 'node_modules'))
# Remove only temporary worktree reports/logs after recording results:
node -e "require('fs').rmSync('report',{recursive:true,force:true});require('fs').rmSync('logs',{recursive:true,force:true})"
```

Windows 使用真实 JavaAnalyzer，WSL 在私有 tmpfs 内使用真实 PythonAnalyzer 与
uast4py；逐文件校验运行输入并在退出时清理挂载。样例只做静态分析，不执行文件操作。
提交前确认仅四个新增文件，用独立临时索引在干净基线上执行
`git apply --check --index`，保持基线索引和其他工作树不变。

## Rule inventory / 规则清单

### Python

| Kind / 类型 | Signature / 签名       | Receiver / 接收者 | Arguments / 参数 | Context / 上下文                                                                           |
| ----------- | ---------------------- | ----------------- | ---------------- | ------------------------------------------------------------------------------------------ |
| sources     | `request.query.get`    | `lexical`         | return           | aiohttp decoded query string                                                               |
| sources     | `request.query.getall` | `lexical`         | return           | aiohttp decoded query string                                                               |
| sources     | `request.query.getone` | `lexical`         | return           | aiohttp decoded query string                                                               |
| sources     | `form_data.get`        | `lexical`         | return           | aiohttp form_data bound to await request.post(); text fields only                          |
| sources     | `form_data.getall`     | `lexical`         | return           | aiohttp form_data bound to await request.post(); text fields only                          |
| sources     | `form_data.getone`     | `lexical`         | return           | aiohttp form_data bound to await request.post(); text fields only                          |
| sinks       | `io.open_code`         | `lexical`         | 0                | Python source file read                                                                    |
| sinks       | `gzip.open`            | `lexical`         | 0                | Gzip file read/write path                                                                  |
| sinks       | `gzip.GzipFile`        | `lexical`         | 0                | Gzip file constructor path                                                                 |
| sinks       | `bz2.open`             | `lexical`         | 0                | Bzip2 file read/write path                                                                 |
| sinks       | `bz2.BZ2File`          | `lexical`         | 0                | Bzip2 file constructor path                                                                |
| sinks       | `lzma.open`            | `lexical`         | 0                | LZMA file read/write path                                                                  |
| sinks       | `lzma.LZMAFile`        | `lexical`         | 0                | LZMA file constructor path                                                                 |
| sinks       | `filecmp.cmp`          | `lexical`         | 0, 1             | File comparison paths                                                                      |
| sinks       | `filecmp.cmpfiles`     | `lexical`         | 0, 1, 2          | Comparison directories and relative common filenames                                       |
| sinks       | `filecmp.dircmp`       | `lexical`         | 0, 1             | Lazy directory comparison roots; consume properties to perform I/O                         |
| sinks       | `fileinput.input`      | `lexical`         | 0                | Lazy input filenames; consume iterator to read                                             |
| sinks       | `fileinput.FileInput`  | `lexical`         | 0                | Lazy input filenames; consume iterator to read                                             |
| sinks       | `glob.iglob`           | `lexical`         | 0                | Lazy filesystem glob; consume iterator to enumerate                                        |
| sinks       | `dbm.open`             | `lexical`         | 0                | DBM database pathname                                                                      |
| sinks       | `dbm.dumb.open`        | `lexical`         | 0                | Portable DBM pathname                                                                      |
| sinks       | `dbm.gnu.open`         | `lexical`         | 0                | GNU DBM pathname; optional platform module                                                 |
| sinks       | `dbm.ndbm.open`        | `lexical`         | 0                | NDBM pathname; optional platform module                                                    |
| sinks       | `response.set_data`    | `lexical`         | 0                | Flask Response body configured as text/html; numeric text only                             |
| sanitizers  | `numpy.int8`           | `lexical`         | 0                | Trusted NumPy numeric scalar from string input, rendered by built-in str in HTML text only |
| sanitizers  | `numpy.int16`          | `lexical`         | 0                | Trusted NumPy numeric scalar from string input, rendered by built-in str in HTML text only |
| sanitizers  | `numpy.int32`          | `lexical`         | 0                | Trusted NumPy numeric scalar from string input, rendered by built-in str in HTML text only |
| sanitizers  | `numpy.int64`          | `lexical`         | 0                | Trusted NumPy numeric scalar from string input, rendered by built-in str in HTML text only |
| sanitizers  | `numpy.float32`        | `lexical`         | 0                | Trusted NumPy numeric scalar from string input, rendered by built-in str in HTML text only |
| sanitizers  | `numpy.float64`        | `lexical`         | 0                | Trusted NumPy numeric scalar from string input, rendered by built-in str in HTML text only |

### Java

| Kind / 类型 | Signature / 签名                | Receiver / 接收者                                                | Arguments / 参数 | Context / 上下文                                                                 |
| ----------- | ------------------------------- | ---------------------------------------------------------------- | ---------------- | -------------------------------------------------------------------------------- |
| sources     | `pathVariable`                  | `org.springframework.web.reactive.function.server.ServerRequest` | return           | Decoded route variable                                                           |
| sources     | `pathVariables`                 | `org.springframework.web.reactive.function.server.ServerRequest` | return           | Decoded route variable map                                                       |
| sources     | `queryParams`                   | `org.springframework.web.reactive.function.server.ServerRequest` | return           | Decoded query multimap                                                           |
| sources     | `formData`                      | `org.springframework.web.reactive.function.server.ServerRequest` | return           | URL-encoded form body; reactive container source                                 |
| sources     | `multipartData`                 | `org.springframework.web.reactive.function.server.ServerRequest` | return           | Multipart part headers; reactive container source                                |
| sources     | `bodyToMono`                    | `org.springframework.web.reactive.function.server.ServerRequest` | return           | Body decoded as String; reactive container source                                |
| sinks       | `copyDirectory`                 | `org.apache.commons.io.file.PathUtils`                           | 0, 1             | Directory copy source and target                                                 |
| sinks       | `createParentDirectories`       | `org.apache.commons.io.file.PathUtils`                           | 0                | Parent-directory creation path                                                   |
| sinks       | `deleteFile`                    | `org.apache.commons.io.file.PathUtils`                           | 0                | File deletion path                                                               |
| sinks       | `deleteOnExit`                  | `org.apache.commons.io.file.PathUtils`                           | 0                | Deferred file deletion path                                                      |
| sinks       | `directoryAndFileContentEquals` | `org.apache.commons.io.file.PathUtils`                           | 0, 1             | Recursive directory/file content comparison                                      |
| sinks       | `directoryContentEquals`        | `org.apache.commons.io.file.PathUtils`                           | 0, 1             | Directory entry comparison                                                       |
| sinks       | `fileContentEquals`             | `org.apache.commons.io.file.PathUtils`                           | 0, 1             | File content comparison                                                          |
| sinks       | `countDirectory`                | `org.apache.commons.io.file.PathUtils`                           | 0                | Recursive directory counts                                                       |
| sinks       | `countDirectoryAsBigInteger`    | `org.apache.commons.io.file.PathUtils`                           | 0                | Recursive directory counts as big integers                                       |
| sinks       | `isEmpty`                       | `org.apache.commons.io.file.PathUtils`                           | 0                | File or directory emptiness probe                                                |
| sinks       | `isEmptyDirectory`              | `org.apache.commons.io.file.PathUtils`                           | 0                | Directory emptiness probe                                                        |
| sinks       | `isEmptyFile`                   | `org.apache.commons.io.file.PathUtils`                           | 0                | File emptiness probe                                                             |
| sinks       | `readBasicFileAttributes`       | `org.apache.commons.io.file.PathUtils`                           | 0                | Basic file metadata read                                                         |
| sinks       | `readDosFileAttributes`         | `org.apache.commons.io.file.PathUtils`                           | 0                | DOS file metadata read; platform dependent                                       |
| sinks       | `readOsFileAttributes`          | `org.apache.commons.io.file.PathUtils`                           | 0                | OS-specific file metadata read                                                   |
| sinks       | `readPosixFileAttributes`       | `org.apache.commons.io.file.PathUtils`                           | 0                | POSIX file metadata read; platform dependent                                     |
| sinks       | `setReadOnly`                   | `org.apache.commons.io.file.PathUtils`                           | 0                | Read-only file attribute mutation                                                |
| sinks       | `setInnerHTML`                  | `com.google.gwt.dom.client.Element`                              | 0                | GWT DOM raw markup boundary; numeric text only                                   |
| sanitizers  | `createInteger`                 | `org.apache.commons.lang3.math.NumberUtils`                      | 0                | Commons Lang numeric factory; trusted String.valueOf rendering in HTML text only |
| sanitizers  | `createLong`                    | `org.apache.commons.lang3.math.NumberUtils`                      | 0                | Commons Lang numeric factory; trusted String.valueOf rendering in HTML text only |
| sanitizers  | `createFloat`                   | `org.apache.commons.lang3.math.NumberUtils`                      | 0                | Commons Lang numeric factory; trusted String.valueOf rendering in HTML text only |
| sanitizers  | `createDouble`                  | `org.apache.commons.lang3.math.NumberUtils`                      | 0                | Commons Lang numeric factory; trusted String.valueOf rendering in HTML text only |
| sanitizers  | `createBigInteger`              | `org.apache.commons.lang3.math.NumberUtils`                      | 0                | Commons Lang numeric factory; trusted String.valueOf rendering in HTML text only |
| sanitizers  | `createBigDecimal`              | `org.apache.commons.lang3.math.NumberUtils`                      | 0                | Commons Lang numeric factory; trusted String.valueOf rendering in HTML text only |

## API references / API 依据

- [aiohttp query and form data](https://docs.aiohttp.org/en/stable/web_reference.html)
- [multidict get/getall/getone](https://multidict.aio-libs.org/en/stable/multidict/)
- [Python io.open_code](https://docs.python.org/3/library/io.html#io.open_code)
- [Python gzip](https://docs.python.org/3/library/gzip.html), [bz2](https://docs.python.org/3/library/bz2.html), [lzma](https://docs.python.org/3/library/lzma.html)
- [Python filecmp](https://docs.python.org/3/library/filecmp.html), [fileinput](https://docs.python.org/3/library/fileinput.html), [glob](https://docs.python.org/3/library/glob.html), [dbm](https://docs.python.org/3/library/dbm.html)
- [Flask Response](https://flask.palletsprojects.com/en/stable/api/#flask.Response.set_data)
- [NumPy numeric scalars](https://numpy.org/doc/stable/reference/arrays.scalars.html)
- [Spring reactive ServerRequest](https://docs.spring.io/spring-framework/docs/current/javadoc-api/org/springframework/web/reactive/function/server/ServerRequest.html)
- [Commons IO PathUtils](https://commons.apache.org/proper/commons-io/apidocs/org/apache/commons/io/file/PathUtils.html)
- [Commons Lang NumberUtils](https://commons.apache.org/proper/commons-lang/apidocs/org/apache/commons/lang3/math/NumberUtils.html)
- [GWT Element.setInnerHTML](https://www.gwtproject.org/javadoc/latest/com/google/gwt/dom/client/Element.html)
