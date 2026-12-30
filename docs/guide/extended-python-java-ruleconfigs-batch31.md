# Extended Python and Java RuleConfig packs, batch 31 / Python 与 Java 扩展规则集第 31 批

These opt-in packs add 60 rules to the unmodified baseline engine: each language
has six return-value sources, eighteen argument sinks, and six contextual return
sanitizers. Enable `taint_flow_python_input` or `taint_flow_java_input` together
with the existing `sanitizer` checker. No checker registry change is required.

两份按需加载的配置共新增 60 条规则，每种语言包含 6 条返回值污点源、18 条参数
污点汇和 6 条上下文返回值净化规则。启用对应输入检查器与已有的 `sanitizer`
检查器即可，无需修改检查器注册表。

## Loading and scope / 加载与适用范围

Use `resource/example-rule-config/rule_config_python_extended_ext31.json` or
`resource/example-rule-config/rule_config_java_extended_ext31.json` as
`--ruleConfigFile`. Python uses the grouped `FunctionCallSanitizer` schema;
Java deliberately uses a flat `sanitizers` array, which baseline
`JavaAnalyzer.loadAllSanitizer()` iterates directly. All sanitizer IDs start
with `ext31.py.` or `ext31.java.` and appear only on the corresponding HTML sink.

Python 匹配完整调用名，Java 同时匹配方法名与 `calleeType`。Python 的 Path 规则
覆盖显式非绑定调用，例如 `pathlib.Path.stat(pathlib.Path(value))`；这不代表
引擎能够识别任意别名或 `some_path.stat()` 实例写法。路径汇标识需审查的文件系统
边界；实际风险仍取决于目录约束、权限和应用语义，元数据查询也不等同于文件读取。

Python source contexts include aiohttp header multidicts and Werkzeug request
collections. They describe distinct framework contexts, rather than one request
object implementing every API. Java sources target the Jooby 3.x `io.jooby.Context` API.
All fixtures are parsed as static input and are never executed.

Python 污点源分别适用于 aiohttp 多值请求头与 Werkzeug 请求集合，并非要求同一
请求对象实现所有接口。Java 污点源适用于 Jooby 上下文。所有测试样例仅供静态分析，
不会真正执行文件操作或启动 Web 服务。

## Rule inventory / 规则明细

### Python / Python

| Kind / ??  | Signature / ??               | Context and selected arguments / ?????                                                                                    |
| ---------- | ---------------------------- | ------------------------------------------------------------------------------------------------------------------------- |
| sources    | `request.headers.getall`     | aiohttp CIMultiDictProxy header values                                                                                    |
| sources    | `request.headers.getone`     | aiohttp CIMultiDictProxy first header value                                                                               |
| sources    | `request.headers.getlist`    | Werkzeug EnvironHeaders values                                                                                            |
| sources    | `request.files.getlist`      | Werkzeug upload filename supplied by client                                                                               |
| sources    | `request.values.to_dict`     | Werkzeug combined query/form mapping                                                                                      |
| sources    | `request.args.to_dict`       | Werkzeug query mapping                                                                                                    |
| sinks      | `pathlib.Path.exists`        | Explicit unbound Path method; exists; args 0                                                                              |
| sinks      | `pathlib.Path.is_file`       | Explicit unbound Path method; is_file; args 0                                                                             |
| sinks      | `pathlib.Path.is_dir`        | Explicit unbound Path method; is_dir; args 0                                                                              |
| sinks      | `pathlib.Path.stat`          | Explicit unbound Path method; stat; args 0                                                                                |
| sinks      | `pathlib.Path.lstat`         | Explicit unbound Path method; lstat; args 0                                                                               |
| sinks      | `pathlib.Path.iterdir`       | Explicit unbound Path method; iterdir; args 0                                                                             |
| sinks      | `pathlib.Path.glob`          | Explicit unbound Path method; glob; args 0                                                                                |
| sinks      | `pathlib.Path.rglob`         | Explicit unbound Path method; rglob; args 0                                                                               |
| sinks      | `pathlib.Path.mkdir`         | Explicit unbound Path method; mkdir; args 0                                                                               |
| sinks      | `pathlib.Path.unlink`        | Explicit unbound Path method; unlink; args 0                                                                              |
| sinks      | `pathlib.Path.rmdir`         | Explicit unbound Path method; rmdir; args 0                                                                               |
| sinks      | `pathlib.Path.rename`        | Explicit unbound Path method; rename; args 0, 1                                                                           |
| sinks      | `pathlib.Path.replace`       | Explicit unbound Path method; replace; args 0, 1                                                                          |
| sinks      | `pathlib.Path.symlink_to`    | Explicit unbound Path method; symlink_to; args 0, 1                                                                       |
| sinks      | `pathlib.Path.hardlink_to`   | Explicit unbound Path method; hardlink_to; args 0, 1                                                                      |
| sinks      | `pathlib.Path.touch`         | Explicit unbound Path method; touch; args 0                                                                               |
| sinks      | `pathlib.Path.chmod`         | Explicit unbound Path method; chmod; args 0                                                                               |
| sinks      | `werkzeug.wrappers.Response` | Werkzeug raw HTML response body; args 0                                                                                   |
| sanitizers | `numpy.uint8`                | Trusted NumPy scalar conversion of string input followed by built-in str, HTML text only; `ext31.py.uint8-html-text`      |
| sanitizers | `numpy.uint16`               | Trusted NumPy scalar conversion of string input followed by built-in str, HTML text only; `ext31.py.uint16-html-text`     |
| sanitizers | `numpy.uint32`               | Trusted NumPy scalar conversion of string input followed by built-in str, HTML text only; `ext31.py.uint32-html-text`     |
| sanitizers | `numpy.uint64`               | Trusted NumPy scalar conversion of string input followed by built-in str, HTML text only; `ext31.py.uint64-html-text`     |
| sanitizers | `numpy.float16`              | Trusted NumPy scalar conversion of string input followed by built-in str, HTML text only; `ext31.py.float16-html-text`    |
| sanitizers | `numpy.longdouble`           | Trusted NumPy scalar conversion of string input followed by built-in str, HTML text only; `ext31.py.longdouble-html-text` |

### Java / Java

| Kind / ??  | Signature / ??                                                    | Context and selected arguments / ?????                                                                                                                         |
| ---------- | ----------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| sources    | `io.jooby.Context` ? `query`                                      | Jooby query parameter                                                                                                                                          |
| sources    | `io.jooby.Context` ? `form`                                       | Jooby form field                                                                                                                                               |
| sources    | `io.jooby.Context` ? `header`                                     | Jooby header value                                                                                                                                             |
| sources    | `io.jooby.Context` ? `cookie`                                     | Jooby cookie value                                                                                                                                             |
| sources    | `io.jooby.Context` ? `pathMap`                                    | Jooby route parameter map                                                                                                                                      |
| sources    | `io.jooby.Context` ? `formMap`                                    | Jooby form parameter map                                                                                                                                       |
| sinks      | `com.google.common.io.MoreFiles` ? `asByteSource`                 | Deferred byte source; read consumes file; args 0                                                                                                               |
| sinks      | `com.google.common.io.MoreFiles` ? `asByteSink`                   | Deferred byte sink; write opens file; args 0                                                                                                                   |
| sinks      | `com.google.common.io.MoreFiles` ? `asCharSource`                 | Deferred text source; read consumes file; args 0                                                                                                               |
| sinks      | `com.google.common.io.MoreFiles` ? `asCharSink`                   | Deferred text sink; write opens file; args 0                                                                                                                   |
| sinks      | `com.google.common.io.MoreFiles` ? `equal`                        | File byte comparison paths; args 0, 1                                                                                                                          |
| sinks      | `com.google.common.io.MoreFiles` ? `deleteRecursively`            | Recursive deletion path; args 0                                                                                                                                |
| sinks      | `com.google.common.io.MoreFiles` ? `deleteDirectoryContents`      | Directory contents deletion path; args 0                                                                                                                       |
| sinks      | `com.google.common.io.Files` ? `map`                              | Guava memory-mapped file; args 0                                                                                                                               |
| sinks      | `java.nio.file.Files` ? `createTempFile`                          | Temporary file/directory parent location; args 0                                                                                                               |
| sinks      | `java.nio.file.Files` ? `createTempDirectory`                     | Temporary file/directory parent location; args 0                                                                                                               |
| sinks      | `org.apache.commons.io.FileUtils` ? `moveFile`                    | Commons IO file path: moveFile; args 0, 1                                                                                                                      |
| sinks      | `org.apache.commons.io.FileUtils` ? `sizeOfAsBigInteger`          | Commons IO file path: sizeOfAsBigInteger; args 0                                                                                                               |
| sinks      | `org.apache.commons.io.FileUtils` ? `sizeOfDirectoryAsBigInteger` | Commons IO file path: sizeOfDirectoryAsBigInteger; args 0                                                                                                      |
| sinks      | `org.apache.commons.io.FileUtils` ? `waitFor`                     | Commons IO file path: waitFor; args 0                                                                                                                          |
| sinks      | `java.io.PrintWriter` ? `PrintWriter`                             | Filename constructor; args 0                                                                                                                                   |
| sinks      | `java.util.jar.JarFile` ? `JarFile`                               | Filename constructor; args 0                                                                                                                                   |
| sinks      | `java.util.zip.ZipFile` ? `ZipFile`                               | Filename constructor; args 0                                                                                                                                   |
| sinks      | `org.jsoup.nodes.Element` ? `prepend`                             | jsoup raw HTML inserted before existing children; args 0                                                                                                       |
| sanitizers | `org.apache.commons.lang3.math.NumberUtils` ? `isCreatable`       | Only the returned boolean/Boolean rendered as trusted String.valueOf text; never validates or sanitizes original input; `ext31.java.isCreatable-html-text`     |
| sanitizers | `org.apache.commons.lang3.math.NumberUtils` ? `isParsable`        | Only the returned boolean/Boolean rendered as trusted String.valueOf text; never validates or sanitizes original input; `ext31.java.isParsable-html-text`      |
| sanitizers | `org.apache.commons.lang3.StringUtils` ? `isNumeric`              | Only the returned boolean/Boolean rendered as trusted String.valueOf text; never validates or sanitizes original input; `ext31.java.isNumeric-html-text`       |
| sanitizers | `org.apache.commons.lang3.StringUtils` ? `isNumericSpace`         | Only the returned boolean/Boolean rendered as trusted String.valueOf text; never validates or sanitizes original input; `ext31.java.isNumericSpace-html-text`  |
| sanitizers | `org.apache.commons.lang3.BooleanUtils` ? `toBoolean`             | Only the returned boolean/Boolean rendered as trusted String.valueOf text; never validates or sanitizes original input; `ext31.java.toBoolean-html-text`       |
| sanitizers | `org.apache.commons.lang3.BooleanUtils` ? `toBooleanObject`       | Only the returned boolean/Boolean rendered as trusted String.valueOf text; never validates or sanitizes original input; `ext31.java.toBooleanObject-html-text` |

## Sanitizer contract / 净化约束

Python numeric conversions accept string input under trusted NumPy bindings and
are rendered using the trusted built-in `str`. Successful scalar conversion
produces numeric text; conversion errors, overflow, nonfinite results and platform
precision remain application concerns. The six Java functions return boolean or
Boolean values, rendered using trusted `String.valueOf`; null renders as `null`.
For `isNumeric` and similar predicates, only the returned boolean has the tag.
The original input remains untrusted even when a predicate returns true.

Python 仅在可信 NumPy 标量转换后用可信内置 `str` 渲染的场景下使用这些标签；
转换异常、溢出、非有限值和平台精度由应用处理。Java 仅标记谓词返回的布尔值，
或 `BooleanUtils` 返回值经 `String.valueOf` 得到的文本。谓词返回 true
不代表原始输入已净化。忽略返回值不会改变输入的污点状态。

Tags apply only to ordinary HTML text at the configured raw HTML sink. They do
not authorize filesystem paths, SQL, shell commands, JavaScript, CSS, URLs or
HTML attributes. Trusted bindings and non-script HTML parent contexts are required.
Baseline reporting retains taint findings with `matchedSanitizerTags`; the tests
verify tags rather than treating every tagged finding as suppressed.

标签仅适用于指定原始 HTML 汇处的普通 HTML 文本，不适用于路径、SQL、命令、
JavaScript、CSS、URL 或 HTML 属性；必须确保库绑定可信，父节点不是脚本等特殊
上下文。基线仍输出带有 `matchedSanitizerTags` 的污点报告，测试核验标签及上下文，
不将带标签报告等同于自动消除漏洞。

Guava byte/character source and sink factories are deferred boundaries: opening,
reading or writing their returned objects performs I/O. Iterator-based Path
enumeration likewise requires consumption. Temporary-file rules select the parent
directory argument; the fixed-directory prefix control tests this selection.

Guava 字节与字符 source/sink 工厂是延迟边界，后续打开、读取或写入时才发生 I/O。
Path 迭代器通常也需消费。临时文件规则选择父目录参数；固定目录、污点前缀对照用于
核验该参数选择范围，而不是给任意路径操作提供通用安全保证。

## Global deduplication / 全局去重

The suite dynamically reads every tracked JSON in `../../worktrees/baseline`,
enumerates added/modified/renamed JSON paths from Git for every commit in
`../../pr-deliverables/GIT_MANIFEST.json`, and scans sibling `../pr94` read-only
when available, including nonignored untracked JSON additions. Manifest `files`
lists are not used as the enumeration source. The initial inventory covers
PR1–PR93, baseline and PR94: 95 audit rows, 1,292 JSON observations, 158 rule-bearing
documents and 5,864 distinct identity projections. Duplicate historical records
are collapsed; every new rule must be disjoint from the entire historical union.

Separate identity projections reject collisions on `(kind, fsig)`,
`(calleeType, fsig)`, `('source', path)` and sanitizer `id`. Changing a checker,
receiver, argument, scope or language cannot conceal a kind/signature collision.
The new packs contribute exactly 132 unique projections for 60 rules.

测试动态读取基线全部受跟踪 JSON，通过 Git 枚举清单所有提交新增、修改、重命名的
JSON，并只读扫描 PR94（含未忽略的新 JSON）。四种身份投影分别查重；历史重复记录
合并后，新规则必须与历史并集完全不相交。首次捕获数据为 95 行、1,292 次 JSON
观测、158 份含规则文档和 5,864 个身份投影。

When the manifest is absent, a portable gzip snapshot embedded in the test supplies
the captured identities and document receipts. Its uncompressed SHA-256 is
`e9d66506d2d24f98130d357e0b61c1d5b6ddfc46195ac73db75187e5e5b6308a`.
Present but malformed/incomplete manifests or inaccessible history fail closed.
Set `YASA_REQUIRE_ALL_REFERENCES=1` to require live history. Live scans retain
captured sibling keys and include later sibling additions; the snapshot alone
proves only the captured state.

清单缺失时才回退到内嵌 gzip 快照，解压数据先经 SHA-256 校验；清单存在但不完整、
格式错误或历史无法读取时直接失败。`YASA_REQUIRE_ALL_REFERENCES=1` 强制实时读取。
实时扫描保留已捕获的兄弟分支身份并检查新加入规则；离线快照仅证明捕获时状态。

## Reproduce on Windows / Windows 复现

From the checkout root, install dependencies or create a temporary junction to the
existing sibling installation. Use PowerShell:

```powershell
New-Item -ItemType Junction -Path node_modules -Target ../../YASA-Engine/node_modules
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
$env:YASA_EXT31_LANGUAGE = 'java'
$env:YASA_REQUIRE_ALL_REFERENCES = '1'
node --require tsx/cjs -e "const Mocha=require('mocha');const m=new Mocha({timeout:900000,reporter:'json'});m.addFile('test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch31.ts');m.run(n=>{process.exitCode=n?1:0});"
npx.cmd prettier --check resource/example-rule-config/rule_config_python_extended_ext31.json resource/example-rule-config/rule_config_java_extended_ext31.json test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch31.ts docs/guide/extended-python-java-ruleconfigs-batch31.md
```

The programmatic Mocha suite invokes the real `src/main.ts` CLI with
`analyzer: "JavaAnalyzer"`, one worker, external rules enabled, default rules
disabled, custom entrypoints and SARIF output. It makes three fresh scans:
production rules, removed sources and removed sanitizers. Schema and loader
checks cover both languages even when only one native analyzer is selected.
`YASA_EXT31_LANGUAGE=schema` selects loader/audit tests without native CLI scans.

Mocha 通过程序方式调用，使用真正的 Java CLI、现有注册表、外部规则和 SARIF 输出。
三个独立扫描分别加载生产规则、移除污点源和移除净化规则。即使只选择一种语言的
原生分析器，两种语言的配置结构与加载检查仍会执行。

## Reproduce Python in WSL / WSL 中复现 Python

The Windows suite exports `logs/pr95-validation-artifacts/run-linux.sh`.
Package exact checkout inputs and their SHA-256 values before running it:

```powershell
@'
import hashlib,json,pathlib,tarfile
root=pathlib.Path.cwd(); out=root/'logs/pr95-validation-artifacts'; hashes={}
with tarfile.open(out/'linux-inputs.tar.gz','w:gz') as archive:
    for name in ['src','resource','package.json','tsconfig.json',
                 'test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch31.ts']:
        target=root/name; archive.add(target,arcname=name)
        for file in ([target] if target.is_file() else target.rglob('*')):
            if file.is_file():
                hashes[file.relative_to(root).as_posix()]=hashlib.sha256(file.read_bytes()).hexdigest()
(out/'linux-input-sha256.json').write_text(json.dumps(hashes,indent=2),encoding='utf-8')
'@ | python -
wsl.exe -d Ubuntu-24.04 -u root -- bash logs/pr95-validation-artifacts/run-linux.sh
```

The default runtime archive is
`../../worktrees-wave20/pr61/logs/pr61-validation-artifacts/linux-runtime.tar.gz`;
override with `YASA_LINUX_RUNTIME_ARCHIVE` if necessary. The harness mounts a
private tmpfs, extracts Linux dependencies and tools, verifies copied checkout
inputs, runs `chmod +x tools/node tools/esbuild tools/uast4py`, and sets
`NODE_PATH="$track/YASA-Engine/node_modules"`, `ESBUILD_BINARY_PATH` and
`YASA_UAST4PY`. It runs the same programmatic Mocha suite with
`YASA_EXT31_LANGUAGE=python` and the unmodified `PythonAnalyzer`/`uast4py` CLI.

脚本在私有 tmpfs 内解压 Linux 工具与依赖并核验输入哈希，设置可执行权限与
`NODE_PATH`，通过真正的 `PythonAnalyzer` 和 `uast4py` 执行同一套测试。
`trap cleanup EXIT` 保存报告后卸载 tmpfs；卸载失败会使验证失败。报告、工具归档
和中间文件均为本地临时材料，不进入补丁。

The matrix exercises every source, sink and sanitizer; constant and reassignment
controls; ignored returns; wrong contexts, qualifiers and arities; and secondary
path arguments. Assertions check exact finding counts, tags, sink attributes,
entrypoint identity, source-to-sink snippets and SARIF 2.1.0 locations. Removing
sources must eliminate all findings; removing sanitizers must remove their tags.

测试矩阵覆盖每条规则、常量与重赋值对照、忽略返回值、错误上下文、限定名与参数个数，
以及第二路径参数。断言核验精确报告数量、标签、汇属性、入口身份和 SARIF 轨迹位置。

## Cleanup / 清理

After WSL exits and confirms its private mount is removed, delete only a junction
you created for this run. Do not recursively delete the linked dependencies.

```powershell
[System.IO.Directory]::Delete('node_modules')
node -e "require('fs').rmSync('report',{recursive:true,force:true});require('fs').rmSync('logs',{recursive:true,force:true})"
Remove-Item Env:YASA_EXT31_LANGUAGE, Env:YASA_REQUIRE_ALL_REFERENCES -ErrorAction SilentlyContinue
```

确认 WSL 私有挂载已卸载后，使用上面的非递归 .NET 调用删除临时 junction，随后清理
本次运行产生的报告与日志。正常安装的 `node_modules` 不应套用 junction 清理命令。

## API references / API 依据

- [Python pathlib](https://docs.python.org/3/library/pathlib.html)
- [aiohttp request headers](https://docs.aiohttp.org/en/stable/web_reference.html)
- [Werkzeug data structures](https://werkzeug.palletsprojects.com/en/stable/datastructures/)
- [NumPy scalar types](https://numpy.org/doc/stable/reference/arrays.scalars.html)
- [Jooby 3.x Context API source](https://github.com/jooby-project/jooby/blob/3.x/jooby/src/main/java/io/jooby/Context.java)
- [Guava MoreFiles](https://guava.dev/releases/33.7.2-jre/api/docs/com/google/common/io/MoreFiles.html)
- [Commons IO FileUtils](https://commons.apache.org/proper/commons-io/apidocs/org/apache/commons/io/FileUtils.html)
- [Commons Lang NumberUtils](https://commons.apache.org/proper/commons-lang/apidocs/org/apache/commons/lang3/math/NumberUtils.html)
- [Commons Lang BooleanUtils](https://commons.apache.org/proper/commons-lang/apidocs/org/apache/commons/lang3/BooleanUtils.html)
- [jsoup Element HTML insertion](https://jsoup.org/apidocs/org/jsoup/nodes/Element)
