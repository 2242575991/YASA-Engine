# Extended Python and Java RuleConfig packs, batch 22 / Python 与 Java 扩展规则第 22 批

These opt-in packs add 60 rules: six return-value sources, 18 call sinks and six
contextual return-value sanitizers per language. They target the existing
`taint_flow_python_input` and `taint_flow_java_input` checkers on unmodified base
`eb812a9abfc8faf6fdb41627f3519aa7ce126201`. The change adds only four files.
Java uses the baseline analyzer's flat `sanitizers` array; Python uses the
`FunctionCallSanitizer` group. No engine or checker registration change is needed.

本批新增 60 条可选规则，Python、Java 各 30 条：6 条返回值 source、18 条调用 sink、
6 条上下文相关 sanitizer。Java 使用基线直接支持的扁平数组，不依赖 PR74；Python
使用规范的 `FunctionCallSanitizer` 分组。仅新增四个文件，不改共享配置或引擎。

## Load the packs / 加载规则

Select `resource/example-rule-config/rule_config_python_extended_ext22.json` or
`resource/example-rule-config/rule_config_java_extended_ext22.json` with
`--ruleConfigFile`. Configure `loadDefaultRule: false`, `loadExternalRule: true`,
`checkerPackIds: []` and the language checker plus `sanitizer`. For example, a
Java CLI configuration contains:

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

```powershell
node --require tsx/cjs src/main.ts --configFilePath <java-cli.json> `
  --ruleConfigFile resource/example-rule-config/rule_config_java_extended_ext22.json `
  --report <java-report> --workerCount 1 <java-project>
```

For Python, set `language: "python"`, `analyzer: "PythonAnalyzer"` and
`checkerIds: ["taint_flow_python_input", "sanitizer"]`. In WSL/Linux use:

```bash
node --require tsx/cjs src/main.ts --configFilePath <python-cli.json> \
  --ruleConfigFile resource/example-rule-config/rule_config_python_extended_ext22.json \
  --uastSDKPath "$YASA_UAST4PY" --report <python-report> --workerCount 1 <python-project>
```

Use normal application entrypoint collection. The tests add custom entrypoints
only to temporary copies and select `--entrypointMode ONLY_CUSTOM`. `args` are
zero-based explicit arguments, excluding the receiver. Sources use
`scopeFile: "all"`, `scopeFunc: "all"`. Python names are lexical: `request` is a
WebOb request, `interpreter` a `code.InteractiveInterpreter`, and `handler` a
Tornado `RequestHandler`. Adjust these names to application conventions. Java
requires the exact declared receiver type listed in the inventory.

按实际项目选择入口和信任边界。Python 变量限定名需要与项目一致，Java 还匹配明确
接收者类型。网络对端地址、主机名是可选的外部元数据边界，反向代理信任需要应用
自行判断。目录枚举、元数据读取、权限探测等 sink 表示需要检查的敏感边界，单条
告警不等于已证明漏洞。文件授权、符号链接处理和网络目标授权仍由应用负责。

## Sanitizer meaning / Sanitizer 的限定语义

The baseline retains findings and annotates matching return-value tags. A tag
records an operation and its selected sink context; it does not prove that all
surrounding syntax, argument types or application policies are safe. These packs
do not suppress every flow carrying a sanitizer tag.

`repr` and `ascii` are appropriate only for a built-in Python `str` rendered as a
complete standalone Python string literal. Objects with custom `__repr__` are
outside this guarantee. JSON serializers likewise require a built-in string,
default serializers/providers and a complete standalone JavaScript JSON string
literal, with no extra quotes. This is not an HTML `<script>` embedding rule.
`webob.html_escape` applies only to HTML text nodes.

The six Java numeric parsers require their returned number to be rendered with
trusted numeric conversion, such as `String.valueOf`, and used as a standalone
JavaScript numeric expression. Signed rendering of unsigned values and loss of
integer precision remain semantic concerns. `NaN`, `Infinity` and `-Infinity`
are fixed expressions; applications may still need finite-value/range checks.
These parsers do not authorize paths, URLs or quoted string contexts.

标签只说明返回值经历了配置操作，不自动证明整个表达式安全，也不会自动移除
告警。Python 的字符串字面量、JSON 字符串和 HTML 文本节点分别有独立上下文；
自定义对象、JSON provider、额外引号和 HTML 脚本嵌入不在保证范围。Java 数值
转换必须配合可信数值输出；精度、符号、范围和有限值策略由应用决定。测试只解析
分析夹具，不执行夹具中的文件、网络或脚本调用。

## Historical deduplication / 历史去重

The test reads every tracked JSON in `../../worktrees/baseline`, and every
added/modified/renamed JSON version in all commits from
`../../pr-deliverables/GIT_MANIFEST.json`. It requires PR1 through PR82 and
enumerates commit changes with `git diff-tree --diff-filter=AMR -M`, reading
contents through `git show`; the manifest's `files` lists never limit coverage.
If `../pr83` exists, its tracked and nonignored untracked JSONs are read too.
Linux Git resolves Windows worktree pointers without changing them.

The captured baseline contains 554 JSONs and 1,417 rule records. All 82 commits
contribute 164 changed JSON versions and 2,560 records. PR83's observed working
tree includes its batch 21 packs: 556 JSONs and 1,477 records. Combined: 1,274
JSON versions, 140 rule-bearing document versions, 5,454 records and 4,712 distinct projections.
The known empty optional blacklist is counted but not parsed; other malformed
JSON fails. Later available sibling additions are checked live.

Independent identities are `(kind, fsig)`, `(calleeType, fsig)`, `('source', path)`
and sanitizer `id`. Omitted and empty receivers normalize identically. Language,
receiver, scope, checker and argument changes cannot conceal a duplicate. The
new 60 records produce 132 projections with zero local or historical collisions.

An embedded lossless gzip snapshot includes all identities and per-reference
document hashes. SHA-256 verifies the decompressed snapshot before use. Only an
absent manifest permits automatic fallback; an incomplete manifest, unavailable
commit or altered historical rule document fails. Set
`YASA_REQUIRE_ALL_REFERENCES=1` to require live references. The snapshot describes
the captured sibling state and cannot audit future unavailable changes.
Overrides: `YASA_PR84_MANIFEST`, `YASA_PR84_REPOSITORY`, `YASA_BASELINE_ROOT`,
`YASA_PR83_ROOT`.

动态覆盖完整基线、PR1–PR82 的实际 JSON 改动以及存在的 PR83 工作树。四种投影
独立去重；清单缺失才回退到经 SHA-256 验证的完整 gzip 快照。清单存在但历史
不全时直接失败。其他工作树、基线和历史清单均只读。

## Reproduce validation / 复现验证

Install dependencies normally. The selector accepts `java`, `python` or `schema`;
leaving it unset runs both real analyzers and requires both parser environments.

```powershell
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
$env:YASA_EXT22_LANGUAGE = 'java'
$env:YASA_REQUIRE_ALL_REFERENCES = '1'
node --require tsx/cjs -e "const Mocha=require('mocha'); const m=new Mocha({timeout:900000,reporter:'json'}); m.addFile('test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch22.ts'); m.run(n=>{process.exitCode=n?1:0});"
```

The suite exports `logs/pr84-validation-artifacts/run-linux.sh`. Its default
runtime archive is
`../../worktrees-wave20/pr61/logs/pr61-validation-artifacts/linux-runtime.tar.gz`.
Override with `YASA_LINUX_RUNTIME_ARCHIVE`. The archive must contain Linux
`node_modules`, `tools/node`, `tools/esbuild`, and real `tools/uast4py`; an existing
parser can be supplied through `YASA_LINUX_UAST4PY`. Prepare exact checkout inputs:

```powershell
@'
import hashlib,json,pathlib,tarfile
root=pathlib.Path.cwd(); out=root/'logs/pr84-validation-artifacts'; hashes={}
with tarfile.open(out/'linux-inputs.tar.gz','w:gz') as archive:
    for name in ['src','resource','package.json','tsconfig.json',
                 'test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch22.ts']:
        target=root/name; archive.add(target,arcname=name)
        for f in target.rglob('*') if target.is_dir() else [target]:
            if f.is_file(): hashes[f.relative_to(root).as_posix()]=hashlib.sha256(f.read_bytes()).hexdigest()
(out/'linux-input-sha256.json').write_text(json.dumps(hashes,indent=2),encoding='utf-8')
'@ | python -
$windowsPath = (Get-Location).Path.Replace('\', '/')
$checkoutWsl = (wsl.exe -d Ubuntu-24.04 -- wslpath -u $windowsPath).Trim()
wsl.exe -d Ubuntu-24.04 -u root -- bash "$checkoutWsl/logs/pr84-validation-artifacts/run-linux.sh"
wsl.exe -d Ubuntu-24.04 -u root -- mountpoint -q "$checkoutWsl/logs/pr84-validation-artifacts/linux-runtime"
# mountpoint must return a non-mount status, never 0.
```

The harness mounts a private tmpfs, extracts the PR61 runtime, verifies hashes
against both checkout and extracted inputs, and runs `chmod +x` for Linux tools.
It sets `NODE_PATH="$track/YASA-Engine/node_modules"`; local Linux modules resolve
first. `trap cleanup EXIT` archives reports and unmounts on success or failure.
Unmount failure fails validation. No parser or analyzer is mocked.

Each language is scanned in three fresh production CLI processes: production
rules, no sources and no sanitizers. Tests cover every rule, constant inputs,
reassignment, clean sanitizer inputs, ignored returns, wrong contexts/receivers/
qualifiers, excluded arity, unselected arguments and secondary path arguments.
They assert exact entrypoint/finding counts, completed diagnostics, SARIF 2.1.0,
sink locations/attributes, source-to-sink snippets and exact sanitizer tags.
The baseline emits no SARIF file for an empty finding set, so an explicit zero
diagnostic count is required instead.

To exercise portable fallback, set `YASA_EXT22_LANGUAGE=schema`, point
`YASA_PR84_MANIFEST` at a nonexistent path, unset `YASA_REQUIRE_ALL_REFERENCES`
and run the same programmatic Mocha command. This does not modify the real
manifest. Restore environment variables afterwards.

```powershell
npx.cmd prettier --check resource/example-rule-config/rule_config_python_extended_ext22.json resource/example-rule-config/rule_config_java_extended_ext22.json test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch22.ts docs/guide/extended-python-java-ruleconfigs-batch22.md
git diff --check
git diff --cached --check
# If a temporary dependency junction was created, delete only the junction:
[System.IO.Directory]::Delete((Join-Path (Get-Location) 'node_modules'))
# Remove only temporary worktree reports/logs once evidence is recorded:
node -e "require('fs').rmSync('report',{recursive:true,force:true});require('fs').rmSync('logs',{recursive:true,force:true})"
```

Windows 验证真实 JavaAnalyzer；WSL 在私有 tmpfs 中验证真实 PythonAnalyzer 与
uast4py。输入逐文件校验，运行时和报告不进入补丁。清理只删除临时依赖联接本身，
不递归删除联接目标；提交前确认仅四个新增文件，并在基线索引上只读执行
`git apply --check --index`。

## API references / API 依据

The inventory follows the documented boundaries and signatures in
[WebOb MultiDict](https://docs.pylonsproject.org/projects/webob/en/stable/api/multidict.html),
[WebOb HTML escaping](https://docs.pylonsproject.org/projects/webob/en/stable/api/webob.html),
[Python built-ins](https://docs.python.org/3/library/functions.html),
[Python OS](https://docs.python.org/3/library/os.html),
[temporary files](https://docs.python.org/3/library/tempfile.html),
[shutil](https://docs.python.org/3/library/shutil.html),
[interactive interpreters](https://docs.python.org/3/library/code.html),
[Requests](https://requests.readthedocs.io/en/latest/api/),
[Tornado output](https://www.tornadoweb.org/en/stable/web.html),
[PythonMonkey](https://pythonmonkey.io/),
[UltraJSON](https://github.com/ultrajson/ultrajson),
[RapidJSON serialization](https://python-rapidjson.readthedocs.io/en/latest/dumps.html),
[Flask JSON](https://flask.palletsprojects.com/en/stable/api/#flask.json.dumps),
[Spark requests](https://sparkjava.com/documentation#request),
[Commons IO](https://commons.apache.org/proper/commons-io/apidocs/org/apache/commons/io/FileUtils.html),
[NIO Files](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/nio/file/Files.html),
[integer parsing](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/lang/Integer.html),
[floating-point parsing](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/lang/Double.html)
and [J2V8 source](https://github.com/eclipsesource/J2V8/blob/master/src/main/java/com/eclipsesource/v8/V8.java).

## Rule inventory / 规则清单

### python sources (6)

| Signature             | Receiver     | Boundary                                                    |
| --------------------- | ------------ | ----------------------------------------------------------- |
| request.GET.getone    | Lexical call | WebOb single query value; rejects repeated or missing keys  |
| request.POST.getone   | Lexical call | WebOb single form value; rejects repeated or missing keys   |
| request.params.getone | Lexical call | WebOb single combined query/form value                      |
| request.GET.getall    | Lexical call | WebOb repeated query values; fixture selects first value    |
| request.POST.getall   | Lexical call | WebOb repeated form values; fixture selects first value     |
| request.params.getall | Lexical call | WebOb repeated combined values; fixture selects first value |

### python sinks (18)

| Signature             | Receiver     | args | Attribute and context                                                                                 |
| --------------------- | ------------ | ---- | ----------------------------------------------------------------------------------------------------- |
| os.utime              | Lexical call | 0    | PythonFilesystemPath: Filesystem timestamp update path                                                |
| os.lchown             | Lexical call | 0    | PythonFilesystemPath: Symlink ownership target                                                        |
| os.removedirs         | Lexical call | 0    | PythonFilesystemPath: Recursive empty-directory removal path                                          |
| os.stat               | Lexical call | 0    | PythonFilesystemPath: Filesystem metadata disclosure path                                             |
| os.statvfs            | Lexical call | 0    | PythonFilesystemPath: Filesystem statistics probe path                                                |
| os.access             | Lexical call | 0    | PythonFilesystemPath: Filesystem permission probe; does not authorize later access                    |
| os.setxattr           | Lexical call | 0    | PythonFilesystemPath: Extended-attribute write target                                                 |
| os.getxattr           | Lexical call | 0    | PythonFilesystemPath: Extended-attribute read target                                                  |
| os.listxattr          | Lexical call | 0    | PythonFilesystemPath: Extended-attribute enumeration target                                           |
| os.removexattr        | Lexical call | 0    | PythonFilesystemPath: Extended-attribute deletion target                                              |
| shutil.copystat       | Lexical call | 0,1  | PythonFilesystemPath: Metadata-copy source and destination                                            |
| tempfile.mkdtemp      | Lexical call | 2    | PythonTemporaryDirectory: Caller-selected temporary-directory parent                                  |
| tempfile.mkstemp      | Lexical call | 2    | PythonTemporaryDirectory: Caller-selected temporary-file parent                                       |
| requests.delete       | Lexical call | 0    | PythonHTTPURL: HTTP DELETE destination URL                                                            |
| requests.patch        | Lexical call | 0    | PythonHTTPURL: HTTP PATCH destination URL                                                             |
| interpreter.runsource | Lexical call | 0    | PythonSourceText: code.InteractiveInterpreter source; string-literal context only                     |
| pythonmonkey.eval     | Lexical call | 0    | PythonJavaScriptLiteral: PythonMonkey standalone JavaScript source; complete JSON string literal only |
| handler.write         | Lexical call | 0    | PythonHTMLText: Tornado RequestHandler raw HTML text node; trusted surrounding markup                 |

### python sanitizers (6)

| Signature         | Receiver     | ID                          | Selected sink         | Limited context                                                                              |
| ----------------- | ------------ | --------------------------- | --------------------- | -------------------------------------------------------------------------------------------- |
| repr              | Lexical call | ext22.py.python-repr        | interpreter.runsource | Built-in str only: complete standalone Python string literal; no enclosing quotes or HTML    |
| ascii             | Lexical call | ext22.py.python-ascii       | interpreter.runsource | Built-in str only: complete standalone ASCII Python string literal; no user-defined **repr** |
| ujson.dumps       | Lexical call | ext22.py.ujson-literal      | pythonmonkey.eval     | Built-in str only: complete standalone JSON string literal; not HTML script embedding        |
| rapidjson.dumps   | Lexical call | ext22.py.rapidjson-literal  | pythonmonkey.eval     | Built-in str only: complete standalone JSON string literal with default serializer           |
| flask.json.dumps  | Lexical call | ext22.py.flask-json-literal | pythonmonkey.eval     | Built-in str only and default JSON provider: complete standalone JSON string literal         |
| webob.html_escape | Lexical call | ext22.py.webob-html-text    | handler.write         | HTML text node only; no attribute, URL, CSS or JavaScript authorization                      |

### java sources (6)

| Signature         | Receiver                                | Boundary                                                          |
| ----------------- | --------------------------------------- | ----------------------------------------------------------------- |
| params            | spark.Request                           | Spark route parameter                                             |
| queryParamsValues | spark.Request                           | Spark repeated query values; fixture selects first value          |
| getParameterMap   | jakarta.servlet.http.HttpServletRequest | Jakarta Servlet external parameter values map                     |
| getRemoteAddr     | jakarta.servlet.http.HttpServletRequest | Servlet network peer address; proxy trust is application-specific |
| getRemoteHost     | jakarta.servlet.http.HttpServletRequest | Servlet peer hostname; externally derived network metadata        |
| getRequestURL     | io.undertow.server.HttpServerExchange   | Undertow absolute request URL                                     |

### java sinks (18)

| Signature               | Receiver                        | args | Attribute and context                                                               |
| ----------------------- | ------------------------------- | ---- | ----------------------------------------------------------------------------------- |
| sizeOf                  | org.apache.commons.io.FileUtils | 0    | JavaFilesystemPath: File or directory size disclosure                               |
| sizeOfDirectory         | org.apache.commons.io.FileUtils | 0    | JavaFilesystemPath: Recursive directory-size probe                                  |
| forceDeleteOnExit       | org.apache.commons.io.FileUtils | 0    | JavaFilesystemPath: Deferred filesystem deletion                                    |
| listFiles               | org.apache.commons.io.FileUtils | 0    | JavaFilesystemPath: Recursive file enumeration root                                 |
| listFilesAndDirs        | org.apache.commons.io.FileUtils | 0    | JavaFilesystemPath: Recursive file and directory enumeration root                   |
| directoryContains       | org.apache.commons.io.FileUtils | 0,1  | JavaFilesystemPath: Filesystem containment probe; both paths require review         |
| walkFileTree            | java.nio.file.Files             | 0    | JavaFilesystemPath: Recursive tree visitor root                                     |
| find                    | java.nio.file.Files             | 0    | JavaFilesystemPath: Recursive matching path root                                    |
| lines                   | java.nio.file.Files             | 0    | JavaFilesystemPath: File text stream path                                           |
| probeContentType        | java.nio.file.Files             | 0    | JavaFilesystemPath: Filesystem MIME metadata probe                                  |
| getOwner                | java.nio.file.Files             | 0    | JavaFilesystemPath: Filesystem owner disclosure                                     |
| setOwner                | java.nio.file.Files             | 0    | JavaFilesystemPath: Filesystem ownership mutation target                            |
| getPosixFilePermissions | java.nio.file.Files             | 0    | JavaFilesystemPath: Filesystem permission disclosure                                |
| isSameFile              | java.nio.file.Files             | 0,1  | JavaFilesystemPath: Filesystem identity probe; both paths require review            |
| mismatch                | java.nio.file.Files             | 0,1  | JavaFilesystemPath: File content comparison; both paths require review              |
| executeDoubleScript     | com.eclipsesource.v8.V8         | 0    | JavaJavaScriptNumericLiteral: J2V8 JavaScript source; standalone numeric value only |
| executeBooleanScript    | com.eclipsesource.v8.V8         | 0    | JavaJavaScriptSource: J2V8 Boolean script source                                    |
| executeIntegerScript    | com.eclipsesource.v8.V8         | 0    | JavaJavaScriptSource: J2V8 integer script source                                    |

### java sanitizers (6)

| Signature         | Receiver          | ID                              | Selected sink       | Limited context                                                                                 |
| ----------------- | ----------------- | ------------------------------- | ------------------- | ----------------------------------------------------------------------------------------------- |
| parseByte         | java.lang.Byte    | ext22.java.byte-number          | executeDoubleScript | One-argument decimal byte parse followed by trusted numeric rendering; no string quotes         |
| parseShort        | java.lang.Short   | ext22.java.short-number         | executeDoubleScript | One-argument decimal short parse followed by trusted numeric rendering                          |
| parseUnsignedInt  | java.lang.Integer | ext22.java.unsigned-int-number  | executeDoubleScript | One-argument unsigned-int parse; Java signed rendering remains a numeric literal                |
| parseUnsignedLong | java.lang.Long    | ext22.java.unsigned-long-number | executeDoubleScript | One-argument unsigned-long parse; precision and sign semantics require application review       |
| parseDouble       | java.lang.Double  | ext22.java.double-number        | executeDoubleScript | Numeric parse and trusted rendering; NaN/Infinity allowed as fixed JavaScript numeric constants |
| parseFloat        | java.lang.Float   | ext22.java.float-number         | executeDoubleScript | Numeric parse and trusted rendering; finite/range policy remains application-specific           |
