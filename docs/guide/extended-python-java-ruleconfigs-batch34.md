# Extended Python and Java RuleConfig packs, batch 34 / Python 与 Java 扩展规则集第 34 批

These opt-in packs add 60 rules to the unmodified baseline: each language has
6 return-value sources, 18 argument sinks and 6 contextual return sanitizers.
Enable the existing input checker and `sanitizer`; no registry change is needed.

两份按需加载的配置共新增 60 条规则，每种语言包含 6 条污点源、18 条参数污点汇和
6 条上下文返回值净化规则，使用原有检查器，无需修改共享配置。

## Loading and scope / 加载与适用范围

Pass `resource/example-rule-config/rule_config_python_extended_ext34.json` or
`resource/example-rule-config/rule_config_java_extended_ext34.json` as
`--ruleConfigFile`. Checker IDs are `taint_flow_python_input` and
`taint_flow_java_input`. Java uses a flat `sanitizers` array so baseline
`JavaAnalyzer.loadAllSanitizer()` loads it directly. Python uses grouped
`FunctionCallSanitizer` rules.

Python matches complete written call signatures. Mail sources cover explicit
unbound calls such as `email.message.Message.get_filename(message)` on untrusted
received mail. Trusted mail assembled locally may need review of conservative
source findings. `PIL.Image.Image.save(image, destination)` selects argument 1;
ordinary bound `image.save(...)` and arbitrary aliases are outside this pack.
Java sources require the `io.javalin.http.Context` receiver type. Fixtures are
parsed by the analyzers and never executed.

Python 使用完整调用名，邮件源适用于外部邮件的显式非绑定调用。Java 同时限定方法名
和接收者类型。元数据查询、创建、读写与删除均标记为需审查的文件系统边界，是否构成
漏洞仍取决于目录限制、权限和应用语义。不能据此推断所有别名或重载都能匹配。

Sanitizers describe only returned numeric or boolean values rendered by trusted
`str` or `String.valueOf` into HTML text. NumPy names include platform integer
aliases; each exact spelling needs a rule but adds no new conversion semantics.
Java predicates sanitize only their boolean return, never the original string.
IDs `ext34.py.*` and `ext34.java.*` occur only on the corresponding HTML sink.
These rules establish no safety for paths, SQL, commands, HTML attributes,
JavaScript, CSS or URLs. Conversion failure is not successful sanitization, and
custom objects with attacker-controlled string conversion are out of scope.

净化规则只描述受信任函数的数值或布尔返回值进入 HTML 文本的上下文，不会净化原始
输入。忽略返回值不能保护原始字符串。NumPy 别名按调用拼写匹配；转换抛出异常不等于
净化成功，也不能将这些规则用于文件路径、SQL、命令或其他编码上下文。

The baseline retains sanitizer-tagged SARIF findings. Python exposes conversion
and string-rendering traces separately; Java records two observations of a tag
through the predicate and String conversion. Tests assert exact tags and counts.

基线可能保留带净化标签的告警，测试核验完整标签与数量，不把标签误认为告警已被删除。

## Rule inventory / 规则明细

### Python

| Kind / 类型 | Signature / 签名                     | Context and selected arguments / 上下文与参数                                              |
| ----------- | ------------------------------------ | ------------------------------------------------------------------------------------------ |
| sources     | `email.message.Message.get_payload`  | Untrusted single-part mail payload                                                         |
| sources     | `email.message.Message.get`          | Untrusted mail header                                                                      |
| sources     | `email.message.Message.get_all`      | Untrusted repeated mail headers                                                            |
| sources     | `email.message.Message.get_filename` | Client supplied MIME attachment filename                                                   |
| sources     | `email.message.Message.get_boundary` | Client supplied MIME boundary                                                              |
| sources     | `email.message.Message.get_param`    | Client supplied MIME parameter                                                             |
| sinks       | `codecs.open`                        | Encoded file open; args 0                                                                  |
| sinks       | `io.FileIO`                          | Raw file open; args 0                                                                      |
| sinks       | `_io.open`                           | CPython file open; args 0                                                                  |
| sinks       | `sqlite3.dbapi2.connect`             | SQLite database filename; args 0                                                           |
| sinks       | `zipfile.PyZipFile`                  | Python ZIP archive filename; args 0                                                        |
| sinks       | `tarfile.TarFile.open`               | TAR archive filename; args 0                                                               |
| sinks       | `PIL.Image.open`                     | Image input filename; args 0                                                               |
| sinks       | `PIL.Image.Image.save`               | Unbound image save; destination is argument 1; args 1                                      |
| sinks       | `numpy.loadtxt`                      | Text array input filename; args 0                                                          |
| sinks       | `numpy.genfromtxt`                   | Text array input filename; args 0                                                          |
| sinks       | `numpy.fromfile`                     | Binary array input filename; args 0                                                        |
| sinks       | `numpy.savetxt`                      | Text array output filename; args 0                                                         |
| sinks       | `pandas.read_fwf`                    | Fixed-width data input; args 0                                                             |
| sinks       | `pandas.read_xml`                    | XML input; filename or URL overload requires review; args 0                                |
| sinks       | `pandas.read_orc`                    | ORC input filename; args 0                                                                 |
| sinks       | `pandas.read_feather`                | Feather input filename; args 0                                                             |
| sinks       | `numpy.memmap`                       | Memory-mapped array filename; args 0                                                       |
| sinks       | `django.http.response.HttpResponse`  | Raw HTML response text; args 0                                                             |
| sanitizers  | `numpy.byte`                         | Trusted numeric scalar return rendered by str; HTML text only; `ext34.py.byte-html-text`   |
| sanitizers  | `numpy.short`                        | Trusted numeric scalar return rendered by str; HTML text only; `ext34.py.short-html-text`  |
| sanitizers  | `numpy.intc`                         | Trusted numeric scalar return rendered by str; HTML text only; `ext34.py.intc-html-text`   |
| sanitizers  | `numpy.intp`                         | Trusted numeric scalar return rendered by str; HTML text only; `ext34.py.intp-html-text`   |
| sanitizers  | `numpy.ubyte`                        | Trusted numeric scalar return rendered by str; HTML text only; `ext34.py.ubyte-html-text`  |
| sanitizers  | `numpy.ushort`                       | Trusted numeric scalar return rendered by str; HTML text only; `ext34.py.ushort-html-text` |

### Java

| Kind / 类型 | Signature / 签名                                          | Context and selected arguments / 上下文与参数                                                                   |
| ----------- | --------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------- |
| sources     | `io.javalin.http.Context / bodyInputStream`               | Raw request body stream                                                                                         |
| sources     | `io.javalin.http.Context / uploadedFile`                  | Client supplied upload filename                                                                                 |
| sources     | `io.javalin.http.Context / uploadedFiles`                 | Client supplied upload list filename                                                                            |
| sources     | `io.javalin.http.Context / uploadedFileMap`               | Client supplied upload map filename                                                                             |
| sources     | `io.javalin.http.Context / cookieMap`                     | Request cookie map                                                                                              |
| sources     | `io.javalin.http.Context / queryParamsAsClass`            | Request query list converted to String                                                                          |
| sinks       | `cn.hutool.core.io.FileUtil / readUtf8String`             | Hutool filesystem boundary; selected path argument; args 0                                                      |
| sinks       | `cn.hutool.core.io.FileUtil / readUtf8Lines`              | Hutool filesystem boundary; selected path argument; args 0                                                      |
| sinks       | `cn.hutool.core.io.FileUtil / writeUtf8String`            | Hutool filesystem boundary; selected path argument; args 1                                                      |
| sinks       | `cn.hutool.core.io.FileUtil / appendUtf8String`           | Hutool filesystem boundary; selected path argument; args 1                                                      |
| sinks       | `cn.hutool.core.io.FileUtil / readBytes`                  | Hutool filesystem boundary; selected path argument; args 0                                                      |
| sinks       | `cn.hutool.core.io.FileUtil / writeBytes`                 | Hutool filesystem boundary; selected path argument; args 1                                                      |
| sinks       | `cn.hutool.core.io.FileUtil / appendLines`                | Hutool filesystem boundary; selected path argument; args 1                                                      |
| sinks       | `cn.hutool.core.io.FileUtil / del`                        | Hutool filesystem boundary; selected path argument; args 0                                                      |
| sinks       | `cn.hutool.core.io.FileUtil / mkParentDirs`               | Hutool filesystem boundary; selected path argument; args 0                                                      |
| sinks       | `cn.hutool.core.io.FileUtil / ls`                         | Hutool filesystem boundary; selected path argument; args 0                                                      |
| sinks       | `cn.hutool.core.io.FileUtil / loopFiles`                  | Hutool filesystem boundary; selected path argument; args 0                                                      |
| sinks       | `java.nio.file.Files / createFile`                        | NIO filesystem boundary; metadata queries are review signals; args 0                                            |
| sinks       | `java.nio.file.Files / getFileStore`                      | NIO filesystem boundary; metadata queries are review signals; args 0                                            |
| sinks       | `java.nio.file.Files / newDirectoryStream`                | NIO filesystem boundary; metadata queries are review signals; args 0                                            |
| sinks       | `java.nio.file.Files / notExists`                         | NIO filesystem boundary; metadata queries are review signals; args 0                                            |
| sinks       | `java.nio.file.Files / exists`                            | NIO filesystem boundary; metadata queries are review signals; args 0                                            |
| sinks       | `java.nio.file.Files / isSymbolicLink`                    | NIO filesystem boundary; metadata queries are review signals; args 0                                            |
| sinks       | `org.jsoup.nodes.Element / before`                        | jsoup inserts raw HTML before an element; args 0                                                                |
| sanitizers  | `org.apache.commons.lang3.StringUtils / isAlpha`          | Only the returned boolean rendered as String; never the original input; `ext34.java.isAlpha-html-text`          |
| sanitizers  | `org.apache.commons.lang3.StringUtils / isAlphanumeric`   | Only the returned boolean rendered as String; never the original input; `ext34.java.isAlphanumeric-html-text`   |
| sanitizers  | `org.apache.commons.lang3.StringUtils / isAsciiPrintable` | Only the returned boolean rendered as String; never the original input; `ext34.java.isAsciiPrintable-html-text` |
| sanitizers  | `org.apache.commons.lang3.StringUtils / isWhitespace`     | Only the returned boolean rendered as String; never the original input; `ext34.java.isWhitespace-html-text`     |
| sanitizers  | `org.apache.commons.lang3.StringUtils / isAllLowerCase`   | Only the returned boolean rendered as String; never the original input; `ext34.java.isAllLowerCase-html-text`   |
| sanitizers  | `org.apache.commons.lang3.StringUtils / isAllUpperCase`   | Only the returned boolean rendered as String; never the original input; `ext34.java.isAllUpperCase-html-text`   |

## Global identity audit / 全局去重审计

The suite enumerates every tracked JSON in `../../worktrees/baseline`, then every
added, modified or renamed JSON from all PR1–PR95 commits in
`../../pr-deliverables/GIT_MANIFEST.json`. Git determines changed paths; manifest
`files` lists are not assumed complete. Tracked and nonignored untracked JSON in
`../pr96` and `../pr97` are also read when present. The scan writes nothing there.

New rules must be unique under independent `(kind, fsig)`, `(calleeType, fsig)`,
`('source', path)` and sanitizer `id` projections, including across languages.
Changing receiver, scope, checker, arguments or attributes cannot hide a duplicate.
The snapshot records 98 rows, 1,852 JSON inputs, 186 rule-bearing documents,
7,591 rule observations and 6,248 unique projections. The new 60 rules contribute
132 distinct projections. Historical repetitions are collapsed into a set.

测试动态读取基线、清单全部 95 个提交和可用的相邻工作树。已知空白的
`lib-arg-to-this-sid-blacklist.json` 单独计为未解析输入；其他损坏的 JSON 会失败。
内嵌 gzip 快照解压后先校验 SHA-256，再解析完整投影、提交身份、文档哈希及计数。

A present manifest must be complete and Git objects accessible; errors fail
closed. An absent manifest uses the verified portable snapshot unless
`YASA_REQUIRE_ALL_REFERENCES=1`. Immutable commit receipts are compared with live
reads. Live sibling additions are scanned again; captured sibling keys remain
protected if that sibling disappears. A standalone checkout checks captured
history; a current manifest is needed to check later additions.

清单存在时必须完整且可读取全部提交，不能静默降级；清单缺失时可使用验证后的快照，
严格模式则报错。快照仅表示捕获时的历史，后续新增内容需要最新清单与工作树继续审计。

## Reproduce on Windows / Windows 复现

From the checkout root, install dependencies or create a temporary junction to the
existing sibling installation. Use PowerShell:

```powershell
New-Item -ItemType Junction -Path node_modules -Target ../../YASA-Engine/node_modules
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
$env:YASA_EXT34_LANGUAGE = 'java'
$env:YASA_REQUIRE_ALL_REFERENCES = '1'
node --require tsx/cjs -e "const Mocha=require('mocha');const m=new Mocha({timeout:900000,reporter:'json'});m.addFile('test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch34.ts');m.run(n=>{process.exitCode=n?1:0});"
npx.cmd prettier --check resource/example-rule-config/rule_config_python_extended_ext34.json resource/example-rule-config/rule_config_java_extended_ext34.json test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch34.ts docs/guide/extended-python-java-ruleconfigs-batch34.md
```

The programmatic Mocha suite invokes the real `src/main.ts` CLI with
`analyzer: "JavaAnalyzer"`, one worker, external rules enabled, default rules
disabled, custom entrypoints and SARIF output. It makes three fresh scans:
production rules, removed sources and removed sanitizers. Schema and loader
checks cover both languages even when only one native analyzer is selected.
`YASA_EXT34_LANGUAGE=schema` selects loader/audit tests without native CLI scans.

Mocha 通过程序方式调用，使用真正的 Java CLI、现有注册表、外部规则和 SARIF 输出。
三个独立扫描分别加载生产规则、移除污点源和移除净化规则。即使只选择一种语言的
原生分析器，两种语言的配置结构与加载检查仍会执行。

## Reproduce Python in WSL / WSL 中复现 Python

The Windows suite exports `logs/pr98-validation-artifacts/run-linux.sh`.
Package exact checkout inputs and their SHA-256 values before running it:

```powershell
@'
import hashlib,json,pathlib,tarfile
root=pathlib.Path.cwd(); out=root/'logs/pr98-validation-artifacts'; hashes={}
with tarfile.open(out/'linux-inputs.tar.gz','w:gz') as archive:
    for name in ['src','resource','package.json','tsconfig.json',
                 'test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch34.ts']:
        target=root/name; archive.add(target,arcname=name)
        for file in ([target] if target.is_file() else target.rglob('*')):
            if file.is_file():
                hashes[file.relative_to(root).as_posix()]=hashlib.sha256(file.read_bytes()).hexdigest()
(out/'linux-input-sha256.json').write_text(json.dumps(hashes,indent=2),encoding='utf-8')
'@ | python -
wsl.exe -d Ubuntu-24.04 -u root -- bash logs/pr98-validation-artifacts/run-linux.sh
```

The default runtime archive is
`../../worktrees-wave20/pr61/logs/pr61-validation-artifacts/linux-runtime.tar.gz`;
override with `YASA_LINUX_RUNTIME_ARCHIVE` if necessary. The harness mounts a
private tmpfs, extracts Linux dependencies and tools, verifies copied checkout
inputs, runs `chmod +x tools/node tools/esbuild tools/uast4py`, and sets
`NODE_PATH="$track/YASA-Engine/node_modules"`, `ESBUILD_BINARY_PATH` and
`YASA_UAST4PY`. It runs the same programmatic Mocha suite with
`YASA_EXT34_LANGUAGE=python` and the unmodified `PythonAnalyzer`/`uast4py` CLI.

脚本在私有 tmpfs 内解压 Linux 工具与依赖并核验输入哈希，设置可执行权限与
`NODE_PATH`，通过真正的 `PythonAnalyzer` 和 `uast4py` 执行同一套测试。
`trap cleanup EXIT` 保存报告后卸载 tmpfs；卸载失败会使验证失败。报告、工具归档
和中间文件均为本地临时材料，不进入补丁。

The matrix exercises every source, sink and sanitizer; constant and reassignment
controls; ignored returns; wrong contexts, qualifiers and arities; and selected path arguments. Assertions check exact finding counts, tags, sink attributes,
entrypoint identity, source-to-sink snippets and SARIF 2.1.0 locations. Removing
sources must eliminate all findings; removing sanitizers must remove their tags.

测试矩阵覆盖每条规则、常量与重赋值对照、忽略返回值、错误上下文、限定名与参数个数，
以及图像和写入路径参数 1。断言核验精确报告数量、标签、汇属性、入口身份和 SARIF 轨迹位置。

## Cleanup / 清理

After WSL exits and confirms its private mount is removed, delete only a junction
you created for this run. Do not recursively delete the linked dependencies.

```powershell
[System.IO.Directory]::Delete('node_modules')
node -e "require('fs').rmSync('report',{recursive:true,force:true});require('fs').rmSync('logs',{recursive:true,force:true})"
Remove-Item Env:YASA_EXT34_LANGUAGE, Env:YASA_REQUIRE_ALL_REFERENCES -ErrorAction SilentlyContinue
```

确认 WSL 私有挂载已卸载后，使用上面的非递归 .NET 调用删除临时 junction，随后清理
本次运行产生的报告与日志。正常安装的 `node_modules` 不应套用 junction 清理命令。

To rerun the generated JavaAnalyzer production scan directly after Mocha:

```powershell
$run = (Get-Content -Raw logs/pr98-validation-artifacts/java-latest.json | ConvertFrom-Json).directory
node --require tsx/cjs src/main.ts --configFilePath "$run/production/cli.json" --ruleConfigFile "$run/production/rules.json" --entrypointMode ONLY_CUSTOM --report logs/pr98-java-repeat --workerCount 1 --intermediate-dir logs/pr98-java-repeat/intermediate "$run/project"
```

The WSL harness uses tmpfs mode `0700`, `mount --make-private`, and the actual
Python CLI with `--uastSDKPath "$YASA_UAST4PY"`. Check `wsl-cleanup.json` confirms
successful unmount before removing generated logs. Preserve needed evidence first.

WSL 脚本使用权限为 `0700` 的私有 tmpfs，真实调用 Python CLI 与 uast4py。
确认清理记录中已成功卸载，再删除本工作树临时日志；先保存需要的验证证据。

## API references / API 依据

- [Python mail Message API](https://docs.python.org/3/library/email.compat32-message.html)
- [Python codecs](https://docs.python.org/3/library/codecs.html)
- [Python io](https://docs.python.org/3/library/io.html)
- [Python SQLite](https://docs.python.org/3/library/sqlite3.html)
- [Python zipfile](https://docs.python.org/3/library/zipfile.html)
- [Python tarfile](https://docs.python.org/3/library/tarfile.html)
- [Pillow Image API](https://pillow.readthedocs.io/en/stable/reference/Image.html)
- [NumPy input/output](https://numpy.org/doc/stable/reference/routines.io.html)
- [NumPy scalar aliases](https://numpy.org/doc/stable/reference/arrays.scalars.html)
- [pandas input/output](https://pandas.pydata.org/docs/user_guide/io.html)
- [Django HttpResponse implementation](https://docs.djangoproject.com/en/5.2/_modules/django/http/response/)
- [Javalin Context API](https://javalin.io/documentation#context)
- [Hutool FileUtil API](https://plus.hutool.cn/apidocs/cn/hutool/core/io/FileUtil.html)
- [Java NIO Files API](https://docs.oracle.com/en/java/javase/21/docs/api/java.base/java/nio/file/Files.html)
- [Commons Lang StringUtils](https://commons.apache.org/proper/commons-lang/apidocs/org/apache/commons/lang3/StringUtils.html)
- [jsoup Element API](https://jsoup.org/apidocs/org/jsoup/nodes/Element.html)
