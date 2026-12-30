# Extended Python and Java RuleConfig packs, batch 25 / Python 与 Java 扩展规则第 25 批

These opt-in packs add 60 rules: six return-value sources, 18 call sinks and six
contextual return-value sanitizers per language. They use the existing
`taint_flow_python_input` and `taint_flow_java_input` checkers on unmodified base
`eb812a9abfc8faf6fdb41627f3519aa7ce126201`. Java uses the baseline analyzer's flat
`sanitizers` array; Python uses the `FunctionCallSanitizer` group. Only four new
files are needed; no checker registry or engine modification is required.

本批新增 60 条可选规则，Python、Java 各 30 条：6 条返回值 source、18 条调用 sink、
6 条限定上下文的 sanitizer。Java 使用基线直接支持的扁平数组，不依赖其他 PR；
Python 使用 `FunctionCallSanitizer` 分组。仅新增四个文件，保持现有共享文件不变。

## Load the packs / 加载规则

Select the appropriate pack with `--ruleConfigFile`. Use an external CLI config:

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

Windows PowerShell, from the checkout root / 在工作树根目录运行：

```powershell
node --require tsx/cjs src/main.ts --configFilePath <java-cli.json> `
  --ruleConfigFile resource/example-rule-config/rule_config_java_extended_ext25.json `
  --report <java-report> --workerCount 1 <java-project>
```

For Python, change the config to `language: "python"`, `analyzer: "PythonAnalyzer"`
and `checkerIds: ["taint_flow_python_input", "sanitizer"]`. In WSL/Linux:

```bash
node --require tsx/cjs src/main.ts --configFilePath <python-cli.json> \
  --ruleConfigFile resource/example-rule-config/rule_config_python_extended_ext25.json \
  --uastSDKPath "$YASA_UAST4PY" --report <python-report> --workerCount 1 <python-project>
```

Use normal application entrypoint collection. Tests add explicit entrypoints to
temporary pack copies and use `--entrypointMode ONLY_CUSTOM`. Argument indexes
are zero-based and exclude the receiver. All sources use `scopeFile: "all"` and
`scopeFunc: "all"`. Python matches lexical names: `request.GET` / `request.POST`
are Django QueryDicts; `request.args`, `form`, `values` and `files` are Werkzeug
multidicts; `handler` is a Tornado RequestHandler serving HTML. These describe
separate framework fixtures, not one universal request object. Java matches the
exact declared receiver types in the inventory.

按实际框架配置入口与信任边界。Python 匹配限定变量名，需要与项目代码一致；
Django 与 Werkzeug 的请求接口分别适用，不表示同一个对象同时具有全部方法。
Java 按明确的声明类型匹配。文件存在性、权限与元数据探测是可选的敏感边界，
单条告警并不证明漏洞。文件授权、符号链接策略、权限与平台 API 可用性仍由应用负责。

## Contextual numeric text / 数值文本的限定上下文

All twelve sanitizers tag a returned primitive numeric/boolean/length value,
used only as HTML text: Python `handler.finish(str(conversion(input)))` or Java
`html.setHTML(String.valueOf(NumberUtils.conversion(input)))`. The conversion
must be the listed built-in/library function and rendering must be trusted.
Tags describe the return value; calling a converter and discarding its result
does not sanitize the original input. The baseline retains findings and adds
matching tags; these packs do not suppress all tagged flows.

Python `int`, `float`, `bool`, `len`, `complex` and `decimal.Decimal` require
appropriate input types. Numeric spelling, boolean names, complex-number
punctuation and fixed NaN/Infinity spellings contain no HTML markup. This does
not authorize the original value, a filesystem path, URL, script, attribute or
CSS context. Built-ins must not be shadowed; custom rendering and concatenated
untrusted markup are outside the claim. A source-derived string is a valid
input for the six positive fixtures; the fixtures are analyzed, never executed.

Commons Lang's one-argument `NumberUtils.toInt/toLong/toDouble/toFloat/toByte/toShort`
return numbers (using a numeric default on conversion failure). The rules select
only the one-argument overload. Their trusted numeric rendering is HTML text;
range, precision, finite-value and business-validity checks remain separate.
GWT `HTML.setHTML(String)` is the raw-markup boundary. SafeHtml overloads and
arbitrary custom encoders must be reviewed separately because baseline matching
does not enforce parameter types or prove safe surrounding syntax.

十二条 sanitizer 仅标记数值、布尔值或长度返回值的可信字符串渲染，并只关联 HTML
文本 sink。丢弃返回值、错误接收者、限定名、参数个数或文件路径上下文均不得获得
有效标签。标签不是自动消警，也不是通用编码保证。数值范围、转换失败的默认值、
精度、业务合法性与输入类型仍需自行检查；不覆盖用户自定义渲染与额外不可信拼接。

## Historical deduplication / 历史去重

The test reads every tracked JSON in `../../worktrees/baseline`, plus every
added/modified/renamed JSON version from all PR1–PR84 commits in
`../../pr-deliverables/GIT_MANIFEST.json`. It enumerates real changes with
`git diff-tree --diff-filter=AMR -M` and reads each commit with `git show`;
manifest `files` arrays never limit the scan. Existing `../pr85` and `../pr86`
worktrees are scanned read-only, including nonignored untracked JSON additions.
The known empty optional blacklist is counted but not parsed; any other
malformed JSON fails. Linux Git resolves Windows worktree pointers read-only.

Four independent identities are checked: `(kind, fsig)`, `(calleeType, fsig)`,
`('source', path)` and sanitizer `id`. Omitted/empty receiver types normalize
identically. Language, scope, receiver, checker or argument changes cannot hide
a kind/signature collision. The 60 new records yield 132 independent identities.
The embedded gzip snapshot preserves all captured identities and per-reference
rule-document SHA-256 receipts. Its decompressed SHA-256 is checked before use.

The captured inventory contains 1,834 JSON versions, 168 rule-bearing document
versions, 7,051 rule records and 5,096 distinct projections: baseline 554 JSONs /
1,417 records; all 84 manifest commits 168 JSON versions / 2,680 records;
PR85 and PR86 each 556 JSONs / 1,477 records. There are zero collisions against
the 132 new projections. Later sibling changes are checked live.

Only a missing manifest allows automatic portable fallback. A present but
incomplete manifest, missing commit or changed historical rule document fails.
`YASA_REQUIRE_ALL_REFERENCES=1` requires live references. Portable fallback covers
the captured sibling state; it cannot audit later unavailable sibling changes.
Overrides: `YASA_PR87_MANIFEST`, `YASA_PR87_REPOSITORY`, `YASA_BASELINE_ROOT`,
`YASA_PR85_ROOT`, `YASA_PR86_ROOT`.

动态覆盖完整基线、PR1–PR84 实际 JSON 改动以及存在的 PR85/PR86 工作树。
四种投影独立去重；清单缺失时才回退至 SHA-256 校验后的 gzip 快照。
历史版本完整性与规则文档哈希均需一致。快照只证明已捕获状态，后续兄弟分支的新
规则在实时模式下继续检查。基线、历史清单与其他工作树全部只读。

## Reproduce validation / 复现验证

Install dependencies normally. The selector accepts `java`, `python` or `schema`;
leaving it unset runs both real analyzers and requires both parser environments.

```powershell
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
$env:YASA_EXT25_LANGUAGE = 'java'
$env:YASA_REQUIRE_ALL_REFERENCES = '1'
node --require tsx/cjs -e "const Mocha=require('mocha'); const m=new Mocha({timeout:900000,reporter:'json'}); m.addFile('test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch25.ts'); m.run(n=>{process.exitCode=n?1:0});"
```

The suite exports `logs/pr87-validation-artifacts/run-linux.sh`. Its default
runtime archive is
`../../worktrees-wave20/pr61/logs/pr61-validation-artifacts/linux-runtime.tar.gz`.
Override with `YASA_LINUX_RUNTIME_ARCHIVE`. The archive must contain Linux
`node_modules`, `tools/node`, `tools/esbuild`, and real `tools/uast4py`; an existing
parser can be supplied through `YASA_LINUX_UAST4PY`. Prepare exact checkout inputs:

```powershell
@'
import hashlib,json,pathlib,tarfile
root=pathlib.Path.cwd(); out=root/'logs/pr87-validation-artifacts'; hashes={}
with tarfile.open(out/'linux-inputs.tar.gz','w:gz') as archive:
    for name in ['src','resource','package.json','tsconfig.json',
                 'test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch25.ts']:
        target=root/name; archive.add(target,arcname=name)
        for f in target.rglob('*') if target.is_dir() else [target]:
            if f.is_file(): hashes[f.relative_to(root).as_posix()]=hashlib.sha256(f.read_bytes()).hexdigest()
(out/'linux-input-sha256.json').write_text(json.dumps(hashes,indent=2),encoding='utf-8')
'@ | python -
$windowsPath = (Get-Location).Path.Replace('\', '/')
$checkoutWsl = (wsl.exe -d Ubuntu-24.04 -- wslpath -u $windowsPath).Trim()
wsl.exe -d Ubuntu-24.04 -u root -- bash "$checkoutWsl/logs/pr87-validation-artifacts/run-linux.sh"
wsl.exe -d Ubuntu-24.04 -u root -- mountpoint -q "$checkoutWsl/logs/pr87-validation-artifacts/linux-runtime"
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
On this baseline, Python's nested numeric conversion plus `str` rendering emits
two taint traces for each tagged case, carrying one and two observations of the
same sanitizer ID. Tests assert both raw traces and tag lists exactly; they do
not deduplicate or rewrite analyzer output. There are 51 Python findings across
72 entrypoints (27 clean controls), versus 45 after removing sanitizers. Java
produces 48 findings across 76 entrypoints (28 clean controls), with six tagged
findings and 48 untagged findings after sanitizer removal. Both languages
produce zero findings after source removal.

Python ???????? `str` ?????????????????????????
????????????????????Python ? 72 ????27 ??????
Java ? 76 ????28 ???????? source ????????????

The baseline emits no SARIF file for an empty finding set, so an explicit zero
diagnostic count is required instead.

To exercise portable fallback, set `YASA_EXT25_LANGUAGE=schema`, point
`YASA_PR87_MANIFEST` at a nonexistent path, unset `YASA_REQUIRE_ALL_REFERENCES`
and run the same programmatic Mocha command. This does not modify the real
manifest. Restore environment variables afterwards.

```powershell
npx.cmd prettier --check resource/example-rule-config/rule_config_python_extended_ext25.json resource/example-rule-config/rule_config_java_extended_ext25.json test/rules-basic-handler/test-extended-python-java-ruleconfigs-batch25.ts docs/guide/extended-python-java-ruleconfigs-batch25.md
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

## Rule inventory / 规则清单

### Python

| Kind / 类型 | Signature / 签名         | Receiver / 接收者 | Arguments / 参数 | Context / 上下文                                                                                                                            |
| ----------- | ------------------------ | ----------------- | ---------------- | ------------------------------------------------------------------------------------------------------------------------------------------- |
| sources     | `request.GET.getlist`    | `lexical`         | return           | Django repeated query values                                                                                                                |
| sources     | `request.POST.getlist`   | `lexical`         | return           | Django repeated form values                                                                                                                 |
| sources     | `request.args.getlist`   | `lexical`         | return           | Werkzeug repeated query values                                                                                                              |
| sources     | `request.form.getlist`   | `lexical`         | return           | Werkzeug repeated form values                                                                                                               |
| sources     | `request.values.getlist` | `lexical`         | return           | Werkzeug combined query/form values                                                                                                         |
| sources     | `request.files.get`      | `lexical`         | return           | Werkzeug uploaded filename; never trust as a storage path                                                                                   |
| sinks       | `os.chdir`               | `lexical`         | 0                | Process working directory                                                                                                                   |
| sinks       | `os.chroot`              | `lexical`         | 0                | Process filesystem root; privileged operation                                                                                               |
| sinks       | `os.mkfifo`              | `lexical`         | 0                | Named pipe creation path                                                                                                                    |
| sinks       | `os.mknod`               | `lexical`         | 0                | Filesystem node creation path                                                                                                               |
| sinks       | `os.lchmod`              | `lexical`         | 0                | Symlink permissions target; platform dependent                                                                                              |
| sinks       | `os.path.getsize`        | `lexical`         | 0                | File size disclosure                                                                                                                        |
| sinks       | `os.path.getmtime`       | `lexical`         | 0                | Modification timestamp disclosure                                                                                                           |
| sinks       | `os.path.getatime`       | `lexical`         | 0                | Access timestamp disclosure                                                                                                                 |
| sinks       | `os.path.getctime`       | `lexical`         | 0                | Change/creation timestamp disclosure                                                                                                        |
| sinks       | `os.path.isdir`          | `lexical`         | 0                | Directory existence probe                                                                                                                   |
| sinks       | `os.path.isfile`         | `lexical`         | 0                | Regular-file existence probe                                                                                                                |
| sinks       | `os.path.islink`         | `lexical`         | 0                | Symlink probe                                                                                                                               |
| sinks       | `os.path.ismount`        | `lexical`         | 0                | Mount-point probe                                                                                                                           |
| sinks       | `os.path.exists`         | `lexical`         | 0                | Filesystem existence probe                                                                                                                  |
| sinks       | `os.path.lexists`        | `lexical`         | 0                | Filesystem existence probe including broken symlinks                                                                                        |
| sinks       | `os.path.samefile`       | `lexical`         | 0, 1             | Filesystem identity probe; both paths selected                                                                                              |
| sinks       | `os.walk`                | `lexical`         | 0                | Filesystem enumeration root; consume iterator in actual applications                                                                        |
| sinks       | `handler.finish`         | `lexical`         | 0                | Tornado RequestHandler HTML body; trusted numeric text only                                                                                 |
| sanitizers  | `int`                    | `lexical`         | 0                | Built-in integer rendered by trusted built-in str as HTML text; never path or URL authorization                                             |
| sanitizers  | `float`                  | `lexical`         | 0                | Built-in floating point including fixed nan/inf text rendered by trusted built-in str as HTML text; never path or URL authorization         |
| sanitizers  | `bool`                   | `lexical`         | 0                | Built-in boolean rendered by trusted built-in str as HTML text; never path or URL authorization                                             |
| sanitizers  | `len`                    | `lexical`         | 0                | Built-in integer string/collection length rendered by trusted built-in str as HTML text; never path or URL authorization                    |
| sanitizers  | `complex`                | `lexical`         | 0                | Built-in complex number rendered by trusted built-in str as HTML text; never path or URL authorization                                      |
| sanitizers  | `decimal.Decimal`        | `lexical`         | 0                | Decimal numeric text including fixed special-value spellings rendered by trusted built-in str as HTML text; never path or URL authorization |

### Java

| Kind / 类型 | Signature / 签名         | Receiver / 接收者                           | Arguments / 参数 | Context / 上下文                                                                                                                         |
| ----------- | ------------------------ | ------------------------------------------- | ---------------- | ---------------------------------------------------------------------------------------------------------------------------------------- |
| sources     | `getHeaderNames`         | `jakarta.servlet.http.HttpServletRequest`   | return           | Servlet client-controlled header name                                                                                                    |
| sources     | `getParameterNames`      | `jakarta.servlet.http.HttpServletRequest`   | return           | Servlet client-controlled parameter name                                                                                                 |
| sources     | `getPart`                | `jakarta.servlet.http.HttpServletRequest`   | return           | Servlet multipart part metadata                                                                                                          |
| sources     | `getParts`               | `jakarta.servlet.http.HttpServletRequest`   | return           | Servlet multipart collection metadata                                                                                                    |
| sources     | `getSubmittedFileName`   | `jakarta.servlet.http.Part`                 | return           | Client-submitted upload filename                                                                                                         |
| sources     | `queryMap`               | `spark.Request`                             | return           | Spark query parameter map value                                                                                                          |
| sinks       | `contentEquals`          | `org.apache.commons.io.FileUtils`           | 0, 1             | Compare file contents; both paths selected                                                                                               |
| sinks       | `contentEqualsIgnoreEOL` | `org.apache.commons.io.FileUtils`           | 0, 1             | Compare text files; both paths selected                                                                                                  |
| sinks       | `checksum`               | `org.apache.commons.io.FileUtils`           | 0                | Read file for checksum                                                                                                                   |
| sinks       | `checksumCRC32`          | `org.apache.commons.io.FileUtils`           | 0                | Read file for CRC32 checksum                                                                                                             |
| sinks       | `copyFile`               | `org.apache.commons.io.FileUtils`           | 0, 1             | File copy source and destination                                                                                                         |
| sinks       | `writeLines`             | `org.apache.commons.io.FileUtils`           | 0                | Text file output path                                                                                                                    |
| sinks       | `lineIterator`           | `org.apache.commons.io.FileUtils`           | 0                | Lazy text file read path                                                                                                                 |
| sinks       | `iterateFiles`           | `org.apache.commons.io.FileUtils`           | 0                | Recursive file enumeration root                                                                                                          |
| sinks       | `moveToDirectory`        | `org.apache.commons.io.FileUtils`           | 0, 1             | Move source and destination directory                                                                                                    |
| sinks       | `setLastModifiedTime`    | `java.nio.file.Files`                       | 0                | Modify file timestamp                                                                                                                    |
| sinks       | `getLastModifiedTime`    | `java.nio.file.Files`                       | 0                | File timestamp disclosure                                                                                                                |
| sinks       | `isDirectory`            | `java.nio.file.Files`                       | 0                | Directory probe                                                                                                                          |
| sinks       | `isRegularFile`          | `java.nio.file.Files`                       | 0                | Regular-file probe                                                                                                                       |
| sinks       | `isReadable`             | `java.nio.file.Files`                       | 0                | Read permission probe                                                                                                                    |
| sinks       | `isWritable`             | `java.nio.file.Files`                       | 0                | Write permission probe                                                                                                                   |
| sinks       | `isExecutable`           | `java.nio.file.Files`                       | 0                | Execute permission probe                                                                                                                 |
| sinks       | `isHidden`               | `java.nio.file.Files`                       | 0                | Hidden-file probe                                                                                                                        |
| sinks       | `setHTML`                | `com.google.gwt.user.client.ui.HTML`        | 0                | GWT HTML widget raw markup; numeric return rendered as text only                                                                         |
| sanitizers  | `toInt`                  | `org.apache.commons.lang3.math.NumberUtils` | 0                | One-argument Commons Lang conversion with numeric default, trusted String.valueOf rendering in HTML text only; no path/URL authorization |
| sanitizers  | `toLong`                 | `org.apache.commons.lang3.math.NumberUtils` | 0                | One-argument Commons Lang conversion with numeric default, trusted String.valueOf rendering in HTML text only; no path/URL authorization |
| sanitizers  | `toDouble`               | `org.apache.commons.lang3.math.NumberUtils` | 0                | One-argument Commons Lang conversion with numeric default, trusted String.valueOf rendering in HTML text only; no path/URL authorization |
| sanitizers  | `toFloat`                | `org.apache.commons.lang3.math.NumberUtils` | 0                | One-argument Commons Lang conversion with numeric default, trusted String.valueOf rendering in HTML text only; no path/URL authorization |
| sanitizers  | `toByte`                 | `org.apache.commons.lang3.math.NumberUtils` | 0                | One-argument Commons Lang conversion with numeric default, trusted String.valueOf rendering in HTML text only; no path/URL authorization |
| sanitizers  | `toShort`                | `org.apache.commons.lang3.math.NumberUtils` | 0                | One-argument Commons Lang conversion with numeric default, trusted String.valueOf rendering in HTML text only; no path/URL authorization |

## API references / API 依据

- [Python built-in functions](https://docs.python.org/3/library/functions.html)
- [Python decimal](https://docs.python.org/3/library/decimal.html)
- [Python filesystem interfaces](https://docs.python.org/3/library/os.html)
- [Python path probes](https://docs.python.org/3/library/os.path.html)
- [Django QueryDict](https://docs.djangoproject.com/en/5.2/ref/request-response/#querydict-objects)
- [Werkzeug MultiDict](https://werkzeug.palletsprojects.com/en/stable/datastructures/#werkzeug.datastructures.MultiDict)
- [Tornado RequestHandler.finish](https://www.tornadoweb.org/en/stable/web.html#tornado.web.RequestHandler.finish)
- [Jakarta HttpServletRequest](https://jakarta.ee/specifications/servlet/6.1/apidocs/jakarta.servlet/jakarta/servlet/http/httpservletrequest)
- [Commons IO FileUtils](https://commons.apache.org/proper/commons-io/apidocs/org/apache/commons/io/FileUtils.html)
- [Commons Lang NumberUtils](https://commons.apache.org/proper/commons-lang/apidocs/org/apache/commons/lang3/math/NumberUtils.html)
- [GWT HTML](https://www.gwtproject.org/javadoc/latest/com/google/gwt/user/client/ui/HTML.html)
