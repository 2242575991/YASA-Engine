# Extended Go and PHP security RuleConfig packs: batch 15

Batch 15 adds 60 opt-in rules: **30 Go and 30 PHP**, each with six return-value
sources, 18 function-call sinks, and six contextual return-value sanitizers.
The packs use the existing `taint_flow_go_input` and `taint_flow_php_input`
checker IDs. Enable the existing `sanitizer` checker when consuming sanitizer
tags. The four-file change is independent of checker registries and other packs.

本批新增 Go / PHP 各 30 条规则（6 来源、18 汇点、6 上下文净化规则）。
测试动态读取基线和清单内全部 73 个提交，并检查同级 PR76 的当前 JSON。
数值转换只为 SQL 数值或布尔表达式提供净化标签，不代表路径、命令、URL
或整条查询已被验证。请优先使用参数绑定，并检查解析错误和业务约束。

## Loading and interpretation

The files are `resource/example-rule-config/rule_config_go_extended_ext15.json`
and `resource/example-rule-config/rule_config_php_extended_ext15.json`.
Each is an array containing one canonical RuleConfig. Pass the selected file
using `--ruleConfigFile` and select the corresponding language/analyzer.
The regression runner shows the complete CLI configuration, including
`loadDefaultRule: false`, `loadExternalRule: true`, the language input checker,
and `sanitizer`. These packs require no engine or shared configuration edits.

Sink argument positions below are **zero based** and exclude the receiver.
A match asks for review of an untrusted flow; it does not establish an
exploitable vulnerability. DNS requests, filesystem metadata queries, socket
binding, and archive entry names require application context. Go receiver
matching uses the analyzer's declared receiver spelling, such as
`*fasthttp.URI`; aliased type imports may need equivalent project-specific
rules. PHP sources use the established `$request` qualified-call convention.

## Go inventory

The six sources cover normalized/raw URI paths, the query string and query
argument object, the complete URI, and URI user information. The fixture
propagates these return values into strings. See the
[fasthttp URI documentation](https://pkg.go.dev/github.com/valyala/fasthttp#URI).

| Source signature | Receiver / scope |
| ---------------- | ---------------- |
| `Path`           | `*fasthttp.URI`  |
| `PathOriginal`   | `*fasthttp.URI`  |
| `QueryString`    | `*fasthttp.URI`  |
| `FullURI`        | `*fasthttp.URI`  |
| `QueryArgs`      | `*fasthttp.URI`  |
| `Username`       | `*fasthttp.URI`  |

Go sinks cover raw SQL, copy/sub-filesystem roots, archive names, SSH commands,
redirects, file serving, DNS and TCP/Unix sockets. `ExecParams` inspects SQL
argument 1 while leaving bound parameter values outside the sink; see the
[pgconn API](https://pkg.go.dev/github.com/jackc/pgx/v5/pgconn#PgConn.ExecParams).
`CopyFS` targets its destination directory, while `Sub` targets the requested
subdirectory; see [os.CopyFS](https://pkg.go.dev/os#CopyFS) and
[fs.Sub](https://pkg.go.dev/io/fs#Sub). `ServeFileUncompressed` inspects argument
1, as defined by [fasthttp](https://pkg.go.dev/github.com/valyala/fasthttp#ServeFileUncompressed).
The network slots follow the [net package API](https://pkg.go.dev/net).

| Sink signature          | Callee / receiver             | Arguments | Review category           |
| ----------------------- | ----------------------------- | --------- | ------------------------- |
| `ExecParams`            | `*pgconn.PgConn`              | 1         | `GoSqlExpression`         |
| `CopyFS`                | `os`                          | 0         | `GoFilesystemDestination` |
| `Sub`                   | `io/fs`                       | 1         | `GoFilesystemRoot`        |
| `CreateRaw`             | `*zip.Writer`                 | 0         | `GoArchiveEntry`          |
| `Start`                 | `*ssh.Session`                | 0         | `GoShellCommand`          |
| `RedirectBytes`         | `*fasthttp.RequestCtx`        | 0         | `GoOpenRedirect`          |
| `ServeFileUncompressed` | `github.com/valyala/fasthttp` | 1         | `GoPathTraversal`         |
| `LookupAddr`            | `net`                         | 0         | `GoDNSLookup`             |
| `LookupCNAME`           | `net`                         | 0         | `GoDNSLookup`             |
| `LookupIP`              | `net`                         | 0         | `GoDNSLookup`             |
| `LookupMX`              | `net`                         | 0         | `GoDNSLookup`             |
| `LookupNS`              | `net`                         | 0         | `GoDNSLookup`             |
| `LookupTXT`             | `net`                         | 0         | `GoDNSLookup`             |
| `LookupSRV`             | `net`                         | 0, 1, 2   | `GoDNSLookup`             |
| `ResolveUnixAddr`       | `net`                         | 1         | `GoUnixSocketPath`        |
| `DialTCP`               | `net`                         | 2         | `GoNetworkDestination`    |
| `ListenTCP`             | `net`                         | 1         | `GoNetworkBinding`        |
| `DialUnix`              | `net`                         | 2         | `GoUnixSocketPath`        |

## PHP inventory

The sources cover the path, four client-controlled Accept headers, and ETags.
Array-valued sources are joined into text only in the parser fixtures.
See [Symfony HttpFoundation](https://symfony.com/doc/current/components/http_foundation.html)
and the [Request implementation](https://github.com/symfony/http-foundation/blob/8.2/Request.php).

| Source signature                    | Receiver / scope      |
| ----------------------------------- | --------------------- |
| `request.getPathInfo`               | `all files/functions` |
| `request.getAcceptableContentTypes` | `all files/functions` |
| `request.getLanguages`              | `all files/functions` |
| `request.getCharsets`               | `all files/functions` |
| `request.getEncodings`              | `all files/functions` |
| `request.getETags`                  | `all files/functions` |

Prepared-statement creation still parses SQL text. The modeled slots are the
query parameter, not the connection handle or statement name:
[pg_send_prepare](https://www.php.net/manual/en/function.pg-send-prepare.php),
[mysqli_stmt_prepare](https://www.php.net/manual/en/mysqli-stmt.prepare.php),
and [odbc_prepare](https://www.php.net/manual/en/function.odbc-prepare.php).
File and image sinks inspect the supplied filename; `link` inspects both ends.
These are review rules for externally chosen resources and destinations.

| Sink signature         | Callee / receiver | Arguments | Review category     |
| ---------------------- | ----------------- | --------- | ------------------- |
| `pg_send_prepare`      | `global`          | 2         | `PhpSqlExpression`  |
| `mysqli_stmt_prepare`  | `global`          | 1         | `PhpSqlExpression`  |
| `odbc_prepare`         | `global`          | 1         | `PhpSqlExpression`  |
| `link`                 | `global`          | 0, 1      | `PhpFilesystemLink` |
| `lchown`               | `global`          | 0         | `PhpPathTraversal`  |
| `lchgrp`               | `global`          | 0         | `PhpPathTraversal`  |
| `chgrp`                | `global`          | 0         | `PhpPathTraversal`  |
| `fileatime`            | `global`          | 0         | `PhpPathTraversal`  |
| `filectime`            | `global`          | 0         | `PhpPathTraversal`  |
| `is_writable`          | `global`          | 0         | `PhpPathTraversal`  |
| `imagecreatefromjpeg`  | `global`          | 0         | `PhpImagePath`      |
| `imagecreatefrompng`   | `global`          | 0         | `PhpImagePath`      |
| `imagecreatefromgif`   | `global`          | 0         | `PhpImagePath`      |
| `imagecreatefromwebp`  | `global`          | 0         | `PhpImagePath`      |
| `finfo_file`           | `global`          | 1         | `PhpPathTraversal`  |
| `mime_content_type`    | `global`          | 0         | `PhpPathTraversal`  |
| `hash_file`            | `global`          | 1         | `PhpPathTraversal`  |
| `php_strip_whitespace` | `global`          | 0         | `PhpPathTraversal`  |

## Contextual sanitizer boundaries

All 12 sanitizers use canonical `FunctionCallSanitizer` groups, explicit
`SANITIZER.FILTER_BY_FUNCTIONCALL`, precise argument counts, and globally unique
`ext15.*` IDs. They annotate only the **returned numeric/boolean value**.
Only Go `ExecParams` and the three PHP SQL sinks reference these IDs.
No filesystem, command, redirect, image or network sink references them.

| Language | Function / receiver  | Input slot | Exact arity | ID                           |
| -------- | -------------------- | ---------- | ----------- | ---------------------------- |
| go       | `strconv.Atoi`       | 0          | 1           | `ext15.go.integer`           |
| go       | `strconv.ParseInt`   | 0          | 3           | `ext15.go.signed-integer`    |
| go       | `strconv.ParseUint`  | 0          | 3           | `ext15.go.unsigned-integer`  |
| go       | `strconv.ParseFloat` | 0          | 2           | `ext15.go.float`             |
| go       | `strconv.ParseBool`  | 0          | 1           | `ext15.go.boolean`           |
| go       | `math.Trunc`         | 0          | 1           | `ext15.go.truncated-number`  |
| php      | `global.boolval`     | 0          | 1           | `ext15.php.boolean`          |
| php      | `global.ord`         | 0          | 1           | `ext15.php.byte-number`      |
| php      | `global.hexdec`      | 0          | 1           | `ext15.php.hex-number`       |
| php      | `global.octdec`      | 0          | 1           | `ext15.php.octal-number`     |
| php      | `global.bindec`      | 0          | 1           | `ext15.php.binary-number`    |
| php      | `global.intdiv`      | 0          | 2           | `ext15.php.integer-quotient` |

The [strconv conversions](https://pkg.go.dev/strconv) produce typed values;
applications must handle their error return. No rule validates or tags an
original string merely because a conversion was called. `math.Trunc` returns
a floating-point number ([API](https://pkg.go.dev/math#Trunc)). PHP
[boolval](https://www.php.net/manual/en/function.boolval.php),
[ord](https://www.php.net/manual/en/function.ord.php),
[hexdec](https://www.php.net/manual/en/function.hexdec.php),
[octdec](https://www.php.net/manual/en/function.octdec.php),
[bindec](https://www.php.net/manual/en/function.bindec.php), and
[intdiv](https://www.php.net/manual/en/function.intdiv.php) return booleans or
numbers. Their return values can be formatted into a numeric/boolean SQL
expression; range checks, finite-number checks, authorization, and valid SQL
syntax remain the caller's responsibility.

The baseline preserves findings and records matching IDs in SARIF
`matchedSanitizerTags`; it does not erase the underlying taint finding.
Tests therefore assert exact tags and source-to-sink traces. Discarding a
conversion's return value, using the wrong arity, or sending its result to a
path/image sink must leave the finding untagged. Conversion tags also do not
certify a larger SQL string with other untrusted components.

## Complete historical deduplication

At runtime, the test reads `../../pr-deliverables/GIT_MANIFEST.json`, enumerates
**every** entry, discovers added/modified/renamed JSON paths with `git diff-tree`,
and retrieves those committed blobs with `git cat-file --batch`. It independently
reads every tracked JSON from `worktrees/baseline`, including nested and array
fixtures outside the example folder. One deliberately malformed JSON fixture
is counted and hashed but contributes no parsed rules. Empty configs are
counted too. The scan recognizes nested source/sink/sanitizer groups.

The historical universe is **706 JSON versions, 105 RuleConfig-bearing versions,
and 3,812 unique projections**, from the baseline plus all 73 manifest commits.
The projection-set SHA-256 is
`74a985c123868386f3c0a64340c864879d2a57c9d13c055381033d9860d912e3`.
Each candidate is checked independently against:

- `(kind, fsig)`, regardless of checker, language, receiver, arguments or scope;
- `(calleeType, fsig)`, including an absent/empty callee and cross-kind matches;
- `('source', path)` for field/property sources;
- sanitizer `id`, independently of signature.

These 60 candidates add **132 projections**, with no internal or historical
collision. When present, `../pr76` is also scanned read-only, including tracked
and untracked, nonignored JSON files. Its current contents are audited separately
because sibling work may advance independently of the manifest. Historical
collisions already present among older packs are retained.

The embedded gzip snapshot contains the **complete projection set** and 74
per-reference receipts, not a candidate-only allowlist. It has independent
SHA-256 checks for the decoded payload, sorted projection set, each reference's
inventory, and normalized JSON contents. Existing manifest rows must match
all receipts; newly appended commits are scanned dynamically. A present but
incomplete/unreadable workspace fails. Only an absent manifest selects the
portable snapshot. `YASA_REQUIRE_ALL_REFERENCES=1` forbids that fallback.
The fallback is exercised explicitly even during the live audit.

The following receipts make every manifest entry reviewable without decoding
the snapshot. Full content hashes and projection hashes are in the test.

| Reference     | Commit         | JSON versions | Config versions | Projections |
| ------------- | -------------- | ------------: | --------------: | ----------: |
| baseline      | `eb812a9abfc8` |           554 |              22 |        1346 |
| PR1           | `ed4c09679717` |             0 |               0 |           0 |
| PR2           | `4cc097e22e5a` |             0 |               0 |           0 |
| PR3           | `4e0e8e978775` |             4 |               2 |         243 |
| PR4           | `1ca2046aec2d` |             3 |               1 |          58 |
| PR5           | `85338611745e` |             0 |               0 |           0 |
| PR6           | `126f777c7fc2` |             3 |               3 |         506 |
| PR7           | `0aa4fdd45c9e` |             0 |               0 |           0 |
| PR8           | `69d7a1f4679f` |             3 |               1 |          31 |
| PR9           | `57b3f00890ef` |             3 |               1 |          70 |
| SUBAGENT-PR10 | `4fd1e6402d12` |             3 |               1 |         118 |
| PR11          | `0282300ec01e` |             3 |               1 |          16 |
| PR12          | `f9e1201dd158` |             3 |               1 |          21 |
| PR13          | `6a9696de748f` |             3 |               1 |          48 |
| PR14          | `a6b34f0aa96a` |             3 |               1 |          52 |
| PR15          | `4623eac52b47` |             3 |               1 |          37 |
| PR16          | `ce15ea06242d` |             3 |               1 |           8 |
| PR17          | `4d8bf7665b14` |             0 |               0 |           0 |
| PR18          | `db9c4cd6d317` |             0 |               0 |           0 |
| PR19          | `9832f63f9187` |             0 |               0 |           0 |
| PR20          | `a5ae9741a00d` |             3 |               1 |          39 |
| PR21          | `3e2d3a73cf7c` |             3 |               1 |          43 |
| PR22          | `57bdb25d61de` |             3 |               1 |          32 |
| PR23          | `af7b544e933a` |             3 |               1 |          30 |
| PR24          | `228169bf5046` |             3 |               1 |          34 |
| PR25          | `6ad80f059884` |             3 |               1 |          40 |
| PR26          | `dfead2ac0c07` |             3 |               1 |          43 |
| PR27          | `431db511f31d` |             3 |               1 |          46 |
| PR28          | `61c250483d3a` |             3 |               1 |          36 |
| PR29          | `96f1544eb6a2` |             3 |               3 |         115 |
| PR30          | `ac10bda278b1` |             2 |               1 |          18 |
| PR31          | `6a86252a79a9` |             2 |               1 |          28 |
| PR32          | `326b99748604` |             2 |               1 |          44 |
| PR33          | `767288bd2e96` |             2 |               1 |          16 |
| PR34          | `626b902a3601` |             2 |               1 |          18 |
| PR35          | `b1e213051f84` |             2 |               1 |          10 |
| PR36          | `cfba1efb5291` |             4 |               4 |         128 |
| PR37          | `a1d2ff435f2a` |             2 |               1 |          38 |
| PR38          | `8ac36879bd36` |             2 |               1 |          37 |
| PR39          | `cbc657a57ba8` |             2 |               1 |          42 |
| PR40          | `b1b8e426bf72` |             2 |               1 |          36 |
| PR41          | `c6107d28e812` |             2 |               1 |          36 |
| PR42          | `54f55a7c2019` |             2 |               1 |          22 |
| PR43          | `14802155f700` |             4 |               4 |         129 |
| PR44          | `d294c84ab6a4` |             2 |               1 |          35 |
| PR45          | `05c2b0aa8db9` |             2 |               1 |          21 |
| PR46          | `e4882a79e5c8` |             0 |               0 |           0 |
| PR47          | `f87bc04ee61f` |             0 |               0 |           0 |
| PR48          | `07976609aab5` |             2 |               1 |          46 |
| PR49          | `e2fd9cc0bb56` |             2 |               1 |          31 |
| PR50          | `1f1a589b6508` |             2 |               1 |          42 |
| PR51          | `369b6d2c11d7` |             4 |               4 |         132 |
| PR52          | `805b2f65fce8` |             2 |               1 |          34 |
| PR53          | `8d522a11fa38` |             2 |               0 |           0 |
| PR54          | `3e32da2e414e` |             2 |               1 |           0 |
| PR55          | `66d8ca51fd2f` |             4 |               4 |         129 |
| PR56          | `7ea438c41778` |             2 |               0 |           0 |
| PR57          | `e1d56db2cbf4` |             2 |               0 |           0 |
| PR58          | `7f2b9d349a4a` |             3 |               1 |          26 |
| PR59          | `1a34e32914be` |             2 |               1 |          26 |
| PR60          | `3b7aaabd2a94` |             2 |               1 |           0 |
| PR61          | `c2ea5264d62a` |             2 |               2 |         132 |
| PR62          | `2a5b7f671ea6` |             2 |               2 |         132 |
| PR63          | `1126f52745f3` |             2 |               2 |         120 |
| PR64          | `916f091c02c5` |             2 |               2 |         132 |
| PR65          | `077ea1c51eac` |             2 |               2 |         132 |
| PR66          | `56b2a2a7ea91` |             2 |               2 |         120 |
| PR67          | `522606af9144` |             0 |               0 |           0 |
| PR68          | `9aed0af286e9` |             0 |               0 |           0 |
| PR69          | `b7cf76760af2` |             0 |               0 |           0 |
| PR70          | `d7115b3e0e1e` |             2 |               2 |         132 |
| PR71          | `803db8758823` |             2 |               2 |         132 |
| PR72          | `a54e28bb344f` |             2 |               2 |         120 |
| PR73          | `96318dfeae5f` |             0 |               0 |           0 |

## Reproduce validation

Use installed repository dependencies. The Go runner needs native Linux Node,
real Linux `uast4go`, WSL with `mount` permission, and Linux esbuild matching the
installed esbuild package if the shared modules were installed on Windows.
It never modifies the shared dependencies. To reproduce from this worktree in
PowerShell, provide existing binary paths:

```powershell
$env:YASA_REQUIRE_ALL_REFERENCES = '1'
$env:YASA_PR75_LINUX_NODE = 'C:\path\to\linux-node'
$env:YASA_UAST4GO = 'C:\path\to\uast4go'
$env:YASA_PR75_ESBUILD = 'C:\path\to\matching-linux-esbuild'
# Optional when shared node_modules were installed on Windows:
# $env:YASA_PR75_LINUX_RUNTIME_TAR = 'C:\path\to\linux-runtime.tar.gz'
@'
const Mocha = require('mocha')
const mocha = new Mocha({ reporter: 'spec', timeout: 900000 })
mocha.addFile('test/rules-basic-handler/test-extended-go-php-ruleconfigs-batch15.ts')
mocha.loadFiles()
mocha.run(failures => { process.exitCode = failures ? 1 : 0 })
'@ | node --require tsx/cjs
```

The Windows suite runs real `PhpAnalyzer` CLI scans. The Go bridge copies the
source/config/test files, native assets, binaries, and a read-only snapshot of
installed dependencies to an owned WSL tmpfs, sets **`NODE_PATH`
to `YASA-Engine/node_modules`**, and runs programmatic Mocha using native Linux
Node. Its `trap cleanup EXIT` first leaves the mount, then unmounts it, removes
the empty mount directory, and preserves the test exit status. An unmount
failure fails the bridge. It checks that the expected number of Go tests ran,
with no pending tests. Windows linked-worktree gitdir paths are translated
for Linux Git without editing any `.git` files.

On an ordinary Linux checkout, set `YASA_UAST4GO` to the native parser and run
the same programmatic Mocha JavaScript via `node --require tsx/cjs`. Unset
`YASA_REQUIRE_ALL_REFERENCES` if the multi-worktree manifest is absent. Optional
live-path overrides are `YASA_PR75_MANIFEST`, `YASA_PR75_REPOSITORY`,
`YASA_BASELINE_ROOT`, and `YASA_PR75_PR76_ROOT`.

The fixtures are inert source text: the analyzers parse them but never execute
PHP, Go, SQL, shell commands, filesystem operations or network requests.
Wrong-arity fixtures intentionally test matcher rejection and are not compiled
or executed. Each language runs three separate CLIs: the configured pack,
the pack with sources removed, and the pack with sanitizers removed. The suite
verifies completed scan summaries, entrypoint counts, exact findings per file,
sink argument isolation, sink signatures/attributes/line numbers, source and
sink snippets, SARIF 2.1.0 code flows, and exact sanitizer tags. Constant inputs
and reassigned constants must produce zero findings.

Run the required static checks from the worktree:

```powershell
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
npx.cmd prettier --check resource/example-rule-config/rule_config_go_extended_ext15.json resource/example-rule-config/rule_config_php_extended_ext15.json test/rules-basic-handler/test-extended-go-php-ruleconfigs-batch15.ts docs/guide/extended-go-php-ruleconfigs-batch15.md
```

The default TypeScript projects exclude tests; programmatic Mocha loads the
new test using `tsx`. Generated validation output is confined to `report/`
(and the owned WSL mount) and is removed before patch export. The final patch
contains exactly these two packs, the test, and this guide.
