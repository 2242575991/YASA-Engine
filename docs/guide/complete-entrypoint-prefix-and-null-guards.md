# Safe completion of entrypoint metadata / 入口点元数据安全补全

## English

`completeEntryPoint` in `src/checker/taint/common-kit/entry-points-util.ts`
builds an `EntryPoint` from an analyzer symbol. Go collectors and Python
Django, Tornado, and HTTP server checkers call this helper. Java, JavaScript,
and PHP default checkers also construct entrypoints, but use separate code.

Previously, any truthy `config.maindirPrefix` caused the helper to remove that
many characters from the AST source filename, regardless of whether it matched.
For example, prefix `/repo/project/` changed `src/controllers/user.ts` into
`s/user.ts`, and a prefix longer than `app.ts` changed it into an empty string.
A missing symbol also threw when the helper read `main.parent`.

The helper now follows these rules:

- A truthy explicit `main.filePath` still takes priority and is returned unchanged.
- The AST source filename is shortened only when the prefix is a nonempty string
  and matches a complete directory boundary. `/repo` matches `/repo/app.ts`,
  but does not match `/repository/app.ts`.
- Comparison treats `/` and `\` as equivalent and ignores Windows drive-letter
  case. Directory and filename case remain significant, including on Windows.
- The suffix always comes from the original filename. Existing exact matches
  retain their original separators, leading separator, Unicode, and spelling.
  Prefix `/repo` returns `/app.ts`; prefix `/repo/` returns `app.ts`.
- Relative, external, and mismatching filenames remain unchanged. Missing source
  metadata stays `undefined`; a non-string prefix is ignored without reading its
  `length` property.
- A nullish symbol is handled like an empty symbol. The result remains an
  `EntryPoint`, with an empty fallback symbol, an independent empty argument
  array, `HTTP` attribute, and the requested preprocessing flag. Existing valid
  symbols retain their identity, parent, function name, and receiver type.

This is a lexical metadata operation. It does not resolve symlinks, collapse
dot segments, canonicalize filesystem paths, or validate whether an entrypoint
can be executed. Callers remain responsible for executable symbol validation.

### Regression checks

The new `test/checker/test-complete-entrypoint-guards.ts` covers 50 cases,
including directory boundaries, relative/external paths, Windows and UNC
separators, drive letters, malformed prefixes, nullish symbols, incomplete AST
metadata, and valid-symbol compatibility. Its configuration changes are restored
after every test.

Run from the repository root:

```powershell
npx.cmd tsc --noEmit
npx.cmd tsc -p tsconfig.change-impact.json --noEmit
node --require tsx/cjs -e "const Mocha=require('mocha');const m=new Mocha();m.addFile('test/checker/test-complete-entrypoint-guards.ts');m.run(f=>process.exitCode=f?1:0)"
npx.cmd prettier --check src/checker/taint/common-kit/entry-points-util.ts test/checker/test-complete-entrypoint-guards.ts docs/guide/complete-entrypoint-prefix-and-null-guards.md
```

For CLI regression comparisons, use the same input, language, checker pack, and
rule configuration on both revisions. Run `src/main.ts` with `--report <dir>
--workerCount 1` and compare file, entrypoint, source, sink, and finding counts;
exclude timestamps and performance measurements.

## 中文

`src/checker/taint/common-kit/entry-points-util.ts` 中的
`completeEntryPoint` 将分析器符号补全为 `EntryPoint`。Go 入口收集器及 Python
的 Django、Tornado、HTTP server 检查器直接调用此函数；Java、JavaScript、PHP
默认检查器通过各自的代码构造入口点。

旧实现只要发现 `config.maindirPrefix` 为真值，就按其长度截断 AST 源文件名，
没有验证前缀是否匹配。例如，前缀 `/repo/project/` 会把
`src/controllers/user.ts` 错误截成 `s/user.ts`；长前缀还会把 `app.ts`
截成空字符串。入口符号为 `null` 或 `undefined` 时，读取 `main.parent` 会抛出异常。

修复后的行为如下：

- 显式且非空的 `main.filePath` 仍然优先，保留原始字节内容。
- 只有非空字符串前缀确实匹配完整目录边界时，才截取 AST 文件名。`/repo`
  可以匹配 `/repo/app.ts`，不能匹配 `/repository/app.ts`。
- 比较时兼容 `/` 与 `\`，并忽略 Windows 盘符大小写。目录名和文件名仍区分大小写。
- 返回值从原始文件名中截取，保留后缀中的分隔符、前导分隔符、中文及原始拼写。
  前缀 `/repo` 对应 `/app.ts`，前缀 `/repo/` 对应 `app.ts`，与旧的正确匹配保持一致。
- 相对路径、外部路径及不匹配的路径保持不变；缺失源文件信息仍返回 `undefined`。
  非字符串前缀被忽略，不访问它的 `length` 属性。
- 空入口符号按空对象处理，仍返回 `EntryPoint`，保留 `HTTP` 属性、独立的空参数数组和
  预处理标记。合法符号的对象身份、父作用域、函数名及接收者类型保持原有行为。

此操作仅处理元数据中的词法前缀，不解析符号链接，不消除 `.` 或 `..`，不执行文件系统
规范化，也不保证空符号可以被执行；调用者仍需验证可执行入口。

新增测试文件包含 50 项回归测试，覆盖目录边界、相对与外部路径、Windows/UNC
分隔符、盘符、异常前缀、空符号、缺失 AST 信息及合法符号兼容性。每项测试结束后恢复
配置。类型检查、程序化 Mocha 和格式检查命令见上文。CLI 对比应使用相同输入和规则，
指定 `--report <dir> --workerCount 1`，核对文件数、入口数、源数、汇数和发现数，
排除时间戳与性能统计差异。
