# Extended Go and PHP security RuleConfigs, batch 6

This opt-in batch adds **60 rules** in two independent packs: **30 Go** and
**30 PHP**, each containing **6 return-value sources, 18 call sinks and
6 contextual return-value sanitizers**. Load a pack with `--ruleConfigFile`.
Each pack uses exactly one language checker (`taint_flow_go_input` or
`taint_flow_php_input`); enable the existing `sanitizer` checker to record
mitigation evidence. No engine, manifest, default pack or shared configuration
changes are required.

The regression suite runs the real YASA CLI and real parsers against inert
source files. It never executes those programs, opens their paths, connects
to their URLs, sends mail, or runs their command strings.

## Complete 60-rule inventory

Argument positions are zero-based explicit arguments, excluding the receiver.
`*` selects all explicit arguments, including variadic template filenames.
Sources cover the return value and use `scopeFile: all` / `scopeFunc: all`.
Every sanitizer uses `FunctionCallSanitizer` and
`SANITIZER.FILTER_BY_FUNCTIONCALL`: only the returned value receives a tag.

### Go: 30 rules

File: `resource/example-rule-config/rule_config_go_extended_ext6.json`.

| Kind      | Exact `fsig`                        | `calleeType`    | Selection      | Security role or restricted context                                                                                   |
| --------- | ----------------------------------- | --------------- | -------------- | --------------------------------------------------------------------------------------------------------------------- |
| Source    | `os.LookupEnv`                      | —               | return         | Environment value and presence lookup                                                                                 |
| Source    | `os.Environ`                        | —               | return         | Environment entries                                                                                                   |
| Source    | `BasicAuth`                         | `*http.Request` | return         | HTTP Basic authentication fields                                                                                      |
| Source    | `CookiesNamed`                      | `*http.Request` | return         | Named HTTP cookie values (Go 1.23+)                                                                                   |
| Source    | `ctx.QueryInt`                      | —               | return         | Fiber v2 integer query input                                                                                          |
| Source    | `metadata.ValueFromIncomingContext` | —               | return         | gRPC incoming metadata values                                                                                         |
| Sink      | `ReadDir`                           | `os`            | `0`            | `GoPathTraversal`                                                                                                     |
| Sink      | `Stat`                              | `os`            | `0`            | `GoPathTraversal`                                                                                                     |
| Sink      | `CreateTemp`                        | `os`            | `0`            | `GoPathTraversal`                                                                                                     |
| Sink      | `MkdirTemp`                         | `os`            | `0`            | `GoPathTraversal`                                                                                                     |
| Sink      | `Chtimes`                           | `os`            | `0`            | `GoPathTraversal`                                                                                                     |
| Sink      | `Unlink`                            | `syscall`       | `0`            | `GoPathTraversal`                                                                                                     |
| Sink      | `Rmdir`                             | `syscall`       | `0`            | `GoPathTraversal`                                                                                                     |
| Sink      | `Mknod`                             | `syscall`       | `0`            | `GoPathTraversal`                                                                                                     |
| Sink      | `Mkfifo`                            | `syscall`       | `0`            | `GoPathTraversal`                                                                                                     |
| Sink      | `DialTimeout`                       | `net`           | `1`            | `GoSSRF`                                                                                                              |
| Sink      | `ListenPacket`                      | `net`           | `1`            | `GoNetworkBinding`                                                                                                    |
| Sink      | `PostForm`                          | `net/http`      | `0`            | `GoURLComposition`; tags: `ext6.go.query-component`, `ext6.go.path-component`                                         |
| Sink      | `ServeFileFS`                       | `net/http`      | `3`            | `GoPathTraversal`                                                                                                     |
| Sink      | `ParseFiles`                        | `text/template` | `*`            | `GoTemplatePath`                                                                                                      |
| Sink      | `ParseGlob`                         | `text/template` | `0`            | `GoTemplatePath`                                                                                                      |
| Sink      | `SelectContext`                     | `*sqlx.DB`      | `2`            | `GoSqlInjection`; tags: `ext6.go.integer-decimal`, `ext6.go.int64-decimal`                                            |
| Sink      | `GetContext`                        | `*sqlx.DB`      | `2`            | `GoSqlInjection`; tags: `ext6.go.integer-decimal`, `ext6.go.int64-decimal`                                            |
| Sink      | `RunString`                         | `*goja.Runtime` | `0`            | `GoJavaScriptString`; tags: `ext6.go.js-string`, `ext6.go.js-variadic-string`                                         |
| Sanitizer | `QueryEscape`                       | `net/url`       | `0`; arity `1` | `ext6.go.query-component`: One query value within a fixed-origin URL; does not validate a complete URL or destination |
| Sanitizer | `PathEscape`                        | `net/url`       | `0`; arity `1` | `ext6.go.path-component`: One segment within a fixed-origin URL; does not constrain filesystem paths or destinations  |
| Sanitizer | `JSEscapeString`                    | `text/template` | `0`; arity `1` | `ext6.go.js-string`: Content of a fixed single-quoted JavaScript string, outside HTML                                 |
| Sanitizer | `JSEscaper`                         | `text/template` | `0`; arity `1` | `ext6.go.js-variadic-string`: Single input rendered inside a fixed single-quoted JavaScript string                    |
| Sanitizer | `Itoa`                              | `strconv`       | `0`; arity `1` | `ext6.go.integer-decimal`: Complete decimal integer SQL literal; parameterized queries remain preferred               |
| Sanitizer | `FormatInt`                         | `strconv`       | `0`; arity `2` | `ext6.go.int64-decimal`: Complete signed integer SQL literal; fixture fixes the radix to 10                           |

### PHP: 30 rules

File: `resource/example-rule-config/rule_config_php_extended_ext6.json`.

| Kind      | Exact `fsig`             | `calleeType`                         | Selection      | Security role or restricted context                                                                                                 |
| --------- | ------------------------ | ------------------------------------ | -------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| Source    | `apache_request_headers` | —                                    | return         | Apache request headers                                                                                                              |
| Source    | `getallheaders`          | —                                    | return         | SAPI request headers                                                                                                                |
| Source    | `request.getClientIp`    | —                                    | return         | Symfony request client address                                                                                                      |
| Source    | `request.decodedPath`    | —                                    | return         | Laravel decoded request path                                                                                                        |
| Source    | `request.getHeaderLine`  | —                                    | return         | PSR-7 message header line                                                                                                           |
| Source    | `wp_get_raw_referer`     | —                                    | return         | WordPress raw request referer                                                                                                       |
| Sink      | `db2_exec`               | —                                    | `1`            | `PhpSqlInjection`; tags: `ext6.php.integer-literal`                                                                                 |
| Sink      | `odbc_exec`              | —                                    | `1`            | `PhpSqlInjection`; tags: `ext6.php.integer-literal`                                                                                 |
| Sink      | `mysqli_execute_query`   | —                                    | `1`            | `PhpSqlInjection`; tags: `ext6.php.integer-literal`                                                                                 |
| Sink      | `querySingle`            | `\SQLite3`                           | `0`            | `PhpSqlInjection`; tags: `ext6.php.integer-literal`                                                                                 |
| Sink      | `ldap_add`               | —                                    | `1`            | `PhpLDAPDistinguishedName`; tags: `ext6.php.ldap-default-escape`                                                                    |
| Sink      | `xml_parse`              | —                                    | `1`            | `PhpXMLMarkup`; tags: `ext6.php.xml-text`                                                                                           |
| Sink      | `wp_add_inline_script`   | —                                    | `1`            | `PhpJavaScriptString`; tags: `ext6.php.js-string`                                                                                   |
| Sink      | `wp_die`                 | —                                    | `0`            | `PhpHTMLBody`; tags: `ext6.php.post-html`, `ext6.php.data-html`                                                                     |
| Sink      | `mail`                   | —                                    | `4`            | `PhpMailCommandOptions`                                                                                                             |
| Sink      | `fromShellCommandline`   | `\Symfony\Component\Process\Process` | `0`            | `PhpCommandInjection`                                                                                                               |
| Sink      | `file`                   | —                                    | `0`            | `PhpPathTraversal`                                                                                                                  |
| Sink      | `scandir`                | —                                    | `0`            | `PhpPathTraversal`                                                                                                                  |
| Sink      | `opendir`                | —                                    | `0`            | `PhpPathTraversal`                                                                                                                  |
| Sink      | `glob`                   | —                                    | `0`            | `PhpPathTraversal`                                                                                                                  |
| Sink      | `symlink`                | —                                    | `0, 1`         | `PhpPathTraversal`                                                                                                                  |
| Sink      | `chroot`                 | —                                    | `0`            | `PhpPathTraversal`                                                                                                                  |
| Sink      | `wp_redirect`            | —                                    | `0`            | `PhpOpenRedirect`                                                                                                                   |
| Sink      | `wp_remote_post`         | —                                    | `0`            | `PhpSSRF`                                                                                                                           |
| Sanitizer | `absint`                 | —                                    | `0`; arity `1` | `ext6.php.integer-literal`: Complete nonnegative decimal SQL integer literal, never an identifier or SQL fragment                   |
| Sanitizer | `ldap_escape`            | —                                    | `0`; arity `1` | `ext6.php.ldap-default-escape`: LDAP DN value, single-argument default escapes every character; flag-specific variants are excluded |
| Sanitizer | `esc_xml`                | —                                    | `0`; arity `1` | `ext6.php.xml-text`: XML element text, not a document name or a parser/entity policy                                                |
| Sanitizer | `esc_js`                 | —                                    | `0`; arity `1` | `ext6.php.js-string`: Content of a fixed single-quoted inline JavaScript string                                                     |
| Sanitizer | `wp_kses_post`           | —                                    | `0`; arity `1` | `ext6.php.post-html`: HTML body fragment under the standard WordPress post allowlist                                                |
| Sanitizer | `wp_kses_data`           | —                                    | `0`; arity `1` | `ext6.php.data-html`: HTML body fragment under the standard WordPress data allowlist                                                |

## Context and matching limits

Tags are **review evidence**, not global taint deletion or automatic finding
suppression. The same source-to-sink finding remains in production and after
sanitizer removal; the latter must have no mitigation tags. Only sinks that
explicitly list a sanitizer ID can report that tag. Wrong-context and
ignored-return cases must report untagged flows.

URL encoding tags concern a single component within a fixed-origin URL.
They do not establish a trusted host, prevent redirects, constrain DNS, or
authorize network access. JavaScript tags require fixed single-quoted string
wrappers; they do not make arbitrary programs safe. Numeric tags apply only
to complete integer SQL literals; use bound parameters for application SQL.
`FormatInt` fixtures fix the radix to 10. Its rule checks arity and selected
input, not the radix constant or surrounding SQL grammar.

The single-argument `ldap_escape` rule deliberately excludes calls with an
ignore set or explicit flags. Its default escapes every character, supporting
the DN-value context in the fixture. XML text escaping does not establish a
safe entity or parser policy. WordPress KSES tags assume the standard
allowlists and trusted hooks, and concern HTML body fragments rather than
JavaScript, URLs or attributes. These boundaries follow the
[Go URL encoder documentation](https://pkg.go.dev/net/url#PathEscape),
[Go template escapers](https://pkg.go.dev/text/template#JSEscapeString),
[PHP LDAP escape flags](https://www.php.net/manual/en/function.ldap-escape.php),
[WordPress JavaScript escaping](https://developer.wordpress.org/reference/functions/esc_js/),
[post HTML filtering](https://developer.wordpress.org/reference/functions/wp_kses_post/) and
[data HTML filtering](https://developer.wordpress.org/reference/functions/wp_kses_data/).

Typed Go receiver rules require the analyzer to retain the declared receiver
type. The fixtures declare external receivers locally so nil arguments do
not erase that metadata during interprocedural interpretation. PHP typed
rules use the parser’s leading-backslash class names (`\SQLite3` and
`\Symfony\Component\Process\Process`). Dotted source signatures such as
`ctx.QueryInt` and `request.getHeaderLine` match those receiver spellings;
projects with other aliases should adapt a local copy of the example pack.
This batch does not change receiver/alias inference.

`CookiesNamed` requires Go 1.23 or newer; see the
[HTTP request API](https://pkg.go.dev/net/http#Request.CookiesNamed).
Other modeled APIs include
[Fiber v2 QueryInt](https://pkg.go.dev/github.com/gofiber/fiber/v2#Ctx.QueryInt),
[gRPC metadata](https://pkg.go.dev/google.golang.org/grpc/metadata#ValueFromIncomingContext),
[sqlx context queries](https://pkg.go.dev/github.com/jmoiron/sqlx#DB.SelectContext),
[goja programs](https://pkg.go.dev/github.com/dop251/goja#Runtime.RunString) and
[Symfony shell commands](https://symfony.com/doc/current/components/process.html#using-features-from-the-os-shell).
Filesystem, URL, XML and template findings mark audit boundaries; a tainted
argument alone is not proof of exploitability or an unsafe parser setting.

## Seven-reference deduplication audit

Every existing `resource/example-rule-config/*.json` file was read in all
seven references, including every language and each reference’s baseline
files. PR4 is read from `git show 1ca2046:<path>`. Historical duplicates
remain untouched. PR61 has **zero** collisions against their union and
**zero** internal collisions for all three independent projections:

- `(kind, fsig)`, regardless of checker, language, receiver, attribute, scope or arguments;
- `(calleeType, fsig)`, including comparisons across rule kinds;
- `(source, path)` for every source path in the historical inventory.

The TypeScript suite embeds the complete baseline inventory plus each
reference’s additions. It verifies each reconstructed count and SHA-256,
and the union count/hash, even in standalone or shallow checkouts. Available
live references always supplement that portable snapshot; changed or added
rules cannot bypass collision checking. `YASA_REQUIRE_ALL_REFERENCES=1`
requires all seven to be live. The current checkout is audited as well.

| Reference | Live source             | JSON files | Unique projections | Projection SHA-256                                                 |
| --------- | ----------------------- | ---------: | -----------------: | ------------------------------------------------------------------ |
| baseline  | `worktrees/baseline`    |         11 |               1031 | `ac9bf1a61aa73bd2f91faf3fcb4b2e2df922637b80f568b49fe56387ae56f675` |
| PR4       | `git object 1ca2046`    |         12 |               1044 | `a9ec5c04b990de1c398da62a2e07a5899eafc8f42e7f4fa5366dee5dad2630da` |
| PR29      | `worktrees-wave12/pr29` |         14 |               1069 | `4b23a54dc40eac59b7808832a6f022d7d11f8e7501c95bcb7b042158fdefb487` |
| PR36      | `worktrees-wave14/pr36` |         15 |               1110 | `29f06b0437e72e2efd9c08f6250f40c859cd0d5a50cce7b08dda0dffbbdf1ffe` |
| PR43      | `worktrees-wave16/pr43` |         15 |               1122 | `1fe0bac116d237ba93408bc2944969c8faa72d99d96861857c980ac9101e33a7` |
| PR51      | `worktrees-wave18/pr51` |         15 |               1117 | `7aa335aca689bad97d8d640e66d72c1054ffb9ca81f45e616cc84c6a9c8fc7b4` |
| PR55      | `worktrees-wave19/pr55` |         15 |               1118 | `5885e6e4cbd385262e42411b35433ae163478940a8a2e08b42b055ec82e5a489` |

**97 JSON files** contain **1,421 distinct historical projections** across
their union. Union SHA-256:
`cc9bf7a3107c6fafa99c118b8e123edeec7336f42236560fb909113da7245db3`.

PR61 contributes **88 new projections**. Batch SHA-256: `c2668b6443ce2890b0e76649aa0000633c9802a56c37df79543c051f72e101d0`.

Projection hashes use sorted unique identity strings joined with a newline,
with no trailing newline. Identity strings are `kind:fsig`,
`callee:calleeType:fsig` and `source:path`. Each live audit also records a
content hash over sorted `basename:SHA256(raw UTF-8 file text)` lines:

| Reference | Content SHA-256                                                    |
| --------- | ------------------------------------------------------------------ |
| baseline  | `13bdde74de31bdff25bd022557510c25b960db13f4ba7b898da765045f4a289a` |
| PR4       | `46ec96356077d7790c6c68f5865752025c4ff17fe184cf3efdfa47fe386a188a` |
| PR29      | `01e4e262858b7b52d13347f848c51433786bb80e632ae716bd9d6c7f046d7729` |
| PR36      | `6a97d493551c98c000921425b13debd4239068b3bdc5773009c947eb18447d66` |
| PR43      | `d3b2f8ab297197992d6026d54d1163ff87dad87e3b47cc790e7ce2ba91f564b3` |
| PR51      | `a8038985655d1f20a02c6c75f361b7ad20cd1a68d5a2c7de390dc514d4b58bbe` |
| PR55      | `92f5ad7a78574abf0cae7710f798328e2b18411aadd5910d4a43d8aad20ee5fd` |

Live root overrides are `YASA_BASELINE_ROOT`, `YASA_PR29_ROOT`,
`YASA_PR36_ROOT`, `YASA_PR43_ROOT`, `YASA_PR51_ROOT`, `YASA_PR55_ROOT` and
`YASA_PR4_ROOT` (the last optionally replaces the git-object read). Missing
explicit overrides are errors. Default sibling discovery uses the paths
above relative to the worktree’s grandparent.

## Exact CLI commands

Run from the repository root with its dependencies installed. Set `PROJECT`
to an existing project and `SDK` to the real Linux `uast4go` executable or
SDK directory. Run Go under Linux/WSL with native Linux Node and esbuild.
PHP uses the production `PhpAnalyzer` / `@ant-yasa/uast-parser-php` pipeline.

Create isolated CLI configurations:

```bash
node <<'NODE'
const fs = require('fs');
fs.mkdirSync('logs/ext6-cli', { recursive: true });
for (const [language, analyzer] of [['go', 'GoAnalyzer'], ['php', 'PhpAnalyzer']]) {
  fs.writeFileSync(`logs/ext6-cli/${language}.json`, JSON.stringify({
    language, analyzer, checkerIds: [`taint_flow_${language}_input`, 'sanitizer'],
    checkerPackIds: [], loadDefaultRule: false, loadExternalRule: true,
    loadContextEnvironment: false, saveContextEnvironment: false,
    miniSaveContextEnvironment: false, workerCount: 1, logLevel: 'error',
    logDir: `logs/ext6-cli/${language}-logs/yasa`,
  }));
}
NODE
node --require tsx/cjs src/main.ts --configFilePath logs/ext6-cli/go.json --ruleConfigFile resource/example-rule-config/rule_config_go_extended_ext6.json --entrypointMode SELF_COLLECT --uastSDKPath "$SDK" --report logs/ext6-cli/go-report "$PROJECT"
node --require tsx/cjs src/main.ts --configFilePath logs/ext6-cli/php.json --ruleConfigFile resource/example-rule-config/rule_config_php_extended_ext6.json --entrypointMode SELF_COLLECT --report logs/ext6-cli/php-report "$PROJECT"
```

Production entrypoint discovery is project-dependent. This base registers
Go `main` twice, independently through the main and callgraph collectors;
the tests require exactly two entries and two findings per positive Go
fixture. PHP `ONLY_CUSTOM` cannot resolve service methods through the empty
package table on this base. The tests use real SOA service discovery with
one unused parameter per method and fresh local request objects. The
sources-removed scan proves automatic parameter/default-source taint does
not account for any finding. No custom engine patches or parser stubs run.

## Regression commands and measured results

```bash
npx tsc --noEmit
npx tsc -p tsconfig.change-impact.json --noEmit
npx mocha --require tsx/cjs test/rules-basic-handler/test-extended-go-php-ruleconfigs-batch6.ts
npx prettier --check resource/example-rule-config/rule_config_go_extended_ext6.json resource/example-rule-config/rule_config_php_extended_ext6.json test/rules-basic-handler/test-extended-go-php-ruleconfigs-batch6.ts docs/guide/extended-go-php-ruleconfigs-batch6.md
git diff --check
```

Set `YASA_UAST4GO` or `YASA_UAST_SDK_PATH` before running the Go tests.
Missing parsers, parse errors, incomplete scans and missing entrypoints are
hard failures. `YASA_REQUIRE_ALL_REFERENCES=1` was enabled on both operating
systems during validation.

The equivalent programmatic Mocha command used for split measurements is:

```bash
node --require tsx/cjs -e 'const M=require("mocha");const m=new M({reporter:"json",timeout:780000,grep:new RegExp(process.env.YASA_EXT6_GREP||".*")});m.addFile("test/rules-basic-handler/test-extended-go-php-ruleconfigs-batch6.ts");m.loadFiles();m.run(n=>{process.exitCode=n?1:0})'
```

Set `YASA_EXT6_GREP` to `batch 6 (?!go real analyzer)` on Windows and
`batch 6 go real analyzer` under WSL. PowerShell can use `npx.cmd` when its
execution policy blocks `npx.ps1`; the quoted Node one-liner above uses Bash
quoting. WSL validation used an isolated tmpfs runtime located inside
`logs/pr61-validation-artifacts`, with dependencies and Linux executables
reused from an existing local runtime. SHA-256 checks confirmed all **340**
copied engine, resource, test and runner inputs matched PR61. Both systems
read all seven historical references live. A temporary Windows
`node_modules` junction was used for validation and removed before commit;
`report/` is absent. Retained logs, CLI commands, fixture projects, summaries
and SARIF reports are under the gitignored validation artifact directory.

On **2026-12-28**, Windows Node **26.13.1** and WSL Node **22.14.0** measured:

| Runtime                                                    | Passing Mocha tests | Failures | Pending | Elapsed seconds |
| ---------------------------------------------------------- | ------------------: | -------: | ------: | --------------: |
| Windows: schema, seven-reference audit, loader and PHP CLI |                 252 |        0 |       0 |          25.130 |
| WSL: Go CLI with real uast4go                              |                  66 |        0 |       0 |          33.286 |

| Language | Fixture cases | Entrypoints per scan | Production findings | Sources removed | Sanitizers removed | Clean controls |
| -------- | ------------: | -------------------: | ------------------: | --------------: | -----------------: | -------------: |
| go       |            65 |                    2 |                  86 |               0 |                 86 |             22 |
| php      |            66 |                   66 |                  44 |               0 |                 44 |             22 |

All **318 tests pass**, with **zero failures or skips**, across **six real
CLI scans**. Finding-bearing scans require a report labeled SARIF **2.1.0**,
exact per-file result counts, exact engine `sinkInfo` rules and attributes,
positive locations, real source/sink trace snippets and exact contextual
`matchedSanitizerTags` IDs, scenarios and source locations. These are the
existing writer’s engine-specific report fields. A zero-finding scan may
omit `report.sarif`; its completed diagnostics summary must still report 0.

Each of the 60 rules is schema-checked, collision-checked and loaded through
the production loader. Every source and sink has a positive flow. Every
sanitizer has intended-context, wrong-context and ignored-return controls.
All **44 clean controls** remain finding-free with and without sanitizers.
They cover every constant sink, reassigned constants, SQL bound parameters,
HTTP form bodies, temporary-file patterns, mail bodies and request bodies.
Additional positive cases verify variadic template filenames and symlink
destinations. An explicit LDAP filter flag must not acquire a DN tag.
These are finite regression measurements, not a field false-positive rate.

Both required TypeScript configurations, a separate strict typecheck of the
new test file, Prettier on all four additions, and whitespace checks passed.
