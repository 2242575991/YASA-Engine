# Extended Go and PHP security RuleConfig packs — batch 12

These two optional single-language packs add **60 distinct rules**: each has
6 return-value sources, 18 sinks and 6 contextual return-value sanitizers.
Only `taint_flow_go_input` and `taint_flow_php_input` are used by the packs;
both exist in the baseline registry. CLI runs also enable the registered
`sanitizer` checker. The packs use the canonical `FunctionCallSanitizer`
group and type, the `SANITIZER.FILTER_BY_FUNCTIONCALL` scenario, and only
local, unique sanitizer IDs. No registry or engine changes are required.

## Complete 60-rule inventory

Argument positions are zero-based. `*` selects all explicit arguments.
Sources taint the return value. Sanitizers tag the return value, never the
original input. Sinks are security review boundaries; a finding alone does
not establish exploitability or a missing application policy.

### GO — 30 rules

| Kind      | Signature (`fsig`)  | Receiver/package (`calleeType`)     | Selected input | Meaning and contextual tags                                                                                     |
| --------- | ------------------- | ----------------------------------- | -------------- | --------------------------------------------------------------------------------------------------------------- |
| Source    | `RequestURI`        | `*fasthttp.RequestCtx`              | return         | fasthttp raw request URI                                                                                        |
| Source    | `PostArgs`          | `*fasthttp.RequestCtx`              | return         | fasthttp POST form arguments                                                                                    |
| Source    | `RequestBodyStream` | `*fasthttp.RequestCtx`              | return         | fasthttp request body reader (streaming enabled)                                                                |
| Source    | `RequestHeader`     | `connect.StreamingHandlerConn`      | return         | Connect RPC inbound headers                                                                                     |
| Source    | `Payload`           | `pulsar.Message`                    | return         | Pulsar message payload                                                                                          |
| Source    | `ReadMessage`       | `*kafka.Reader`                     | return         | Kafka consumed message aggregate                                                                                |
| Sink      | `MustExecContext`   | `*sqlx.DB`                          | 1              | SQL query text; bound values are excluded; accepts `ext12.go.sql-identifier`, `ext12.go.sql-literal`            |
| Sink      | `NamedQueryContext` | `*sqlx.DB`                          | 1              | Named SQL query text; binding map is excluded; accepts `ext12.go.sql-identifier`, `ext12.go.sql-literal`        |
| Sink      | `ReadFile`          | `io/fs`                             | 1              | Name inside a supplied filesystem; confinement is caller policy                                                 |
| Sink      | `EvalSymlinks`      | `path/filepath`                     | 0              | Path resolution audit boundary                                                                                  |
| Sink      | `Chroot`            | `syscall`                           | 0              | Process filesystem root selection                                                                               |
| Sink      | `Access`            | `syscall`                           | 0              | Filesystem access-check path                                                                                    |
| Sink      | `CreateHeader`      | `*zip.Writer`                       | 0              | ZIP entry metadata; extraction policy is separate                                                               |
| Sink      | `WriteHeader`       | `*tar.Writer`                       | 0              | TAR entry metadata; extraction policy is separate                                                               |
| Sink      | `CombinedOutput`    | `*ssh.Session`                      | 0              | Remote shell command; accepts `ext12.go.shell-word`, `ext12.go.shell-argv`                                      |
| Sink      | `Output`            | `*ssh.Session`                      | 0              | Remote shell command; accepts `ext12.go.shell-word`, `ext12.go.shell-argv`                                      |
| Sink      | `Run`               | `*ssh.Session`                      | 0              | Remote shell command; accepts `ext12.go.shell-word`, `ext12.go.shell-argv`                                      |
| Sink      | `ForkExec`          | `syscall`                           | 0, 1           | Executable path and argv; no implicit shell is assumed                                                          |
| Sink      | `ExecuteTemplate`   | `*texttmpl.Template`                | 2              | Unescaped text/template data when used for HTML; accepts `ext12.go.html-policy`, `ext12.go.url-query-component` |
| Sink      | `LoadHTMLFiles`     | `*gin.Engine`                       | \*             | HTML template file selection                                                                                    |
| Sink      | `LoadHTMLGlob`      | `*gin.Engine`                       | 0              | HTML template glob selection                                                                                    |
| Sink      | `LookupHost`        | `net`                               | 0              | DNS name policy boundary; no HTTP request is implied                                                            |
| Sink      | `ResolveIPAddr`     | `net`                               | 1              | IP address or hostname resolution                                                                               |
| Sink      | `ParseFS`           | `text/template`                     | 1              | First template pattern in a supplied filesystem                                                                 |
| Sanitizer | `QuoteIdentifier`   | `github.com/lib/pq`                 | 0; arity 1     | `ext12.go.sql-identifier`: One PostgreSQL identifier, including its quotes                                      |
| Sanitizer | `QuoteLiteral`      | `github.com/lib/pq`                 | 0; arity 1     | `ext12.go.sql-literal`: One PostgreSQL literal, including its quotes                                            |
| Sanitizer | `Join`              | `github.com/kballard/go-shellquote` | 0; arity 1     | `ext12.go.shell-word`: One POSIX sh word after a fixed executable; not command authorization                    |
| Sanitizer | `Sanitize`          | `*bluemonday.Policy`                | 0; arity 1     | `ext12.go.html-policy`: HTML body under an unmodified bluemonday UGC policy                                     |
| Sanitizer | `QuoteCommand`      | `github.com/alessio/shellescape`    | 0; arity 1     | `ext12.go.shell-argv`: POSIX sh argument vector after a fixed executable; not command authorization             |
| Sanitizer | `URLQueryEscaper`   | `text/template`                     | 0; arity 1     | `ext12.go.url-query-component`: One query component in a fixed same-origin URL and quoted HTML attribute        |

### PHP — 30 rules

| Kind      | Signature (`fsig`)         | Receiver/package (`calleeType`)            | Selected input | Meaning and contextual tags                                                                                                                                                                           |
| --------- | -------------------------- | ------------------------------------------ | -------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Source    | `request.getRequestTarget` | —                                          | return         | PSR-7 raw request target                                                                                                                                                                              |
| Source    | `request.getUploadedFiles` | —                                          | return         | PSR-7 upload metadata aggregate                                                                                                                                                                       |
| Source    | `request.getJSON`          | —                                          | return         | CodeIgniter decoded JSON body                                                                                                                                                                         |
| Source    | `request.getRawInput`      | —                                          | return         | CodeIgniter parsed raw input                                                                                                                                                                          |
| Source    | `request.toArray`          | —                                          | return         | Symfony decoded JSON request body                                                                                                                                                                     |
| Source    | `request.getUri`           | —                                          | return         | PSR-7 request URI object                                                                                                                                                                              |
| Sink      | `havingRaw`                | `\Illuminate\Database\Query\Builder`       | 0              | Laravel raw HAVING fragment; bindings are excluded; accepts `ext12.php.pg-identifier`, `ext12.php.sqlite-literal`, `ext12.php.mysqli-literal`, `ext12.php.dbal-identifier`, `ext12.php.base64-text`   |
| Sink      | `orderByRaw`               | `\Illuminate\Database\Query\Builder`       | 0              | Laravel raw ORDER BY fragment; bindings are excluded; accepts `ext12.php.pg-identifier`, `ext12.php.sqlite-literal`, `ext12.php.mysqli-literal`, `ext12.php.dbal-identifier`, `ext12.php.base64-text` |
| Sink      | `selectRaw`                | `\Illuminate\Database\Query\Builder`       | 0              | Laravel raw SELECT fragment; bindings are excluded; accepts `ext12.php.pg-identifier`, `ext12.php.sqlite-literal`, `ext12.php.mysqli-literal`, `ext12.php.dbal-identifier`, `ext12.php.base64-text`   |
| Sink      | `groupByRaw`               | `\Illuminate\Database\Query\Builder`       | 0              | Laravel raw GROUP BY fragment; bindings are excluded; accepts `ext12.php.pg-identifier`, `ext12.php.sqlite-literal`, `ext12.php.mysqli-literal`, `ext12.php.dbal-identifier`, `ext12.php.base64-text` |
| Sink      | `fromRaw`                  | `\Illuminate\Database\Query\Builder`       | 0              | Laravel raw FROM fragment; bindings are excluded; accepts `ext12.php.pg-identifier`, `ext12.php.sqlite-literal`, `ext12.php.mysqli-literal`, `ext12.php.dbal-identifier`, `ext12.php.base64-text`     |
| Sink      | `rawCommand`               | `\Redis`                                   | 0              | Redis command name; ordinary data arguments are excluded                                                                                                                                              |
| Sink      | `compileString`            | `\Illuminate\View\Compilers\BladeCompiler` | 0              | Blade template source                                                                                                                                                                                 |
| Sink      | `renderToString`           | `\Latte\Engine`                            | 0              | Latte template name/path; data parameters are excluded                                                                                                                                                |
| Sink      | `setScript`                | `\Laminas\View\Helper\HeadScript`          | 0              | Inline JavaScript source; JSON tag requires the documented wrapper; accepts `ext12.php.json-js-value`                                                                                                 |
| Sink      | `pfsockopen`               | —                                          | 0              | Persistent socket host/transport selection                                                                                                                                                            |
| Sink      | `stream_socket_server`     | —                                          | 0              | Listening transport/address selection                                                                                                                                                                 |
| Sink      | `dns_get_record`           | —                                          | 0              | DNS name policy boundary                                                                                                                                                                              |
| Sink      | `buildFromDirectory`       | `\PharData`                                | 0              | Source directory copied into an archive                                                                                                                                                               |
| Sink      | `addFromString`            | `\PharData`                                | 0              | Internal archive entry name; content is excluded                                                                                                                                                      |
| Sink      | `xml_parse_into_struct`    | —                                          | 1              | XML parser input; external-entity policy is not inferred                                                                                                                                              |
| Sink      | `importStylesheet`         | `\XSLTProcessor`                           | 0              | Stylesheet input; processor security policy remains caller responsibility                                                                                                                             |
| Sink      | `fileperms`                | —                                          | 0              | File metadata path                                                                                                                                                                                    |
| Sink      | `readlink`                 | —                                          | 0              | Symbolic link inspection path                                                                                                                                                                         |
| Sanitizer | `pg_escape_identifier`     | —                                          | 1; arity 2     | `ext12.php.pg-identifier`: One PostgreSQL identifier on the same connection                                                                                                                           |
| Sanitizer | `escapeString`             | `\SQLite3`                                 | 0; arity 1     | `ext12.php.sqlite-literal`: Content of one fixed single-quoted SQLite literal                                                                                                                         |
| Sanitizer | `escape_string`            | `\mysqli`                                  | 0; arity 1     | `ext12.php.mysqli-literal`: Content of one fixed MySQL string with matching connection charset                                                                                                        |
| Sanitizer | `quoteIdentifier`          | `\Doctrine\DBAL\Connection`                | 0; arity 1     | `ext12.php.dbal-identifier`: One identifier for the same DBAL platform                                                                                                                                |
| Sanitizer | `json_encode`              | —                                          | 0; arity 2     | `ext12.php.json-js-value`: One JSON/JavaScript value with all four HEX flags; never an HTML attribute                                                                                                 |
| Sanitizer | `base64_encode`            | —                                          | 0; arity 1     | `ext12.php.base64-text`: Base64 ASCII content inside fixed SQL quotes; transforms the data                                                                                                            |

## Matching and sanitizer boundaries

PHP return-source matching on this base does not consistently preserve the
receiver metadata needed for typed sources. The six PHP sources therefore
match the explicit `$request` alias, following the base loader's supported
dotted-signature contract. For another alias, adapt a local pack copy.
Go sources and receivers require retained type information and the import
aliases in the inventory (`fasthttp`, `connect`, `pulsar`, `kafka`, `sqlx`,
`texttmpl`, etc.). PHP sink and sanitizer types retain the parser's leading
backslash. The suite checks every rule with the real parser and analyzer.

Sanitizers add **contextual review evidence** to findings. They do not clear
taint or suppress findings on this base. Production and sanitizer-removal
scans have identical finding locations; removing sanitizers removes all
tags. Only IDs explicitly accepted by a sink can appear there. Every
sanitizer has intended-context, unrelated-filesystem-context and
ignored-return tests, with additional SQL/HTML/script cross-context checks.

The matcher checks names, receiver types, arity and selected arguments.
It does not establish constant flag values, policy configuration, SQL
dialect, character encoding or surrounding output syntax. Consequently:

- Go `QuoteIdentifier` and `QuoteLiteral` require PostgreSQL and represent
  exactly one already quoted identifier or literal in fixed surrounding SQL.
  PHP `pg_escape_identifier`, `escapeString`, `escape_string` and
  `quoteIdentifier` require the corresponding PostgreSQL, SQLite, MySQL or
  DBAL platform and connection. Literal content is placed inside fixed
  single quotes; MySQL connection charset and SQL mode must agree.
  Parameter binding remains preferable for SQL values.
- Go `shellquote.Join` and `shellescape.QuoteCommand` quote one word or
  an argument vector after a fixed command using POSIX sh syntax. They do
  not authorize executable selection or neutralize application option semantics.
- Go `Sanitize` requires an unmodified bluemonday UGC policy and an HTML
  body context. Custom policies that permit unsafe elements do not satisfy
  this condition.
- Go `URLQueryEscaper` covers one query component in a fixed same-origin
  URL inside a quoted HTML attribute. It does not validate an arbitrary
  URL, scheme, HTML template or JavaScript program.
- PHP `json_encode` requires all four `JSON_HEX_TAG`, `JSON_HEX_AMP`,
  `JSON_HEX_APOS`, `JSON_HEX_QUOT` flags, successful encoding, and a
  complete JSON value inserted into fixed JavaScript. Arity two alone
  does not prove these flags. One-argument calls deliberately get no tag.
- PHP `base64_encode` transforms data into Base64 ASCII content used
  inside fixed SQL quotes. Decoding it reintroduces the original trust
  problem; it is not an identifier or command sanitizer.

The SQL fragment sinks can accept multiple conditional tag IDs but cannot
infer which SQL dialect or grammar position is used. Likewise,
`ExecuteTemplate` tags depend on the documented HTML wrapper. Tags require
review of the surrounding call and cannot serve as an unconditional safety
decision. Every result retains its source-to-sink trace.

Archive header sinks inspect aggregate metadata, including names and link
targets. They do not isolate each header field or prove unsafe extraction.
DNS resolution, filesystem inspection, listening addresses, XML parsing,
template selection and stylesheet import are policy boundaries. `ForkExec`
selects the executable and argv without assuming an implicit shell.
`ReadFile` selects the name argument; `ParseFS` covers the first pattern.
Application confinement, later varargs, XML entity policy, XSLT security
preferences and target authorization remain separate concerns.

Primary API references:
[fasthttp request APIs](https://pkg.go.dev/github.com/valyala/fasthttp),
[Connect stream headers](https://pkg.go.dev/connectrpc.com/connect#StreamingHandlerConn),
[Pulsar messages](https://pkg.go.dev/github.com/apache/pulsar-client-go/pulsar#Message),
[Kafka reader](https://pkg.go.dev/github.com/segmentio/kafka-go#Reader.ReadMessage),
[sqlx context APIs](https://pkg.go.dev/github.com/jmoiron/sqlx),
[pq quoting](https://pkg.go.dev/github.com/lib/pq),
[shellquote](https://pkg.go.dev/github.com/kballard/go-shellquote),
[shellescape argument vectors](https://pkg.go.dev/github.com/alessio/shellescape#QuoteCommand),
[bluemonday policy](https://pkg.go.dev/github.com/microcosm-cc/bluemonday),
[text/template](https://pkg.go.dev/text/template),
[Laravel raw expressions](https://laravel.com/docs/12.x/queries#raw-methods),
[PHP PostgreSQL identifiers](https://www.php.net/manual/en/function.pg-escape-identifier.php),
[SQLite escaping](https://www.php.net/manual/en/sqlite3.escapestring.php),
[PHP JSON encoding](https://www.php.net/manual/en/function.json-encode.php),
[PharData archive paths](https://www.php.net/manual/en/class.phardata.php).

## Manifest-driven global deduplication

Discovery reads `track3-yasa/pr-deliverables/GIT_MANIFEST.json` at runtime,
visits **all 67 commits**, obtains each commit's added/modified JSON paths
using `git diff-tree --diff-filter=AMR`, and reads each version with
`git -C YASA-Engine show <commit>:<path>`. It also enumerates the tracked
baseline tree and reads **all 554 baseline JSON files**, including config
test fixtures. Object and array pack formats and nested fixture containers
are recognized; intentionally invalid JSON parser fixtures contribute no
RuleConfig. No fixed selection of old batches drives the audit.

The measured universe has **700 JSON file versions, 99 RuleConfig-bearing
file versions and 2,458 unique projections**. Its SHA-256 is
`a5e17a719e1ef49630f6fcf0d32687a466d7e902967781db3d0426ccd33dd456`.
Existing historical overlaps are left untouched. PR70 introduces **zero
historical collisions and zero internal collisions**, tested independently
for `(kind, fsig)`, `(calleeType, fsig)` and `('source', path)`.
Changing language, checker, receiver, arguments, scope or attributes cannot
hide a kind/signature collision. Candidate rules add 105 projections.

The test embeds the full plain-text projection snapshot plus per-reference
counts, commit SHAs, content receipts and inventory checksums for portable
checkouts. It exercises this fallback even in the full workspace. A
present manifest with inaccessible or missing history fails the test;
`YASA_REQUIRE_ALL_REFERENCES=1` also forbids fallback. Appended manifest
commits are discovered dynamically. Existing references must still match
the snapshot's semantic inventory. CRLF conversion does not alter identity
checksums. All 68 reference receipts are preserved in the test logs.

| Reference     | Commit         | JSON files examined | RuleConfig files | Unique projections |
| ------------- | -------------- | ------------------: | ---------------: | -----------------: |
| baseline      | `eb812a9abfc8` |                 554 |               22 |               1041 |
| PR1           | `ed4c09679717` |                   0 |                0 |                  0 |
| PR2           | `4cc097e22e5a` |                   0 |                0 |                  0 |
| PR3           | `4e0e8e978775` |                   4 |                2 |                165 |
| PR4           | `1ca2046aec2d` |                   3 |                1 |                 27 |
| PR5           | `85338611745e` |                   0 |                0 |                  0 |
| PR6           | `126f777c7fc2` |                   3 |                3 |                342 |
| PR7           | `0aa4fdd45c9e` |                   0 |                0 |                  0 |
| PR8           | `69d7a1f4679f` |                   3 |                1 |                 20 |
| PR9           | `57b3f00890ef` |                   3 |                1 |                 37 |
| SUBAGENT-PR10 | `4fd1e6402d12` |                   3 |                1 |                103 |
| PR11          | `0282300ec01e` |                   3 |                1 |                 16 |
| PR12          | `f9e1201dd158` |                   3 |                1 |                 21 |
| PR13          | `6a9696de748f` |                   3 |                1 |                 27 |
| PR14          | `a6b34f0aa96a` |                   3 |                1 |                 33 |
| PR15          | `4623eac52b47` |                   3 |                1 |                 37 |
| PR16          | `ce15ea06242d` |                   3 |                1 |                  4 |
| PR17          | `4d8bf7665b14` |                   0 |                0 |                  0 |
| PR18          | `db9c4cd6d317` |                   0 |                0 |                  0 |
| PR19          | `9832f63f9187` |                   0 |                0 |                  0 |
| PR20          | `a5ae9741a00d` |                   3 |                1 |                 39 |
| PR21          | `3e2d3a73cf7c` |                   3 |                1 |                 27 |
| PR22          | `57bdb25d61de` |                   3 |                1 |                 28 |
| PR23          | `af7b544e933a` |                   3 |                1 |                 30 |
| PR24          | `228169bf5046` |                   3 |                1 |                 17 |
| PR25          | `6ad80f059884` |                   3 |                1 |                 40 |
| PR26          | `dfead2ac0c07` |                   3 |                1 |                 30 |
| PR27          | `431db511f31d` |                   3 |                1 |                 33 |
| PR28          | `61c250483d3a` |                   3 |                1 |                 36 |
| PR29          | `96f1544eb6a2` |                   3 |                3 |                 73 |
| PR30          | `ac10bda278b1` |                   2 |                1 |                  9 |
| PR31          | `6a86252a79a9` |                   2 |                1 |                 14 |
| PR32          | `326b99748604` |                   2 |                1 |                 44 |
| PR33          | `767288bd2e96` |                   2 |                1 |                 13 |
| PR34          | `626b902a3601` |                   2 |                1 |                  9 |
| PR35          | `b1e213051f84` |                   2 |                1 |                 10 |
| PR36          | `cfba1efb5291` |                   4 |                4 |                 79 |
| PR37          | `a1d2ff435f2a` |                   2 |                1 |                 19 |
| PR38          | `8ac36879bd36` |                   2 |                1 |                 33 |
| PR39          | `cbc657a57ba8` |                   2 |                1 |                 42 |
| PR40          | `b1b8e426bf72` |                   2 |                1 |                 21 |
| PR41          | `c6107d28e812` |                   2 |                1 |                 18 |
| PR42          | `54f55a7c2019` |                   2 |                1 |                 13 |
| PR43          | `14802155f700` |                   4 |                4 |                 91 |
| PR44          | `d294c84ab6a4` |                   2 |                1 |                 35 |
| PR45          | `05c2b0aa8db9` |                   2 |                1 |                 17 |
| PR46          | `e4882a79e5c8` |                   0 |                0 |                  0 |
| PR47          | `f87bc04ee61f` |                   0 |                0 |                  0 |
| PR48          | `07976609aab5` |                   2 |                1 |                 30 |
| PR49          | `e2fd9cc0bb56` |                   2 |                1 |                 31 |
| PR50          | `1f1a589b6508` |                   2 |                1 |                 21 |
| PR51          | `369b6d2c11d7` |                   4 |                4 |                 86 |
| PR52          | `805b2f65fce8` |                   2 |                1 |                 34 |
| PR53          | `8d522a11fa38` |                   2 |                0 |                  0 |
| PR54          | `3e32da2e414e` |                   2 |                1 |                  0 |
| PR55          | `66d8ca51fd2f` |                   4 |                4 |                 87 |
| PR56          | `7ea438c41778` |                   2 |                0 |                  0 |
| PR57          | `e1d56db2cbf4` |                   2 |                0 |                  0 |
| PR58          | `7f2b9d349a4a` |                   3 |                1 |                 13 |
| PR59          | `1a34e32914be` |                   2 |                1 |                 26 |
| PR60          | `3b7aaabd2a94` |                   2 |                1 |                  0 |
| PR61          | `c2ea5264d62a` |                   2 |                2 |                 88 |
| PR62          | `2a5b7f671ea6` |                   2 |                2 |                 90 |
| PR63          | `1126f52745f3` |                   2 |                2 |                 60 |
| PR64          | `916f091c02c5` |                   2 |                2 |                100 |
| PR65          | `077ea1c51eac` |                   2 |                2 |                 90 |
| PR66          | `56b2a2a7ea91` |                   2 |                2 |                 60 |
| PR67          | `522606af9144` |                   0 |                0 |                  0 |

PR6 is explicitly present at `126f777c7fc2fc5223d13e0d69c03217214b7d91`
(upstream #254): three changed JSON configs and 342 projections. Baseline
coverage includes 22 RuleConfig files, extending beyond the example folder.

## Reproduce the six real CLI scans

Install dependencies, use native Linux Node and real `uast4go` for Go, and
use Windows Node or Linux Node for `PhpAnalyzer`. The PHP parser is bundled;
the fixture PHP programs are parsed as inert text and never executed.
Choose an existing local project for `PROJECT`. Run the following Bash
commands once per language from the repository root:

```bash
export LANGUAGE=php  # repeat with go
export PROJECT=/absolute/path/to/project
export OUT="$PWD/logs/pr70-manual-$LANGUAGE"
export YASA_UAST4GO=/absolute/path/to/uast4go  # required for Go
node <<'NODE'
const fs = require('fs')
const path = require('path')
const { LANGUAGE: language, OUT: out } = process.env
fs.mkdirSync(out, { recursive: true })
const file = `resource/example-rule-config/rule_config_${language}_extended_ext12.json`
const rules = JSON.parse(fs.readFileSync(file, 'utf8'))
const withoutSources = JSON.parse(JSON.stringify(rules))
withoutSources[0].sources = {}
const withoutSanitizers = JSON.parse(JSON.stringify(rules))
withoutSanitizers[0].sanitizers = { FunctionCallSanitizer: [] }
for (const [variant, value] of Object.entries({ production: rules,
  'without-sources': withoutSources, 'without-sanitizers': withoutSanitizers })) {
  fs.writeFileSync(path.join(out, `${variant}.json`), JSON.stringify(value))
}
fs.writeFileSync(path.join(out, 'cli.json'), JSON.stringify({
  language, analyzer: language === 'go' ? 'GoAnalyzer' : 'PhpAnalyzer',
  checkerIds: [`taint_flow_${language}_input`, 'sanitizer'], checkerPackIds: [],
  loadDefaultRule: false, loadExternalRule: true, logLevel: 'error',
  logDir: path.join(out, 'logs/yasa'), workerCount: 1,
  loadContextEnvironment: false, saveContextEnvironment: false,
  miniSaveContextEnvironment: false
}))
NODE
sdk=()
if [ "$LANGUAGE" = go ]; then sdk=(--uastSDKPath "$YASA_UAST4GO"); fi
for variant in production without-sources without-sanitizers; do
  node --require tsx/cjs src/main.ts     --configFilePath "$OUT/cli.json" --ruleConfigFile "$OUT/$variant.json"     --entrypointMode SELF_COLLECT --report "$OUT/$variant"     --intermediate-dir "$OUT/$variant/intermediate" "${sdk[@]}" "$PROJECT"
done
```

The test generates the full fixture matrix, checks exact per-file sink
lines, sink signatures, attributes, source snippets, trace locations and
contextual tags in the emitted SARIF 2.1.0 envelope, and verifies completed
scan summaries and entrypoint counts. A zero-finding variant may omit
`report.sarif`; the completed diagnostics summary must then say zero.

Run Mocha programmatically, avoiding platform-dependent Mocha CLI loading:

```bash
# On Linux/WSL: full suite, or set YASA_EXT12_GREP to the Go-only expression.
export YASA_EXT12_GREP='batch 12 go real analyzer'
export YASA_REQUIRE_ALL_REFERENCES=1  # full multi-worktree workspace only
node --require tsx/cjs <<'NODE'
const Mocha = require('mocha')
const mocha = new Mocha({ reporter: 'spec', timeout: 780000,
  grep: new RegExp(process.env.YASA_EXT12_GREP || '.*') })
mocha.addFile('test/rules-basic-handler/test-extended-go-php-ruleconfigs-batch12.ts')
mocha.loadFiles()
mocha.run(failures => { process.exitCode = failures ? 1 : 0 })
NODE
```

For the measured Windows portion use the same JavaScript in a PowerShell
single-quoted here-string, pipe it to `node --require tsx/cjs`, and set
`$env:YASA_EXT12_GREP = 'batch 12 (?!go real analyzer)'`. Together these
expressions execute every test once with zero pending tests. For a copied
WSL runtime set `YASA_PR70_MANIFEST`, `YASA_PR70_REPOSITORY` and
`YASA_BASELINE_ROOT` to the original live paths. Missing parsers, dropped
entrypoints, invalid configs or scan failures fail the suite.

## Measured validation
