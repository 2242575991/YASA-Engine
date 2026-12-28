# Extended Go and PHP RuleConfig packs — batch 9

PR64 adds exactly **60 rules** in two independent opt-in language packs:
**6 return-value sources, 18 sinks and 6 contextual return-value sanitizers
per language**. The patch adds four files and changes no existing files,
checker implementations, default configuration or manifests.

Load `resource/example-rule-config/rule_config_go_extended_ext9.json`
with `taint_flow_go_input`, or
`resource/example-rule-config/rule_config_php_extended_ext9.json`
with `taint_flow_php_input`. Enable the existing `sanitizer`
checker for contextual review tags. Every source has `scopeFile: "all"`
and `scopeFunc: "all"`. Argument positions are zero-based and exclude
the receiver.

## Complete 60-rule inventory

### Go — 30 rules

| Kind      | Signature (fsig)      | Receiver / package (calleeType) | Selected input | Purpose or contextual tag                                                                                                    |
| --------- | --------------------- | ------------------------------- | -------------- | ---------------------------------------------------------------------------------------------------------------------------- |
| Source    | `chi.URLParamFromCtx` | —                               | return value   | Chi route parameter from request context                                                                                     |
| Source    | `ctx.QueryBool`       | —                               | return value   | Fiber v2 boolean query input                                                                                                 |
| Source    | `ctx.ParamsInt`       | —                               | return value   | Fiber v2 integer route parameter                                                                                             |
| Source    | `ctx.Hostname`        | —                               | return value   | Fiber v2 request host; proxy trust remains application policy                                                                |
| Source    | `EscapedPath`         | `*url.URL`                      | return value   | Escaped HTTP URL path; escaping does not establish path authorization                                                        |
| Source    | `peer.FromContext`    | —                               | return value   | gRPC peer transport address                                                                                                  |
| Sink      | `OpenRoot`            | `os`                            | 0              | `GoFilesystemRoot`                                                                                                           |
| Sink      | `OpenInRoot`          | `os`                            | 0              | `GoFilesystemRoot`                                                                                                           |
| Sink      | `Walk`                | `path/filepath`                 | 0              | `GoPathTraversal`                                                                                                            |
| Sink      | `WalkDir`             | `path/filepath`                 | 0              | `GoPathTraversal`                                                                                                            |
| Sink      | `Glob`                | `path/filepath`                 | 0              | `GoPathTraversal`                                                                                                            |
| Sink      | `NamedExecContext`    | `*sqlx.DB`                      | 1              | `GoSqlInjection`; accepts `ext9.go.unsigned-decimal`, `ext9.go.boolean-literal`, `ext9.go.hex-text`, `ext9.go.float-text`    |
| Sink      | `QueryxContext`       | `*sqlx.DB`                      | 1              | `GoSqlInjection`; accepts `ext9.go.unsigned-decimal`, `ext9.go.boolean-literal`, `ext9.go.hex-text`, `ext9.go.float-text`    |
| Sink      | `QueryRowxContext`    | `*sqlx.DB`                      | 1              | `GoSqlInjection`; accepts `ext9.go.unsigned-decimal`, `ext9.go.boolean-literal`, `ext9.go.hex-text`, `ext9.go.float-text`    |
| Sink      | `SearchWithPaging`    | `*ldap.Conn`                    | 0              | `GoLDAPFilter`; accepts `ext9.go.ldap-filter`                                                                                |
| Sink      | `NewAddRequest`       | `github.com/go-ldap/ldap/v3`    | 0              | `GoLDAPDistinguishedName`; accepts `ext9.go.ldap-dn`                                                                         |
| Sink      | `NewModifyRequest`    | `github.com/go-ldap/ldap/v3`    | 0              | `GoLDAPDistinguishedName`; accepts `ext9.go.ldap-dn`                                                                         |
| Sink      | `RunScript`           | `*goja.Runtime`                 | 1              | `GoJavaScriptValue`                                                                                                          |
| Sink      | `SendFile`            | `*fiber.Ctx`                    | 0              | `GoPathTraversal`                                                                                                            |
| Sink      | `FileFS`              | `echo.Context`                  | 0              | `GoPathTraversal`                                                                                                            |
| Sink      | `OpenReader`          | `archive/zip`                   | 0              | `GoArchivePath`                                                                                                              |
| Sink      | `ResolveTCPAddr`      | `net`                           | 1              | `GoNetworkAddress`                                                                                                           |
| Sink      | `ResolveUDPAddr`      | `net`                           | 1              | `GoNetworkAddress`                                                                                                           |
| Sink      | `NewFileTransport`    | `net/http`                      | 0              | `GoFilesystemRoot`                                                                                                           |
| Sanitizer | `FormatUint`          | `strconv`                       | 0; arity 2     | `ext9.go.unsigned-decimal`: Complete unsigned decimal SQL literal; radix is fixed to 10 in the fixture                       |
| Sanitizer | `FormatBool`          | `strconv`                       | 0; arity 1     | `ext9.go.boolean-literal`: Complete SQL boolean literal for a dialect accepting true and false                               |
| Sanitizer | `EncodeToString`      | `encoding/hex`                  | 0; arity 1     | `ext9.go.hex-text`: Hexadecimal ASCII content within a fixed single-quoted SQL string; transforms the represented data       |
| Sanitizer | `EscapeFilter`        | `github.com/go-ldap/ldap/v3`    | 0; arity 1     | `ext9.go.ldap-filter`: One RFC4515 LDAP assertion value; never a whole filter                                                |
| Sanitizer | `EscapeDN`            | `github.com/go-ldap/ldap/v3`    | 0; arity 1     | `ext9.go.ldap-dn`: One RFC4514 LDAP distinguished-name attribute value; never a whole DN                                     |
| Sanitizer | `FormatFloat`         | `strconv`                       | 0; arity 4     | `ext9.go.float-text`: Formatted floating-point ASCII content in a fixed single-quoted SQL string; not an unquoted SQL number |

### PHP — 30 rules

| Kind      | Signature (fsig)          | Receiver / package (calleeType)        | Selected input | Purpose or contextual tag                                                                                                   |
| --------- | ------------------------- | -------------------------------------- | -------------- | --------------------------------------------------------------------------------------------------------------------------- |
| Source    | `request.getQueryParams`  | —                                      | return value   | PSR-7 / Slim query parameter                                                                                                |
| Source    | `request.getCookieParams` | —                                      | return value   | PSR-7 / Laminas Diactoros cookie parameter                                                                                  |
| Source    | `request.getServerParams` | —                                      | return value   | PSR-7 request-derived server header                                                                                         |
| Source    | `request.getRawBody`      | —                                      | return value   | Yii2 raw request body                                                                                                       |
| Source    | `request.getJsonVar`      | —                                      | return value   | CodeIgniter 4 JSON request field                                                                                            |
| Source    | `request.getAttribute`    | —                                      | return value   | PSR-7 route or middleware request attribute                                                                                 |
| Sink      | `fetchAllAssociative`     | `\Doctrine\DBAL\Connection`            | 0              | `PhpSqlInjection`; accepts `ext9.php.hex-bytes`, `ext9.php.hex-integer`                                                     |
| Sink      | `fetchOne`                | `\Doctrine\DBAL\Connection`            | 0              | `PhpSqlInjection`; accepts `ext9.php.hex-bytes`, `ext9.php.hex-integer`                                                     |
| Sink      | `fetchFirstColumn`        | `\Doctrine\DBAL\Connection`            | 0              | `PhpSqlInjection`; accepts `ext9.php.hex-bytes`, `ext9.php.hex-integer`                                                     |
| Sink      | `setSql`                  | `\yii\db\Command`                      | 0              | `PhpSqlInjection`; accepts `ext9.php.hex-bytes`, `ext9.php.hex-integer`                                                     |
| Sink      | `simpleQuery`             | `\CodeIgniter\Database\BaseConnection` | 0              | `PhpSqlInjection`; accepts `ext9.php.hex-bytes`, `ext9.php.hex-integer`                                                     |
| Sink      | `createQuery`             | `\Doctrine\ORM\EntityManager`          | 0              | `PhpDQLInjection`                                                                                                           |
| Sink      | `appendScript`            | `\Laminas\View\Helper\InlineScript`    | 0              | `PhpJavaScriptString`; accepts `ext9.php.js-string`                                                                         |
| Sink      | `create`                  | `\Drupal\Core\Render\Markup`           | 0              | `PhpHTMLBody`; accepts `ext9.php.cake-html`, `ext9.php.ci-html`                                                             |
| Sink      | `appendBody`              | `\Magento\Framework\App\Response\Http` | 0              | `PhpHTMLAttribute`; accepts `ext9.php.html-attribute`                                                                       |
| Sink      | `touch`                   | —                                      | 0              | `PhpPathTraversal`                                                                                                          |
| Sink      | `lstat`                   | —                                      | 0              | `PhpPathTraversal`                                                                                                          |
| Sink      | `socket_connect`          | —                                      | 1              | `PhpSSRF`                                                                                                                   |
| Sink      | `socket_bind`             | —                                      | 1              | `PhpNetworkBinding`                                                                                                         |
| Sink      | `stream_socket_client`    | —                                      | 0              | `PhpSSRF`                                                                                                                   |
| Sink      | `addFile`                 | `\ZipArchive`                          | 0              | `PhpArchivePath`                                                                                                            |
| Sink      | `extractTo`               | `\ZipArchive`                          | 0              | `PhpArchiveDestination`                                                                                                     |
| Sink      | `loadHTML`                | `\DOMDocument`                         | 0              | `PhpHTMLMarkup`                                                                                                             |
| Sink      | `loadHTMLFile`            | `\DOMDocument`                         | 0              | `PhpPathTraversal`                                                                                                          |
| Sanitizer | `h`                       | —                                      | 0; arity 1     | `ext9.php.cake-html`: CakePHP default HTML text escaping, matching the response encoding                                    |
| Sanitizer | `esc`                     | —                                      | 0; arity 1     | `ext9.php.ci-html`: CodeIgniter 4 default html context; explicit other contexts are excluded                                |
| Sanitizer | `escapeHtmlAttr`          | `\Laminas\Escaper\Escaper`             | 0; arity 1     | `ext9.php.html-attribute`: One fixed ordinary HTML attribute value; does not validate URL or event-handler semantics        |
| Sanitizer | `escapeJs`                | `\Laminas\Escaper\Escaper`             | 0; arity 1     | `ext9.php.js-string`: Content of a fixed single-quoted JavaScript string in an HTML script element                          |
| Sanitizer | `bin2hex`                 | —                                      | 0; arity 1     | `ext9.php.hex-bytes`: Hexadecimal ASCII bytes within a fixed single-quoted SQL string; data is transformed                  |
| Sanitizer | `dechex`                  | —                                      | 0; arity 1     | `ext9.php.hex-integer`: Unsigned hexadecimal integer text within a fixed single-quoted SQL string; not a decimal SQL number |

## Context and matching boundaries

Sanitizers add **review evidence to findings**; they do not delete taint or
suppress results. Production and sanitizer-removal scans must have the same
findings, and the latter must have no mitigation tags. A sink reports only
the IDs in its `sanitizerIds`. Every sanitizer has intended-context,
unrelated-filesystem-context and ignored-return cases. Extra cases cross
LDAP DN/filter contexts and HTML/JavaScript contexts.

Rules check call identity, arity and selected input. They cannot inspect
the radix, format verb, SQL delimiters or HTML wrapper; the fixtures enforce
those conditions. `FormatUint` uses radix 10 and an entire decimal
literal. `FormatBool` requires a SQL dialect accepting true/false.
`FormatFloat` output is content inside a fixed **quoted string**,
including possible special values; it is not an unrestricted SQL number.
Hexadecimal output from Go `EncodeToString`, PHP `bin2hex`
and `dechex` is also content inside fixed quotes and represents
transformed data. `dechex` requires valid integer input or PHP integer
coercion. These tags do not validate identifiers, full SQL or decoded data.
Applications should bind parameters. See the
[Go numeric formatters](https://pkg.go.dev/strconv),
[Go hexadecimal encoder](https://pkg.go.dev/encoding/hex#EncodeToString),
[PHP byte conversion](https://www.php.net/function.bin2hex) and
[PHP integer conversion](https://www.php.net/manual/en/function.dechex.php).

LDAP `EscapeFilter` applies to one assertion value in a fixed RFC4515
filter; `EscapeDN` applies to one attribute value in a fixed RFC4514 DN.
`SearchWithPaging` checks its request argument as an aggregate; it
does not distinguish every request field. Its filter tag remains conditional
on the documented wrapper. DN builders are construction audit boundaries;
a finding does not claim that a network operation occurred. See the
[go-ldap API](https://pkg.go.dev/github.com/go-ldap/ldap/v3).

CakePHP `h` and CodeIgniter `esc` use their default HTML text
behavior. `esc` requires one argument, excluding explicit js/raw
contexts. CakePHP's global h alias must be loaded in versions that primarily
expose namespaced helpers. Response and escaper encodings must match.
Laminas `escapeHtmlAttr` applies to a fixed ordinary attribute,
not a URL scheme or event handler; `escapeJs` applies inside a fixed
JavaScript string literal. Neither authorizes arbitrary markup or programs.
See [CakePHP helpers](https://book.cakephp.org/6.x/core-libraries/global-constants-and-functions.html),
[CodeIgniter escaping](https://codeigniter.com/user_guide/general/common_functions.html),
[Laminas attribute escaping](https://docs.laminas.dev/laminas-escaper/escaping-html-attributes/)
and [Laminas JavaScript escaping](https://docs.laminas.dev/laminas-escaper/escaping-javascript/).
[Drupal Markup creation](https://api.drupal.org/api/drupal/core%21lib%21Drupal%21Component%21Render%21MarkupTrait.php/function/MarkupTrait%3A%3Acreate/10)
marks text as safe without establishing that it was escaped.

`OpenRoot` and `OpenInRoot` require Go 1.24+. Rules check a
tainted root directory, while a tainted relative child under a fixed root
is a clean control: [OpenInRoot confines names](https://pkg.go.dev/os#OpenInRoot).
DNS resolution, filesystem roots, archive paths and HTML parsing are audit
boundaries; taint alone does not prove exploitability or an unsafe policy.
Parsed query booleans and integers remain externally chosen inputs.

Typed Go rules require retained receiver metadata. Dotted sources match
the shown aliases (ctx, request, chi or peer). Go fixtures explicitly alias
versioned imports, including ldap for github.com/go-ldap/ldap/v3. PHP
receiver types use the parser's leading backslash. Adapt a local pack copy
for different aliases or namespace inference. This batch changes no inference.

## Eight-reference deduplication audit

Every existing `resource/example-rule-config/*.json` file was read
in all eight references, across every language. PR4 uses
`git ls-tree` and `git show 1ca2046:<path>`.
Historical duplicates remain untouched. PR64 has **zero historical
collisions and zero internal collisions** for three independent projections:

- (kind, fsig), regardless of receiver, checker, language, scope or arguments;
- (calleeType, fsig), including comparisons across rule kinds;
- (source, path) for every source path.

The test embeds complete, checksummed baseline projections and per-reference
additions. It reconstructs each inventory and their union without sibling
worktrees, history or network. Available live references always supplement
the snapshot; added or changed rules cannot bypass collision checking.
Missing snapshot identities in a live reference fail. Missing explicit
overrides also fail. The current checkout is audited, excluding only the two
batch-9 files. `YASA_REQUIRE_ALL_REFERENCES=1` requires all eight live
references.

| Reference | Live source             | JSON files | Unique projections | Projection SHA-256                                                 |
| --------- | ----------------------- | ---------: | -----------------: | ------------------------------------------------------------------ |
| baseline  | `worktrees/baseline`    |         11 |               1031 | `ac9bf1a61aa73bd2f91faf3fcb4b2e2df922637b80f568b49fe56387ae56f675` |
| PR4       | `git object 1ca2046`    |         12 |               1044 | `a9ec5c04b990de1c398da62a2e07a5899eafc8f42e7f4fa5366dee5dad2630da` |
| PR29      | `worktrees-wave12/pr29` |         14 |               1069 | `4b23a54dc40eac59b7808832a6f022d7d11f8e7501c95bcb7b042158fdefb487` |
| PR36      | `worktrees-wave14/pr36` |         15 |               1110 | `29f06b0437e72e2efd9c08f6250f40c859cd0d5a50cce7b08dda0dffbbdf1ffe` |
| PR43      | `worktrees-wave16/pr43` |         15 |               1122 | `1fe0bac116d237ba93408bc2944969c8faa72d99d96861857c980ac9101e33a7` |
| PR51      | `worktrees-wave18/pr51` |         15 |               1117 | `7aa335aca689bad97d8d640e66d72c1054ffb9ca81f45e616cc84c6a9c8fc7b4` |
| PR55      | `worktrees-wave19/pr55` |         15 |               1118 | `5885e6e4cbd385262e42411b35433ae163478940a8a2e08b42b055ec82e5a489` |
| PR61      | `worktrees-wave20/pr61` |         13 |               1119 | `55be7d5989f230aec353371a2be14fff31a4a914ee43acb93b5ca8d0b50c4c83` |

**110 JSON files** yield **1,509 unique historical projections**.
Union SHA-256:
`afe74190a32b328ea4ef2056b07e7c2dc4f7ac16ab6091a0c2965493932eef3f`.
PR64 adds **100 new projections**. Batch SHA-256:
`32139b587ffa8bf8a3e91e1e3f80c9280c40ceaddd67618d8c278bb89ba71c0d`.

Projection hashes use sorted unique identity strings joined by newline,
with no trailing newline. Strings are kind:fsig, callee:calleeType:fsig and
source:path. Content hashes use sorted basename:SHA256(raw UTF-8 file text)
lines, also joined by newline without a trailing newline:

| Reference | Content SHA-256                                                    |
| --------- | ------------------------------------------------------------------ |
| baseline  | `13bdde74de31bdff25bd022557510c25b960db13f4ba7b898da765045f4a289a` |
| PR4       | `46ec96356077d7790c6c68f5865752025c4ff17fe184cf3efdfa47fe386a188a` |
| PR29      | `01e4e262858b7b52d13347f848c51433786bb80e632ae716bd9d6c7f046d7729` |
| PR36      | `6a97d493551c98c000921425b13debd4239068b3bdc5773009c947eb18447d66` |
| PR43      | `d3b2f8ab297197992d6026d54d1163ff87dad87e3b47cc790e7ce2ba91f564b3` |
| PR51      | `a8038985655d1f20a02c6c75f361b7ad20cd1a68d5a2c7de390dc514d4b58bbe` |
| PR55      | `92f5ad7a78574abf0cae7710f798328e2b18411aadd5910d4a43d8aad20ee5fd` |
| PR61      | `4972ea2d272bdd0f699957613555ed37a9663f1c77243d787da02cbf6e376d8a` |

Live root overrides: YASA_BASELINE_ROOT, YASA_PR29_ROOT, YASA_PR36_ROOT,
YASA_PR43_ROOT, YASA_PR51_ROOT, YASA_PR55_ROOT, YASA_PR61_ROOT and optional
YASA_PR4_ROOT. Defaults resolve the paths above from the worktree grandparent;
PR4 defaults to the git-object read.

## Exact CLI commands

Run from the repository root with dependencies installed. Set PROJECT to
an existing project, LANGUAGE to php or go, and SDK to the Linux uast4go
executable. Go runs in Linux/WSL with native Linux Node and esbuild.
PhpAnalyzer uses the bundled PHP parser and needs no PHP interpreter.
The following Bash commands generate all three variants:

```bash
export PROJECT=/absolute/path/to/project
export LANGUAGE=php
export SDK=/absolute/path/to/uast4go
node <<'NODE'
const fs = require('fs');
const language = process.env.LANGUAGE;
if (!['go', 'php'].includes(language)) throw new Error('LANGUAGE must be go or php');
const directory = 'logs/ext9-cli/' + language;
fs.mkdirSync(directory, { recursive: true });
const original = JSON.parse(fs.readFileSync(
  'resource/example-rule-config/rule_config_' + language + '_extended_ext9.json', 'utf8'));
for (const variant of ['production', 'without-sources', 'without-sanitizers']) {
  const rules = JSON.parse(JSON.stringify(original));
  if (variant === 'without-sources') rules[0].sources = {};
  if (variant === 'without-sanitizers') rules[0].sanitizers = [];
  fs.writeFileSync(directory + '/' + variant + '.json', JSON.stringify(rules));
}
fs.writeFileSync(directory + '/cli.json', JSON.stringify({
  language, analyzer: language === 'go' ? 'GoAnalyzer' : 'PhpAnalyzer',
  checkerIds: ['taint_flow_' + language + '_input', 'sanitizer'],
  checkerPackIds: [], loadDefaultRule: false, loadExternalRule: true,
  loadContextEnvironment: false, saveContextEnvironment: false,
  miniSaveContextEnvironment: false, workerCount: 1, logLevel: 'error',
  logDir: directory + '/logs/yasa'
}));
NODE
for variant in production without-sources without-sanitizers; do
  if [ "$LANGUAGE" = go ]; then
    node --require tsx/cjs src/main.ts \
      --configFilePath "logs/ext9-cli/go/cli.json" \
      --ruleConfigFile "logs/ext9-cli/go/$variant.json" \
      --entrypointMode SELF_COLLECT --uastSDKPath "$SDK" \
      --report "logs/ext9-cli/go/$variant-report" \
      --intermediate-dir "logs/ext9-cli/go/$variant-intermediate" "$PROJECT"
  else
    node --require tsx/cjs src/main.ts \
      --configFilePath "logs/ext9-cli/php/cli.json" \
      --ruleConfigFile "logs/ext9-cli/php/$variant.json" \
      --entrypointMode SELF_COLLECT \
      --report "logs/ext9-cli/php/$variant-report" \
      --intermediate-dir "logs/ext9-cli/php/$variant-intermediate" "$PROJECT"
  fi
done
```

Repeat with LANGUAGE=go for six scans. Findings on arbitrary projects depend
on discovery and application code. The suite generates fixed inert projects
and invokes three independent production CLI processes per language.
It never executes fixture APIs or stubs parsers.

Independent Go main/callgraph collectors on this base register main twice.
Tests require both entries and exactly two findings per positive Go case.
PHP ONLY_CUSTOM cannot resolve these methods through this base's empty
package table; real SOA discovery reaches all 68 methods. Their unused
automatic taint parameter never reaches a source or sink. Source removal
must produce zero findings. Missing parsers, parse errors, dropped
entrypoints and incomplete scans fail the suite.

## Regression commands and measured validation

```bash
npx tsc --noEmit
npx tsc -p tsconfig.change-impact.json --noEmit
npx prettier --check resource/example-rule-config/rule_config_go_extended_ext9.json resource/example-rule-config/rule_config_php_extended_ext9.json test/rules-basic-handler/test-extended-go-php-ruleconfigs-batch9.ts docs/guide/extended-go-php-ruleconfigs-batch9.md
git diff --check
```

Mocha runs programmatically with node --require tsx/cjs. Save this runner as
`logs/pr64-validation-artifacts/run-tests.cjs`:

```javascript
const Mocha = require('mocha')
const mocha = new Mocha({
  reporter: 'json',
  timeout: 780000,
  grep: new RegExp(process.env.YASA_EXT9_GREP || '.*'),
})
mocha.addFile('test/rules-basic-handler/test-extended-go-php-ruleconfigs-batch9.ts')
mocha.loadFiles()
mocha.run((failures) => {
  process.exitCode = failures ? 1 : 0
})
```

```bash
node --require tsx/cjs logs/pr64-validation-artifacts/run-tests.cjs
```

For the measured split, set YASA_EXT9_GREP to
`batch 9 (?!go real analyzer)` on Windows, and
`batch 9 go real analyzer` in WSL. Set YASA_UAST4GO to the real
Linux parser. YASA_REQUIRE_ALL_REFERENCES=1 was enabled on both systems.
PowerShell can use npx.cmd when execution policy blocks npx.ps1.

WSL used an isolated tmpfs runtime in this worktree's ignored artifact
directory, reusing native Linux dependencies and executables from an
existing local archive. All **340** copied engine, resource, suite and runner
inputs were SHA-256 verified against PR64. The runner installed EXIT/INT/TERM
cleanup before mounting, changed directory outside the mount before
unmounting, and checked that the mount was gone before exit. Its final
record is `exit=0; mounted=false`. Both runtimes audited all eight
live references. The temporary Windows node_modules junction was removed
before commit; report/ is absent. Commands, logs, fixtures, summaries,
hashes and SARIF reports remain under `logs/pr64-validation-artifacts`;
Go reports are also preserved in wsl-reports.tar.gz.

On **2026-12-28**, Windows Node **26.13.1** and WSL Node **22.14.0** measured:

| Runtime                                                 | Passing tests | Failures | Pending | Elapsed seconds |
| ------------------------------------------------------- | ------------: | -------: | ------: | --------------: |
| Windows: schema, eight-reference audit, loader, PHP CLI |           254 |        0 |       0 |          29.289 |
| WSL: Go CLI with real uast4go                           |            69 |        0 |       0 |          35.682 |

| Language | Fixture cases | Entrypoints per scan | Production | Sources removed | Sanitizers removed | Clean controls |
| -------- | ------------: | -------------------: | ---------: | --------------: | -----------------: | -------------: |
| go       |            68 |                    2 |         88 |               0 |                 88 |             24 |
| php      |            68 |                   68 |         45 |               0 |                 45 |             23 |

All **323 tests pass**, with **zero failures or
skips**, across **six real CLI scans**. Finding-bearing reports require SARIF
version **2.1.0**, exact total and per-file counts, exact engine sinkInfo
signatures/attributes, positive source/sink locations and trace snippets,
and exact matchedSanitizerTags IDs, scenarios and locations. These are the
existing writer's engine-specific fields; this is not a complete validation
of the SARIF schema. A zero-finding scan may omit report.sarif, but its
completed diagnostics summary must still report zero.

Every rule is schema-checked, collision-checked and loaded unchanged by the
production loader. Every source and sink has a positive flow. All **47
clean controls** stay finding-free with and without sanitizers: constant
sinks, constant reassignment, positional/named SQL bindings, confined
relative paths, script display names, fixed file transports, archive entry
names, socket ports and HTML parser options. These finite measurements are
regressions, not a field false-positive rate.

Both required TypeScript configurations, a separate strict typecheck of
the new suite, Prettier on all four additions and whitespace checks passed.
