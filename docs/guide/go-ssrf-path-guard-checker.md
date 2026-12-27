# Go SSRF and path traversal guard checker

Select `taint_flow_go_ssrf_path_guard` explicitly. It is not included in any
checker pack. From an engine checkout with dependencies and the Go UAST parser:

```sh
node --require tsx/cjs src/main.ts --language golang --maindir /path/to/project --checkerIds taint_flow_go_ssrf_path_guard --ruleConfigFile resource/example-rule-config/rule_config_go_ssrf_path_guard.json
```

The example configuration lists the sinks. The checker supplies the same sinks
when its rule configuration is absent or empty. Existing Go entrypoint collection
is reused. Default inputs include net/http request fields and input methods, Gin
input methods, and `os.Args`. Custom source rules remain available;
`entryPointMode=ONLY_CUSTOM` disables implicit sources.

| Finding | Destinations                                                                                                    | Selected argument (zero based)              |
| ------- | --------------------------------------------------------------------------------------------------------------- | ------------------------------------------- |
| CWE-918 | `http.Get`, `Head`, `Post`, `PostForm`; `http.Client.Get`, `Post`                                               | 0                                           |
| CWE-918 | `http.NewRequest`; `http.NewRequestWithContext`                                                                 | 1; 2                                        |
| CWE-918 | `http.Client.Do`                                                                                                | 0, preferring the modeled request URL field |
| CWE-22  | `os.Open`, `OpenFile`, `ReadFile`, `WriteFile`, `Create`, `Remove`, `RemoveAll`; `ioutil.ReadFile`, `WriteFile` | 0                                           |

Suppression requires an AST proof applying to the value used at the sink on every
path that reaches that call. Supported patterns are:

- `url.Parse(raw)`, an HTTP(S) scheme check, and a constant exact hostname
  allowlist. The allowlist can use equality, a literal boolean map, or a switch
  whose default rejects the input.
- A fixed HTTP(S) origin with `url.PathEscape` in the path or `url.QueryEscape` in
  the query. Escaping the authority or an entire user-supplied URL is insufficient.
- `net.ParseIP(u.Hostname())`, rejecting nil and all of `IsPrivate`, `IsLoopback`,
  `IsLinkLocalUnicast`, and `IsUnspecified` before using the same URL. A DNS lookup
  does not establish this literal-IP proof.
- A normalized path checked against a fixed absolute base with a separator
  boundary, or `filepath.Rel` followed by rejection of parent and absolute paths.
  Errors returned by `Abs` and `Rel` must be rejected.
- `filepath.Base` combined with a constant filename allowlist or an anchored,
  separator-free regex that excludes `.` and `..`. Regex recognition deliberately
  uses a limited whitelist grammar.

For example, this confinement check is recognized:

```go
base := "/srv/files"
clean := filepath.Clean(filepath.Join(base, userPath))
if !strings.HasPrefix(clean, base+string(filepath.Separator)) {
    return
}
f, err := os.Open(clean)
```

URL prefixes, unparsed substring checks, sibling path prefixes without a
separator, removing `..` with `ReplaceAll`, and `Join` alone retain findings. Late
checks, non-terminating rejection branches, wrong-value checks, reassignment, and
mutable aliases cannot supply a proof. Escapes and normalization preserve taint
and its original source trace; they are not unconditional sanitizers.

Guard proofs are intraprocedural. Unknown mutations, unsupported control flow,
deferred/concurrent calls, or proof budgets exceeding 32 paths or 10,000 expression
visits retain findings. Literal allowlist maps must be available in the local
function and remain unmodified. These checks recognize source patterns; they do
not establish redirect policy, DNS pinning, symlink safety, or race freedom.

The checker uses the existing finding and SARIF 2.1.0 pipeline, retaining source
and sink locations and a `CWE-918` or `CWE-22` sink attribute. No shared core or
checker-pack configuration changes are required.

Run the focused tests programmatically on Node 26 (avoiding the legacy Mocha CLI
loader), from the repository root:

```js
// Save under logs/pr40-validation-artifacts/run-tests.cjs, or pipe to Node stdin.
require('tsx/cjs')
const Mocha = require('mocha')
const mocha = new Mocha({ timeout: 30000 })
mocha.addFile('test/go/test-go-ssrf-path-guard-checker.ts')
mocha.run((failures) => {
  process.exitCode = failures ? 1 : 0
})
```

The suite builds Go UAST fixtures, invokes actual checker hooks, checks each sink
and argument position, and verifies serialized SARIF under the ignored
`logs/pr40-validation-artifacts` directory. It performs no network requests or
Go filesystem operations.
