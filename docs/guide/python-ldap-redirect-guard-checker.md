# Python LDAP, XPath and redirect guards

`taint_flow_python_ldap_redirect_guard` is an opt-in Python checker for LDAP
injection (CWE-90), XPath injection (CWE-643), and open redirects (CWE-601).
Select it explicitly; it is absent from the default checker packs.

```bash
node --require tsx/cjs src/main.ts /path/to/python/project \
  --language python --analyzer PythonAnalyzer \
  --checkerIds taint_flow_python_ldap_redirect_guard \
  --uastSDKPath /path/to/uast4py \
  --report /path/to/report
```

Omitting `--ruleConfigFile` uses the built-in rule table. To use the identical
example table, add:

```bash
--ruleConfigFile resource/example-rule-config/rule_config_python_ldap_redirect_guard.json
```

The normal taint output strategy writes `report.sarif`, version 2.1.0. Each
result includes the CWE and argument domain in `sinkInfo.sinkAttribute` and
located SOURCE and SINK steps. Results are emitted for each unsafe argument
domain at each call site, without a per-function finding quota. Two unsafe
LDAP arguments at one call can therefore produce two results.

## Sinks and safe inputs

| Family                                                                                       | Selected arguments                                                       | Recognized safe patterns                                                                                   |
| -------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------ | ---------------------------------------------------------------------------------------------------------- |
| `ldap.search_s`, `search`, `search_ext_s`, including connection methods                      | Base DN at position 0 / `base`; filter at position 2 / `filterstr`       | DN: `ldap.dn.escape_dn_chars`; filter: `ldap.filter.escape_filter_chars`; strict constant allowlist        |
| `ldap3.Connection.search`                                                                    | DN at position 0 / `search_base`; filter at position 1 / `search_filter` | DN: `ldap3.utils.dn.escape_rdn`; filter: `ldap3.utils.conv.escape_filter_chars`; strict constant allowlist |
| `lxml.etree._Element.xpath`, `lxml.etree.XPath`                                              | Query at position 0, or `_path` / `path` respectively                    | Constant query with keyword variable bindings, or strict constant allowlist                                |
| `xml.etree.ElementTree.Element.find`, `findall`                                              | Query at position 0 / `path`                                             | Constant query or strict constant allowlist                                                                |
| Flask/Django `redirect`, Django `HttpResponseRedirect`, FastAPI/Starlette `RedirectResponse` | Target at position 0 or the API's named target argument                  | Constant targets/route maps, strict constant allowlists, or the URL guards below                           |

Escaping is specific to its argument domain. DN escaping does not protect an
LDAP filter; LDAP escaping does not protect XPath or redirect targets. Keyword
bindings are ignored as XPath query sinks: `elem.xpath("//user[@name=$u]", u=value)`
keeps the query constant. A tainted query is still reported when bindings are
also present.

The following URL guards suppress findings only on the branch that enforces
them, and only for the same value:

- Django `url_has_allowed_host_and_scheme(target, allowed_hosts=HOSTS,
require_https=True)`, with statically known hosts and no wildcard.
- `urlparse(target)` or `urlsplit(target)` with both an empty scheme and empty
  netloc, `target.startswith('/')`, rejection of `target.startswith('//')`,
  and rejection of every backslash using `'\\' not in target`.
- A parsed hostname in a constant host collection and a parsed scheme in a
  nonempty constant collection containing only `http` and/or `https`.
- A target selected from a constant route dictionary. A tainted dictionary
  key does not taint its constant destination values; a tainted `.get` default
  does taint the result.

Checks can be combined with `and`, nested, or expressed as rejection followed
by an early return/raise. A strict allowlist means membership in a known
constant collection, or equality to a constant string. Membership in a string
is a substring test and never counts as an allowlist.

The checker reports a lone `startswith('/')`, a trusted HTTPS prefix, substring
tests, a hostname check without a scheme check, and guards connected by `or`
when the other branch permits an unchecked target. Reassigning the target,
checking a different target, checking a transformed value and redirecting the
original, or mutating an allowlist does not validate the sink argument.
Imported aliases are supported; shadowed helpers lose their trusted identity.

## Analysis boundaries

The checker analyzes the engine's parsed Python UAST locally. It follows
assignments, aliases, string interpolation/concatenation, containers, branches,
early exits, nested function captures, and loop back edges. Loop analysis
reaches a fixed point over a finite taint/constant abstraction. Guards do not
leak from a conditional branch into an unchecked sibling path.

Function parameters are conservatively treated as untrusted boundary inputs,
including parameters on undecorated functions. Script sources include
`input`/`raw_input`, `sys.argv`, `os.environ`, and `os.getenv`; request field and
method access carries the request parameter's taint. It does not prove that
every function is web-reachable. This can report helper functions that are
only ever called with constants. Opaque calls propagate argument/receiver
taint but do not have interprocedural return summaries. Containers passed to
opaque calls lose their constant-container proof because the call may mutate
them. Runtime monkey-patching, dynamic imports, unpacked `**kwargs`, and
runtime-only types are outside the precise model.

Known LDAP/XML receiver types come from imports and common constructors. For
untyped receiver parameters, the corresponding library must be imported in
that file before its method vocabulary is used as a conservative fallback.
A file importing both LDAP libraries can require explicit receiver construction
for precise argument selection. Unknown guard shapes are reported
conservatively. No shared analyzer or global sanitizer behavior is changed.

## Validation

The portable suite uses a compacted real `uast4py v0.2.22` snapshot, verifies its
Python source SHA-256 with normalized line endings, and restores locations before analysis. Its 70 functions
include 51 expected unsafe cases and 19 safe cases. It checks registration,
default-pack exclusion, context-specific escapes, branch and reassignment
behavior, complete SARIF equality for both loading modes, explicit rule
overrides, repeated loading, and 160 findings in a single function.

```bash
node node_modules/mocha/bin/mocha --require tsx/cjs \
  test/python/test-python-ldap-redirect-guard-checker.ts
```

To also run both real CLI scans using the live parser on Linux/WSL:

```bash
YASA_LDAP_REDIRECT_LIVE=1 YASA_UAST_SDK=/path/to/uast4py \
  node --require tsx/cjs node_modules/mocha/bin/mocha \
  test/python/test-python-ldap-redirect-guard-checker.ts
```

The live gate compares the complete two CLI reports and then compares their
source/sink/CWE/domain signatures to the portable snapshot results. The
environment flag makes a missing parser or failed CLI scan an error. Without
the flag, only that live test is marked pending. Logs and SARIF evidence are
written under gitignored `logs/pr58-validation-artifacts`.
