# PHP template injection and open redirect guards

Select this opt-in checker directly; default checker packs are unchanged:

```sh
node --require tsx/cjs src/main.ts /path/to/php-project \
  --analyzer PhpAnalyzer \
  --checkerIds taint_flow_php_ssti_redirect_guard \
  --report logs/php-ssti-redirect
```

The checker works without a rule file. To use the identical example selectors,
add `--ruleConfigFile resource/example-rule-config/rule_config_php_ssti_redirect_guard.json`.
An explicitly empty `sinks.FuncCallTaintSink` disables the built-in selectors.
Configured source and sanitizer rules continue to use the existing PHP engine.

| Sink                                                | Checked arguments                                              | Classification |
| --------------------------------------------------- | -------------------------------------------------------------- | -------------- |
| `Twig\Environment::createTemplate`                  | Template source, argument 0                                    | CWE-1336       |
| `Twig\Loader\ArrayLoader`                           | Template values in constructor argument 0                      | CWE-1336       |
| `Smarty::fetch` / `display`                         | Template or `string:` resource, argument 0                     | CWE-1336       |
| `Illuminate\Support\Facades\Blade::render`          | Template source, argument 0                                    | CWE-1336       |
| `eval`                                              | Code, argument 0                                               | CWE-94         |
| `create_function`                                   | Parameter declaration and code, arguments 0 and 1              | CWE-94         |
| `header`                                            | Location target in argument 0; header name is case-insensitive | CWE-601        |
| `Symfony\Component\HttpFoundation\RedirectResponse` | Constructor argument 0                                         | CWE-601        |
| `Illuminate\Routing\Redirector::to` / `redirect`    | Target, argument 0                                             | CWE-601        |

Common short class names, fully qualified names, `use` aliases, and
`redirect()->to($url)` are recognized. Other headers, including a tainted
`Content-Type` value, are ignored. A fully dynamic header name is checked
conservatively because it could select Location.

## Template proofs

Taint in template context variables does not make a constant template unsafe:

```php
$twig->createTemplate('<p>{{ name }}</p>')->render(['name' => $user]);
Blade::render('<p>{{ $name }}</p>', ['name' => $user]);
```

Concatenating or interpolating tainted values into template source is reported.
HTML escaping and URL encoding do not establish template safety. ArrayLoader
checks template values rather than template keys.

For Smarty file resources, a dominating `in_array($file, ['home.tpl'], true)`
or strict literal comparison can prove a fixed local template filename. The
allowlist must contain only constant filenames; `string:` resources and dynamic
members do not qualify. Constant template maps are also supported. A filename
allowlist does not authorize compiling tainted inline source.

## Redirect proofs

A relative-path proof must reject protocol-relative paths, backslashes, and
CR/LF. This supported pattern uses an absolute end anchor and a negative
lookahead for a second initial slash:

```php
if (preg_match('#^/(?!/)[a-zA-Z0-9._/-]*\z#', $url)) {
    header('Location: ' . $url);
}
```

Alternatively, use the supported `^/[a-zA-Z0-9._/-]*$` grammar with PCRE's `D`
modifier and a separate `!str_starts_with($url, '//')` check. A plain `$` anchor
can match before a final LF. An explicit `!str_contains($url, chr(10))` supplies
the missing LF proof when that modifier is absent. Only the audited `#` / `~`
regex subset is recognized; arbitrary regular expressions remain unproven.

For absolute URLs, HTTP(S) and the exact host must be checked on components
derived from the same unchanged target:

```php
$parts = parse_url($url);
if (in_array($parts['scheme'], ['http', 'https'], true) &&
    in_array($parts['host'], ['example.com'], true)) {
    redirect($url);
}
```

`parse_url($url, PHP_URL_SCHEME)` and `PHP_URL_HOST` are supported too. Loose
allowlists, host prefixes, a scheme-only check, and parsing a different target
do not prove safety. The checker also accepts constant route maps, switch arms
that assign literal routes on every live path, and a fixed HTTP(S) origin with
a slash after its authority followed only by `rawurlencode` components and
literal text. Encoding later undone by decoding loses that proof.

## Scope and validation

Proofs are local, ordered, and tied to value identity. Positive branches and
early rejection paths are supported. Reassignment, reference writes, unknown
calls, uncertain loop edges, and exception regions invalidate applicable
proofs. Late or nonterminating rejection checks cannot suppress earlier sinks.
No finding-count cap is introduced. File and function entrypoints reuse PHP
sources, taint propagation, sanitizer handling, and SARIF source/sink traces.
`ONLY_CUSTOM` keeps entrypoint/source selection under the configured rules.

The bundled PHP parser omits some type hints and escaped-string expressions.
Missing expressions never establish a safety proof. An unresolved receiver's
distinctive `createTemplate` method is conservatively checked as a Twig source
sink; generic `render`, `fetch`, and `to` require receiver identity. Complex
aliases, indirect calls, unsupported framework wrappers, and interprocedural
guard proofs remain subject to the shared analyzer's resolution limits.

Run the regression suite programmatically with Node 26:

```sh
node --require tsx/cjs -e "const m=new(require('mocha'))({reporter:'dot'});m.addFile('test/php/test-php-ssti-redirect-guard-checker.ts');m.run(n=>{process.exitCode=n?1:0})"
node node_modules/typescript/bin/tsc --noEmit
node node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
git diff --check
```

The suite parses PHP fixtures, scans them with the real `PhpAnalyzer` CLI in
fallback and configured modes, and compares semantic SARIF 2.1.0 findings
including CWE attributes, source/sink locations, and code flows. Generated
fixtures, reports, and CLI logs stay in ignored `logs/pr45-validation-artifacts`.
It also verifies 256 AST sink sites and all 128 live findings in a single file.
