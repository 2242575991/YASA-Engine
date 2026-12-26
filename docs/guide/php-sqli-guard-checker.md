# Guard-aware PHP SQL injection checker

`taint_flow_php_sql_injection_guard` detects PHP input flowing into SQL templates
(CWE-89). Enable it with the opt-in pack `taint-flow-php-sql-injection-guard` or
the checker ID. Existing PHP packs and their behavior are unchanged.

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs src/main.ts \
  --sourcePath /path/to/php-project \
  --language php \
  --checkerPackIds taint-flow-php-sql-injection-guard \
  --ruleConfigFile resource/example-rule-config/rule_config_php_sqli_guard.json \
  --report report/php-sqli-guard
```

The example rule file contains only SQL sinks. The checker supplies the same
sinks when its rule configuration has no `sinks.FuncCallTaintSink` field. An
explicit sink array replaces those defaults; an empty array disables its sinks.
Rules use `fsig`, optional `calleeType`, and zero-based `args` positions. Only
explicit nonnegative positional SQL arguments are supported by this checker.

PHP superglobals, the existing PHP request-getter sources, and entrypoint
arguments use the existing `PHP_INPUT` taint machinery. Framework entrypoint
collection is reused. When it finds no framework entries, the checker also
collects callgraph boundaries. PHP file entrypoints are collected locally so
top-level scripts are analyzed. `--entrypointMode ONLY_CUSTOM` retains explicit
source and entrypoint configuration without these automatic additions.

## SQL APIs

| API                                                                             | SQL template position |
| ------------------------------------------------------------------------------- | --------------------- |
| `PDO::query`, `PDO::exec`, `PDO::prepare`                                       | 0                     |
| `mysqli_query`, `mysqli_real_query`, `mysqli_multi_query`, `mysqli_prepare`     | 1                     |
| `mysqli::query`, `mysqli::real_query`, `mysqli::multi_query`, `mysqli::prepare` | 0                     |
| `wpdb::query`, `wpdb::get_results`, `wpdb::get_var`                             | 0                     |
| ThinkPHP `Db::query`, `Db::execute`                                             | 0                     |
| Laravel `DB::select`, `DB::statement`                                           | 0                     |

Method matching uses resolved receiver types, local constructor assignments and
aliases, declared parameter types, or static class syntax. When an older SDK
omits a parameter's type node, the checker reads only that parameter's type
prefix from its exact range in the analyzer's cached source. The conventional WordPress `$wpdb` global is
recognized unless a local assignment establishes a different receiver. An
untyped arbitrary object's `query` or `execute` method is not sufficient to
identify a SQL API. API names are matched without case sensitivity.

## Prepared statements

Only the SQL-template argument is checked. Bound values and receiver taint do
not make a static template unsafe:

```php
$stmt = $pdo->prepare('SELECT * FROM users WHERE id = :id');
$stmt->execute(['id' => $_GET['id']]);
```

`bindParam`, `bindValue`, MySQLi `bind_param`, and prepared-statement `execute`
are not SQL-template sinks. Both `?` and named placeholders remain static SQL.
Calling `prepare` on SQL that already contains untrusted input still produces
a finding:

```php
$stmt = $pdo->prepare('SELECT * FROM users WHERE id = ' . $_GET['id']);
```

Binding another value later does not repair that SQL template.

## Guard proofs

Suppression requires a local AST proof for every dynamic part of the template:

- `(int)`, `(float)`, `intval`, and `floatval` produce numeric values. Integer
  validation through `filter_var(..., FILTER_VALIDATE_INT)` is also recognized.
- Successful `ctype_digit`, `is_numeric`, and integer-validation checks protect
  the same value inside their success branch, or after rejection ends in
  `return`, `throw`, `exit`, or `die` on every failing path.
- Strict `in_array($column, ['id', 'created_at', 'name'], true)` checks protect
  identifiers and directions on the same successful paths. The allowlist must
  contain literal values and the third argument must be literal `true`.
- `match` mappings with safe constant results and exhaustive constant `switch`
  mappings are recognized. Switch fallthrough is followed to its break. Missing
  defaults retain the possible unchanged value.

```php
$column = $_GET['column'];
if (!in_array($column, ['id', 'created_at', 'name'], true)) {
    return;
}
$pdo->query('SELECT * FROM users ORDER BY ' . $column);
```

Facts stop at function boundaries. Reassignment, compound assignment, possible
writes in branches or loops, reference aliases, and potentially mutating calls
invalidate a proof. Validation after constructing an unsafe `$sql` variable does
not retroactively protect that saved template. Exceptions that may be caught
do not establish a proof after the `try` statement.

The following continue to produce findings when their output reaches a SQL
template: `addslashes`, quote stripping with `str_replace`, nonterminating or
late validation, and nonstrict `in_array`. `mysqli_real_escape_string` is not a
general SQL sanitizer: in particular, unquoted numeric and identifier contexts
remain reportable. This checker conservatively reports tainted escaped strings
in quoted contexts too, since it does not prove connection charset or SQL mode.

## Boundaries and verification

Guard proofs are intraprocedural and conservative. Unknown helper semantics,
dynamic receiver types, imported class aliases that the resolver cannot
identify, indirect reference effects, SQL grammar, and database-specific modes
are not fully modeled. A finding is a review candidate; missing findings are
not a proof of application safety. Unsupported AST shapes do not establish
safe-template proofs. PHP syntax support remains that of the installed UAST SDK.

The checker does not erase shared taint or accept general sanitizer tags as SQL
safety evidence. Findings retain the shared source-to-sink trace, the SQL API,
and the `CWE-89` sink attribute. There is no checker-specific finding-count cap.

Run the focused suite and both repository typechecks:

```sh
node ./node_modules/typescript/bin/tsc --noEmit
node ./node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
node -r ./node_modules/tsx/dist/cjs/index.cjs -e "const Mocha = require('mocha'); const mocha = new Mocha({timeout:120000}); mocha.addFile('test/php/test-php-sqli-guard-checker.ts'); mocha.run(failures => { process.exitCode = failures ? 1 : 0; });"
```

Tests parse real PHP for dominance and guard checks, then scan separate PHP
fixtures through the actual checker pack and assert per-file finding counts and
SARIF code flows, including more than ten findings in one file. The integration
child process adapts the installed SDK's `Parser` export to the baseline's
`PhpUastParser` import when necessary. This test-only adapter does not alter the
SDK or the production parser bridge; environments exposing only `Parser` still
need a compatible production parser bridge independently of this opt-in change.
