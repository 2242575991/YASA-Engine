# Guard-aware Java SQL injection checker

`taint_flow_java_sqli_guard` reports untrusted input reaching SQL text (CWE-89).
Enable the opt-in pack `taint-flow-java-sqli-guard`; existing Java packs are
unchanged. The pack includes callgraph collection and does not install broad
string-replacement sanitizers.

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs src/main.ts /path/to/java-project \
  --language java \
  --checkerPackIds taint-flow-java-sqli-guard \
  --ruleConfigFile resource/example-rule-config/rule_config_java_sqli_guard.json \
  --report report/java-sqli-guard
```

The checker reuses Java main/Spring/callgraph entrypoint collection and the Java
taint engine. Custom entrypoints and sources use the existing rule schema,
including `ONLY_CUSTOM` mode. Relative custom file paths use `/` separators on
Windows and POSIX. Built-in return-value sources include `getParameter`,
`getHeader`, and `getQueryString` on both javax and jakarta
`HttpServletRequest`. Configure additional application-specific sources as needed.
The example JSON and the constructor fallback provide the same sink/source
rules, so omitting a sink section does not disable SQL coverage.

## SQL text sinks

Every built-in sink selects argument `0`, the SQL string, with attribute
`CWE-89`. Other arguments, bind setters, and tainted receivers do not constitute
SQL text sinks.

| Receiver type                                                          | Methods                                                        |
| ---------------------------------------------------------------------- | -------------------------------------------------------------- |
| `java.sql.Statement`                                                   | `executeQuery`, `executeUpdate`, `execute`, `addBatch`         |
| `java.sql.Connection`                                                  | `prepareStatement`, `prepareCall`                              |
| `org.springframework.jdbc.core.JdbcTemplate`                           | `query`, `queryForObject`, `queryForList`, `update`, `execute` |
| `javax.persistence.EntityManager`, `jakarta.persistence.EntityManager` | `createNativeQuery`, `createQuery`                             |
| `org.hibernate.Session`                                                | `createSQLQuery`, `createNativeQuery`, `createQuery`           |

Receiver types are matched by the existing Java type/callgraph machinery. A
method called `executeQuery` on an unrelated application class is not a built-in
SQL sink. All overloads in a listed family use the same SQL argument boundary.

## Guard proofs

The checker suppresses a finding only when it can prove the complete SQL
argument safe at that call. Proofs are local to the containing method; they do
not erase taint globally or alter other checkers' findings.

- Literal SQL and aliases assigned from literal SQL are safe. Consequently,
  `connection.prepareStatement("SELECT id FROM users WHERE name = ?")` followed
  by `ps.setString(1, input)` does not report. The same applies to literal SQL in
  JdbcTemplate with bind arguments, and JPA with `setParameter`.
- `Integer.parseInt`, `Long.parseLong`, `Integer.valueOf`, `Long.valueOf`, and
  `UUID.fromString` produce values safe to concatenate. Numeric/boolean primitive
  parameters and numeric primitive casts are also recognized. The parsed result
  must be the value used in SQL; merely calling a parser is insufficient.
- A finite `Set.of` allowlist of literal identifiers or directions can validate
  a local variable. The rejecting branch must terminate with `return` or
  `throw`, or the query must be inside the accepted branch. Local Set bindings
  and final class fields such as `ALLOWED_COLS` are supported. An unknown or
  mutable class allowlist does not establish a proof.
- Constant switch/if mappings are safe when every reaching branch assigns a
  safe value. A switch needs a safe default, a terminating default, or an
  already-safe incoming value. Simple empty-label fallthrough is supported.
- Assignments update proofs in execution order. Reassignment from unknown input
  invalidates validation. SQL strings constructed before validation retain
  their original unknown value. Joins retain a proof only on every path that
  can reach the sink.

For example:

```java
if (!Set.of("id", "name").contains(column)) {
    throw new IllegalArgumentException();
}
statement.executeQuery("SELECT " + column + " FROM users");
```

The following patterns remain reportable when their SQL argument is tainted:

- `input.replace("'", "")`, `input.replace("--", "")`, and unrecognized helpers;
- concatenation inside `prepareStatement` or `prepareCall`;
- nonterminating validation, validation after the query, and reassignment;
- parsing one fragment while concatenating another unchecked fragment;
- runtime-populated allowlists, wrong guard polarity, or validation of a
  different variable;
- a missing/unsafe switch default, caught rejection, or a guard that may not run.

## Boundaries

This is an intraprocedural suppression layer over the existing interprocedural
Java taint engine. It does not prove arbitrary validation helpers, nonempty
switch fallthrough, conditional switch breaks, loop invariants, or catch/finally
control flow. Unsupported syntax stays unknown and may produce conservative
findings. Imported/local lookalikes of the recognized Java parser/Set classes
do not acquire sanitizer semantics. The proof system assumes well-typed Java.

MyBatis mapper XML/annotation template expansion (`${...}` versus `#{...}`) is
outside this checker's scope. `SqlSession.selectOne` and related methods take
mapped statement identifiers, not raw SQL, and are not treated as SQL-text
sinks. No MyBatis template coverage is implied by JDBC coverage.

Explicit rules are retained and missing defaults are appended. Custom SQL sinks
should also select only argument `0`. If custom sink rules select other arguments
or receiver taint, local suppression is conservatively disabled for that checker
instance. Existing Java analyzer limits and source/type resolution still apply.

## Validation

The Mocha suite combines real Java parser guard cases, opt-in configuration
checks, and an isolated full analyzer scan that asserts actual SARIF sink lines
for every API family, bind-only calls, parsed values, allowlists, ineffective
checks, unrelated methods, and a fallback servlet source. It cleans its own
temporary fixtures under `report/`.

```sh
node node_modules/typescript/bin/tsc --noEmit
node node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
node -r ./node_modules/tsx/dist/cjs/index.cjs -e "const Mocha = require('mocha'); const mocha = new Mocha({timeout:120000}); mocha.addFile('test/java/test-java-sqli-guard-checker.ts'); mocha.run(f => { process.exitCode = f ? 1 : 0; });"
```
