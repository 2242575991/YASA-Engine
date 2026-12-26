# Guard-aware Java JNDI and LDAP checker

Enable `taint-flow-java-jndi-ldap-guard` to report untrusted JNDI lookup names
(CWE-74) and LDAP filters or distinguished names (CWE-90). The checker ID is
`taint_flow_java_jndi_ldap_guard`. Existing Java default and internal packs keep
their existing checker lists. This checker adds no finding limit.

From a development checkout with dependencies installed:

```sh
node -r ./node_modules/tsx/dist/cjs/index.cjs src/main.ts \
  --sourcePath /path/to/java/project \
  --language java \
  --checkerPackIds taint-flow-java-jndi-ldap-guard \
  --report ./report
```

The checker includes its own sink and servlet source rules. An optional
`--ruleConfigFile resource/example-rule-config/rule_config_java_jndi_ldap_guard.json`
exposes the same rules for customization. User rules are merged with the built-in
coverage. Java main, Spring, call-graph, and configured entrypoints use the existing
Java entrypoint collector; servlet sources cover both `javax.servlet` and
`jakarta.servlet` request parameters, headers, query strings, and request URIs.

| Sink family  | Covered receivers and methods                                                                                                        | Checked arguments (zero-based)                 |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------ | ---------------------------------------------- |
| JNDI         | `Context`, `InitialContext`, `DirContext`, `InitialDirContext`, `LdapContext`, `InitialLdapContext`, Spring `JndiTemplate`: `lookup` | 0                                              |
| Rowset       | `com.sun.rowset.JdbcRowSetImpl.setDataSourceName`                                                                                    | 0                                              |
| LDAP context | `DirContext`, `InitialDirContext`, `LdapContext`, `InitialLdapContext`: `search`                                                     | 0 and 1; also 2 for the four-argument overload |
| Spring LDAP  | `LdapTemplate.search`, `LdapTemplate.authenticate`                                                                                   | 0 and 1; a query builder may occupy argument 0 |

`Context` and its implementations use their `javax.naming` qualified types;
Spring receivers use their standard `org.springframework` qualified types. Sink
matching uses the existing Java receiver and call-graph matching logic. A method
name alone is insufficient.

## Local JNDI names

This pattern is suppressed when a strict validation dominates the lookup:

```java
if (!name.matches("^[a-zA-Z0-9_/-]+$")) {
    throw new IllegalArgumentException();
}
context.lookup("java:comp/env/" + name);
```

The accepted alphabet excludes colons and all dots, including `..`. The positive
character class must be explicitly anchored and use `+`; `$` and Java `\z` are
recognized endings. `String.matches`, `Pattern.matches`, and an inline
`Pattern.compile(...).matcher(name).matches()` are recognized. A positive guarded
branch also qualifies. A rejection before the sink must unconditionally return or
throw on the rejected path.

An immutable literal allowlist can provide the same local-name proof:

```java
private static final Set<String> ALLOWED_NAMES = Set.of("jdbc/main", "jms/events");

if (!ALLOWED_NAMES.contains(name)) {
    return;
}
context.lookup("java:comp/env/" + name);
```

Inline `Set.of(...).contains(name)` is also supported. Every allowlist element
must be a literal using the local-name alphabet. A constant field must be
`static final`, have a known immutable initializer, and have no reassignment in
its declaring class. The parser omits field modifiers, so the checker confirms
them from the cached source declaration; unavailable source leaves the lookup
reportable.

The same validation does not suppress `lookup(name)`, `lookup("ldap://" + name)`,
or a lookup with a dynamic prefix. `setDataSourceName` retains its taint check.

## LDAP values

The four-argument JNDI search overload can bind untrusted filter values safely:

```java
directory.search("dc=example", "(uid={0})", new Object[] { name }, controls);
```

Only the parameter-array position is suppressed. The filter expression must be a
string literal containing a numeric placeholder such as `{0}`, and argument 2
must be an array initializer or a variable declared with an array type. A tainted
base or dynamically constructed filter remains reportable. The overload proof
does not apply to Spring `LdapTemplate` methods.

Escaping is specific to the sink argument's grammar:

| Filter values                                            | DN values                                                        |
| -------------------------------------------------------- | ---------------------------------------------------------------- |
| `LdapEncoder.filterEncode(value)`                        | `LdapEncoder.nameEncode(value)`                                  |
| `ESAPI.encoder().encodeForLDAP(value)`                   | `ESAPI.encoder().encodeForDN(value)`                             |
| Spring `LdapQueryBuilder.query().where("uid").is(value)` | `Rdn.escapeValue(value)`                                         |
|                                                          | Spring `LdapNameBuilder.newInstance().add("uid", value).build()` |

Standard imports or fully qualified class names establish the encoder identity.
Local variables shadowing these classes defeat that proof. Concatenation is safe
only when every dynamic component is appropriately escaped. Straight-line local
aliases of escaped results are supported. Query attributes must be literal LDAP
attribute names; builder bases must be static. A raw `.filter(value)`, dynamic
attribute, or the single-argument `LdapNameBuilder.add(value)` does not qualify.

## Conservative boundaries

The following remain reportable: removing a single special character with
`replace`, a `startsWith("java:")` check, ignored validation results, logging
instead of terminating, checks after the sink, checks of another variable,
reassigned values, dynamic allowlists, and an encoder for the wrong LDAP grammar.
Unknown wrappers, boolean aliases of validations, interprocedural validation
proofs, and ambiguous loop/exception paths remain conservative.

Suppression masks proven positions in a private call-info view. It preserves the
original arguments and taint, so a later unsafe use still reports. Built-in rules
are temporarily registered during the opt-in analysis so Java pruning sees the
same coverage; the checker removes its registration at analysis completion.

## Verification

Run both TypeScript checks, formatting, and the focused Mocha suite:

```sh
node ./node_modules/typescript/bin/tsc --noEmit
node ./node_modules/typescript/bin/tsc -p tsconfig.change-impact.json
node ./node_modules/prettier/bin/prettier.cjs --check \
  src/checker/taint/java/java-jndi-ldap-guard-checker.ts \
  src/checker/taint/java/java-jndi-ldap-guards.ts \
  resource/example-rule-config/rule_config_java_jndi_ldap_guard.json \
  docs/guide/java-jndi-ldap-guard-checker.md \
  test/java/test-java-jndi-ldap-guard-checker.ts
node -r ./node_modules/tsx/dist/cjs/index.cjs -e "const Mocha = require('mocha'); const suite = new Mocha({ timeout: 30000 }); suite.addFile('test/java/test-java-jndi-ldap-guard-checker.ts'); suite.run(failures => { process.exitCode = failures ? 1 : 0; });"
```

Tests cover parser-backed guard decisions, real sink matching and taint walking,
all built-in sink entries, per-argument suppression, unchanged input taint, finding
volume, registration anchors, rule parity, and full Java project analysis. Test
projects are created under `report/` and removed after the integration suite.
