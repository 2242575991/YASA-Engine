# Java HTTP header, cookie and CORS guards

`taint_flow_java_header_cors_guard` is an opt-in checker for `JavaAnalyzer` and
`SpringAnalyzer`. It reports HTTP response header injection (CWE-113), insecure
servlet cookies (CWE-614), and credentialed CORS with overly permissive origins
(CWE-942). It is registered immediately after
`go-restful-entryPoints-collect-checker`; no default checker pack is changed.

## Run

From the repository root, with dependencies installed:

```sh
npx tsx src/main.ts ./java-project \
  --analyzer JavaAnalyzer \
  --checkerIds taint_flow_java_header_cors_guard \
  --report ./report/java-header-cors
```

Use `--analyzer SpringAnalyzer` for the Spring analyzer. To supply the equivalent
explicit rule configuration, add:

```sh
--ruleConfigFile resource/example-rule-config/rule_config_java_header_cors_guard.json
```

Without a matching rule block, the checker installs its built-in defaults into the
active rules so the analyzer's pruning sees the same sources and sinks. An explicit
matching block is authoritative, including an empty sink list. The example and
built-in defaults are compared as complete data structures in the tests.

## Findings and guards

| Attribute | Reported pattern                                                                                                                                                                       | Suppression                                                                                                  |
| --------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------ |
| CWE-113   | Tainted header name or value passed to servlet `addHeader` / `setHeader` or Spring `HttpHeaders.add` / `set`                                                                           | Remove both CR and LF, reject both characters on all continuing branches, or use a recognized encoder/parser |
| CWE-614   | A `javax.servlet.http.Cookie` or `jakarta.servlet.http.Cookie` is passed to `addCookie` with an explicit false protection flag, or a sensitive name without both protection flags true | `setSecure(true)` and `setHttpOnly(true)` before `addCookie`                                                 |
| CWE-942   | Wildcard or reflected request Origin paired with credentials on the same response, or wildcard Spring `CorsConfiguration` with credentials                                             | Exact constant Origin allowlist; an exact fixed origin; or no enabled credentials                            |

Sensitive cookie names contain `auth`, `sess` / `session`, `token`, or `jwt`,
case-insensitively; this includes `JSESSIONID`. Unprotected presentation cookies
such as `theme` are not reported merely for using defaults. An explicit false
Secure or HttpOnly flag is reported for any cookie name. HttpOnly findings are
included in this checker's CWE-614 policy; CWE-1004 is the more specific taxonomy
for HttpOnly alone.

Recognized CRLF-safe values include:

```java
String clean = value.replaceAll("[\\r\\n]", "");
String alsoClean = value.replace("\r", "").replace("\n", "");
String encoded = java.net.URLEncoder.encode(value, "UTF-8");
String number = Integer.toString(Integer.parseInt(value));
String identifier = java.util.UUID.fromString(value).toString();
```

An early rejection must cover both characters. A check that only logs, checks a
different value, checks only one character, or uses an AND condition does not prove
that the value is safe. A later assignment invalidates the old value's guard.

```java
if (value.contains("\r") || value.contains("\n")) {
  throw new IllegalArgumentException();
}
response.setHeader("X-Value", value);
```

The exact allowlist form supports direct `Set.of(...)` and a local variable holding
that immutable set. Its entries must all be constant HTTP(S) origins, without
wildcards, paths, credentials or whitespace. The allowlist must control the
continuing branch that writes the reflected origin:

```java
String origin = request.getHeader("Origin");
if (!java.util.Set.of("https://app.example.com").contains(origin)) {
  return;
}
response.setHeader("Access-Control-Allow-Origin", origin);
response.setHeader("Access-Control-Allow-Credentials", "true");
```

Suffix, substring, regular-expression and dynamic-set checks do not establish an
exact allowlist. URL encoding proves CRLF safety but is not an Origin allowlist.

## Analysis and report boundaries

Header taint propagation and SOURCE/SINK traces use the existing Java engine.
Cookie/CORS configuration facts and guard proofs use a checker-local, ordered UAST
walk of each method. Object aliases share flag and header state within a branch;
different response objects and opposite branches are kept separate. A protection
write after a sink does not suppress the earlier finding. CORS is reported at the
call that completes the unsafe origin/credentials pair.

The checker supports qualified names, explicit imports and framework wildcard
imports. When the engine retains a short parameter type, checker-local matching
uses the qualified type established by the imports. Constructor-bearing and
recognized sink-bearing methods remain reachable through a per-analyzer pruning
cache adapter keyed by the original `FunctionDefinition` object. Its `has` and
`get` methods recognize cloned entrypoint closures that share that AST. Shared
analyzer source files are unchanged.

Reports use the engine's SARIF 2.1.0 format. Each header sink/weakness has one
representative valid taint trace; cookie and CORS findings include configuration
evidence and a terminal sink. Findings at distinct sink sites are not capped.
The regression suite compares complete fallback and explicit SARIF objects on
both analyzers without removing fields or normalizing the reports.

Configuration state and guard proofs are method-local. They do not establish
cross-method cookie flag or CORS configuration invariants, model servlet container
defaults, or infer the contents of a runtime allowlist. Loops, catches and switches
do not establish guard proofs for subsequent statements. This checker identifies
source-level risky configurations; it does not test server behavior or browser
enforcement of a particular CORS response.

## Tests

```sh
npx mocha --require tsx/cjs test/java/test-java-header-cors-guard-checker.ts
npx tsc --noEmit
npx tsc -p tsconfig.change-impact.json --noEmit
```

The tests parse Java code with the real UAST parser and run isolated CLI subprocesses
for both analyzers. Fixtures, reports, intermediate caches and CLI logs are written
under the gitignored `logs/pr59-validation-artifacts` directory. No Java enum
declarations are used in CLI fixtures.

On Node versions that cannot load the shared Mocha CLI's legacy yargs entrypoint,
run Mocha programmatically with the same TypeScript loader:

```sh
node --require tsx/cjs -e "const Mocha = require('mocha'); const m = new Mocha(); m.addFile('test/java/test-java-header-cors-guard-checker.ts'); m.run(n => { process.exitCode = n ? 1 : 0; });"
```

## 中文说明

此检查器需通过 `--checkerIds taint_flow_java_header_cors_guard` 显式启用，同时支持
JavaAnalyzer 和 SpringAnalyzer，不修改默认规则包。它检测响应头名称或值的污点流、
敏感 Cookie 缺少保护或显式关闭保护，以及同一响应或 Spring CORS 配置上的宽松来源与凭据组合。

安全抑制要求在当前执行路径上证明：同时移除或拒绝 CR/LF；Cookie 添加前同时设置
Secure 和 HttpOnly；或使用仅包含固定精确来源的 `Set.of(...).contains(origin)` 白名单。
单字符检查、后置保护、其他对象上的保护、动态白名单和域名后缀匹配均不作为充分证据。
配置状态与保护证明限于单个方法，跨方法配置和运行时白名单需要人工复核。

示例 JSON 与内置回退配置保持一致；测试对两个分析器分别比较完整 SARIF 2.1.0 报告，
并保留 SOURCE/SINK、源码位置和节点标识等信息。测试产物保存在已被 Git 忽略的日志目录。
