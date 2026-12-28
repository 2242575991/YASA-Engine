import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { describe, it } from 'mocha'
import {
  analyzeJavaHeaderCors,
  preserveJavaHeaderConstructors,
} from '../../src/checker/taint/java/java-header-cors-guards'

const { Parser, LanguageType } = require('@ant-yasa/uast-parser-java-js')
const Checker = require('../../src/checker/taint/java/java-header-cors-guard-checker')
const REPO = path.resolve(__dirname, '../..')
const ARTIFACTS = path.join(REPO, 'logs/pr59-validation-artifacts')
const RULE_FILE = path.join(REPO, 'resource/example-rule-config/rule_config_java_header_cors_guard.json')
const ID = 'taint_flow_java_header_cors_guard'

function inspect(body: string, namespace = 'javax'): ReturnType<typeof analyzeJavaHeaderCors> {
  const code = `import ${namespace}.servlet.http.*;
import org.springframework.http.HttpHeaders;
import org.springframework.web.cors.CorsConfiguration;
import java.net.URLEncoder;
import java.util.UUID;
import java.util.Set;
class Example {
void check(HttpServletRequest request, HttpServletResponse response, HttpServletResponse other,
String input, String another, boolean flag, HttpHeaders headers) {
${body}
}
}`
  const ast = new Parser().parse(code, { language: LanguageType.LANG_JAVA, sourcefile: 'Example.java' })
  return analyzeJavaHeaderCors(ast)
}

function attributes(body: string, namespace = 'javax'): string[] {
  return [...inspect(body, namespace).diagnostics.values()].flat().map((item) => item.attribute)
}

describe('Java header / cookie / CORS guards', function () {
  this.timeout(30000)

  it('keeps the built-in fallback identical to the explicit example', () => {
    assert.deepStrictEqual(JSON.parse(fs.readFileSync(RULE_FILE, 'utf8')), [Checker.DEFAULT_JAVA_HEADER_CORS_RULE])
  })

  it('registers immediately after the required anchor and stays outside default packs', () => {
    const registry = JSON.parse(fs.readFileSync(path.join(REPO, 'resource/checker/checker-config.json'), 'utf8'))
    const position = registry.findIndex((item: any) => item.checkerId === ID)
    assert.strictEqual(registry[position - 1].checkerId, 'go-restful-entryPoints-collect-checker')
    assert.ok(!fs.readFileSync(path.join(REPO, 'resource/checker/checker-pack-config.json'), 'utf8').includes(ID))
  })

  const headerCases: [string, string, boolean][] = [
    ['raw input', 'String value = input;', false],
    ['both regex characters', String.raw`String value = input.replaceAll("[\\r\\n]", "");`, true],
    ['one regex character', String.raw`String value = input.replaceAll("[\\r]", "");`, false],
    ['newline replacement', String.raw`String value = input.replaceAll("[\\r\\n]", "\n");`, false],
    ['unused sanitizer', String.raw`input.replaceAll("[\\r\\n]", ""); String value = input;`, false],
    ['two replacements', String.raw`String value = input.replace("\r", "").replace("\n", "");`, true],
    ['one replacement', String.raw`String value = input.replace("\r", "");`, false],
    ['URL encoder', 'String value = URLEncoder.encode(input, "UTF-8");', true],
    ['integer parser', 'String value = Integer.toString(Integer.parseInt(input));', true],
    ['UUID parser', 'String value = UUID.fromString(input).toString();', true],
    ['String conversion', 'String value = String.valueOf(Integer.parseInt(input));', true],
    ['String conversion of raw input', 'String value = String.valueOf(input);', false],
    [
      'reject both with return',
      String.raw`String value = input; if (value.contains("\r") || value.contains("\n")) return;`,
      true,
    ],
    [
      'reject both with throw',
      String.raw`String value = input; if (value.contains("\r") || value.contains("\n")) throw new IllegalArgumentException();`,
      true,
    ],
    [
      'reject each separately',
      String.raw`String value = input; if (value.contains("\r")) return; if (value.contains("\n")) return;`,
      true,
    ],
    ['only one rejection', String.raw`String value = input; if (value.contains("\r")) return;`, false],
    [
      'AND rejection',
      String.raw`String value = input; if (value.contains("\r") && value.contains("\n")) return;`,
      false,
    ],
    [
      'literal backslash checks',
      String.raw`String value = input; if (value.contains("\\r") || value.contains("\\n")) return;`,
      false,
    ],
    [
      'nonterminating branch',
      String.raw`String value = input; if (value.contains("\r") || value.contains("\n")) { input = ""; }`,
      false,
    ],
    [
      'conditional return',
      String.raw`String value = input; if (value.contains("\r") || value.contains("\n")) { if (flag) return; }`,
      false,
    ],
    [
      'different value checked',
      String.raw`String value = input; if (another.contains("\r") || another.contains("\n")) return;`,
      false,
    ],
    [
      'alias checked',
      String.raw`String alias = input; if (alias.contains("\r") || alias.contains("\n")) return; String value = input;`,
      true,
    ],
    [
      'reassignment invalidates guard',
      String.raw`String value = input.replaceAll("[\\r\\n]", ""); value = another;`,
      false,
    ],
    [
      'one unsafe branch',
      String.raw`String value = input.replaceAll("[\\r\\n]", ""); if (flag) value = another;`,
      false,
    ],
  ]
  for (const [name, setup, expected] of headerCases) {
    it(`CRLF guard: ${name}`, () => {
      const facts = inspect(`${setup}\nresponse.setHeader("X-Value", value);`)
      assert.deepStrictEqual([...facts.safeArguments.values()], [[true, expected]])
    })
  }

  const cookieCases: [string, string, string[]][] = [
    ['sensitive defaults', 'Cookie cookie = new Cookie("session", input); response.addCookie(cookie);', ['CWE-614']],
    [
      'explicit Secure false',
      'Cookie cookie = new Cookie("theme", input); cookie.setSecure(false); response.addCookie(cookie);',
      ['CWE-614'],
    ],
    [
      'explicit HttpOnly false',
      'Cookie cookie = new Cookie("theme", input); cookie.setHttpOnly(false); response.addCookie(cookie);',
      ['CWE-614'],
    ],
    [
      'both flags true',
      'Cookie cookie = new Cookie("auth_token", input); cookie.setSecure(true); cookie.setHttpOnly(true); response.addCookie(cookie);',
      [],
    ],
    [
      'one flag missing',
      'Cookie cookie = new Cookie("JSESSIONID", input); cookie.setSecure(true); response.addCookie(cookie);',
      ['CWE-614'],
    ],
    ['nonsensitive defaults', 'Cookie cookie = new Cookie("theme", input); response.addCookie(cookie);', []],
    [
      'alias flags',
      'Cookie cookie = new Cookie("token", input); Cookie alias = cookie; alias.setSecure(true); alias.setHttpOnly(true); response.addCookie(cookie);',
      [],
    ],
    [
      'flags applied too late',
      'Cookie cookie = new Cookie("session", input); response.addCookie(cookie); cookie.setSecure(true); cookie.setHttpOnly(true);',
      ['CWE-614'],
    ],
    [
      'flags on another cookie',
      'Cookie cookie = new Cookie("session", input); Cookie second = new Cookie("theme", input); second.setSecure(true); second.setHttpOnly(true); response.addCookie(cookie);',
      ['CWE-614'],
    ],
    [
      'flag reset',
      'Cookie cookie = new Cookie("session", input); cookie.setSecure(true); cookie.setHttpOnly(true); cookie.setSecure(false); response.addCookie(cookie);',
      ['CWE-614'],
    ],
    [
      'conditional protection',
      'Cookie cookie = new Cookie("session", input); if (flag) { cookie.setSecure(true); cookie.setHttpOnly(true); } response.addCookie(cookie);',
      ['CWE-614'],
    ],
    ['not added to response', 'Cookie cookie = new Cookie("session", input);', []],
  ]
  for (const namespace of ['javax', 'jakarta']) {
    for (const [name, body, expected] of cookieCases)
      it(`${namespace} cookie: ${name}`, () => assert.deepStrictEqual(attributes(body, namespace), expected))
  }

  const corsCases: [string, string, string[]][] = [
    [
      'wildcard then credentials',
      'response.setHeader("Access-Control-Allow-Origin", "*"); response.setHeader("Access-Control-Allow-Credentials", "true");',
      ['CWE-942'],
    ],
    [
      'credentials then wildcard',
      'response.setHeader("Access-Control-Allow-Credentials", "true"); response.addHeader("Access-Control-Allow-Origin", "*");',
      ['CWE-942'],
    ],
    [
      'reflected Origin',
      'String origin = request.getHeader("Origin"); response.setHeader("Access-Control-Allow-Origin", origin); response.setHeader("Access-Control-Allow-Credentials", "true");',
      ['CWE-942'],
    ],
    ['no credentials', 'response.setHeader("Access-Control-Allow-Origin", "*");', []],
    [
      'credentials false',
      'response.setHeader("Access-Control-Allow-Origin", "*"); response.setHeader("Access-Control-Allow-Credentials", "false");',
      [],
    ],
    [
      'exact constant',
      'response.setHeader("Access-Control-Allow-Origin", "https://app.example.com"); response.setHeader("Access-Control-Allow-Credentials", "true");',
      [],
    ],
    [
      'separate responses',
      'response.setHeader("Access-Control-Allow-Origin", "*"); other.setHeader("Access-Control-Allow-Credentials", "true");',
      [],
    ],
    [
      'opposite branches',
      'if (flag) response.setHeader("Access-Control-Allow-Origin", "*"); else response.setHeader("Access-Control-Allow-Credentials", "true");',
      [],
    ],
    [
      'allowlist positive branch',
      'String origin = request.getHeader("Origin"); if (Set.of("https://app.example.com").contains(origin)) { response.setHeader("Access-Control-Allow-Origin", origin); response.setHeader("Access-Control-Allow-Credentials", "true"); }',
      [],
    ],
    [
      'allowlist rejection',
      'String origin = request.getHeader("Origin"); if (!Set.of("https://app.example.com").contains(origin)) return; response.setHeader("Access-Control-Allow-Origin", origin); response.setHeader("Access-Control-Allow-Credentials", "true");',
      [],
    ],
    [
      'dynamic allowlist',
      'String origin = request.getHeader("Origin"); if (Set.of(input).contains(origin)) { response.setHeader("Access-Control-Allow-Origin", origin); response.setHeader("Access-Control-Allow-Credentials", "true"); }',
      ['CWE-942'],
    ],
    [
      'suffix check',
      'String origin = request.getHeader("Origin"); if (origin.endsWith("example.com")) { response.setHeader("Access-Control-Allow-Origin", origin); response.setHeader("Access-Control-Allow-Credentials", "true"); }',
      ['CWE-942'],
    ],
    [
      'Spring configuration',
      'CorsConfiguration cors = new CorsConfiguration(); cors.addAllowedOrigin("*"); cors.setAllowCredentials(true);',
      ['CWE-942'],
    ],
    [
      'Spring configuration reversed',
      'CorsConfiguration cors = new CorsConfiguration(); cors.setAllowCredentials(true); cors.addAllowedOrigin("*");',
      ['CWE-942'],
    ],
    [
      'Spring configuration safe',
      'CorsConfiguration cors = new CorsConfiguration(); cors.addAllowedOrigin("https://app.example.com"); cors.setAllowCredentials(true);',
      [],
    ],
    [
      'Spring configuration false',
      'CorsConfiguration cors = new CorsConfiguration(); cors.addAllowedOrigin("*"); cors.setAllowCredentials(false);',
      [],
    ],
    [
      'HttpHeaders',
      'headers.set("Access-Control-Allow-Origin", "*"); headers.add("Access-Control-Allow-Credentials", "true");',
      ['CWE-942'],
    ],
  ]
  for (const [name, body, expected] of corsCases)
    it(`CORS: ${name}`, () => assert.deepStrictEqual(attributes(body), expected))

  it('does not repeat CORS findings for an unrelated later header', () => {
    assert.deepStrictEqual(
      attributes(
        'response.setHeader("Access-Control-Allow-Origin", "*"); response.setHeader("Access-Control-Allow-Credentials", "true"); response.setHeader("X-Value", "constant");'
      ),
      ['CWE-942']
    )
  })

  it('rejects a wildcard in an otherwise constant allowlist', () => {
    assert.deepStrictEqual(
      attributes(
        'String origin = request.getHeader("Origin"); if (Set.of("https://app.example.com", "*").contains(origin)) { response.setHeader("Access-Control-Allow-Origin", origin); response.setHeader("Access-Control-Allow-Credentials", "true"); }'
      ),
      ['CWE-942']
    )
  })

  it('does not treat a later allowlist as an earlier Origin guard', () => {
    assert.deepStrictEqual(
      attributes(
        'String origin = request.getHeader("Origin"); response.setHeader("Access-Control-Allow-Origin", origin); if (!Set.of("https://app.example.com").contains(origin)) return; response.setHeader("Access-Control-Allow-Credentials", "true");'
      ),
      ['CWE-942']
    )
  })

  it('accepts a local immutable constant allowlist', () => {
    assert.deepStrictEqual(
      attributes(
        'Set<String> allowed = Set.of("https://app.example.com"); String origin = request.getHeader("Origin"); if (!allowed.contains(origin)) return; response.setHeader("Access-Control-Allow-Origin", origin); response.setHeader("Access-Control-Allow-Credentials", "true");'
      ),
      []
    )
  })

  it('preserves constructor methods by AST identity across cloned closures', () => {
    const method = { type: 'FunctionDefinition' }
    const cache = new Map<any, any>()
    const old = { ast: { node: method } }
    cache.set(old, false)
    const methods = new WeakSet<object>([method])
    preserveJavaHeaderConstructors(cache, methods)
    assert.strictEqual(cache.has({ ast: { node: method } }), true)
    assert.strictEqual(cache.get({ ast: { node: method } }), true)
    assert.strictEqual(cache.get(old), true)
    const other = { ast: { node: { type: 'FunctionDefinition' } } }
    cache.set(other, false)
    assert.strictEqual(cache.get(other), false)
    assert.strictEqual(cache.has({ ast: { node: { type: 'FunctionDefinition' } } }), false)
  })
})

const CLI_FIXTURE = String.raw`package sample;
import javax.servlet.http.*;
import org.springframework.http.HttpHeaders;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.bind.annotation.*;
import java.net.URLEncoder;
import java.util.UUID;
import java.util.Set;
@RestController
public class HeaderCases {
@GetMapping("/raw")
public void raw(HttpServletRequest request, HttpServletResponse response) {
  response.setHeader("X-Value", request.getParameter("value"));
}
@GetMapping("/name")
public void headerName(HttpServletRequest request, HttpServletResponse response) {
  response.addHeader(request.getParameter("name"), "constant");
}
@GetMapping("/headers")
public void springHeaders(HttpServletRequest request) {
  HttpHeaders headers = new HttpHeaders();
  headers.add("X-Value", request.getParameter("value"));
}
@GetMapping("/cookie")
public void cookie(HttpServletRequest request, HttpServletResponse response) {
  Cookie cookie = new Cookie("session", request.getParameter("token"));
  response.addCookie(cookie);
}
@GetMapping("/wildcard")
public void wildcard(HttpServletResponse response) {
  response.setHeader("Access-Control-Allow-Origin", "*");
  response.setHeader("Access-Control-Allow-Credentials", "true");
}
@GetMapping("/reflected")
public void reflected(HttpServletRequest request, HttpServletResponse response) {
  String origin = request.getHeader("Origin");
  response.setHeader("Access-Control-Allow-Origin", origin);
  response.setHeader("Access-Control-Allow-Credentials", "true");
}
@GetMapping("/configuration")
public void configuration() {
  CorsConfiguration config = new CorsConfiguration();
  config.addAllowedOrigin("*");
  config.setAllowCredentials(true);
}
@GetMapping("/safe-strip")
public void safeStrip(HttpServletRequest request, HttpServletResponse response) {
  String value = request.getParameter("value").replaceAll("[\\r\\n]", "");
  response.setHeader("X-Value", value);
}
@GetMapping("/safe-reject")
public void safeReject(HttpServletRequest request, HttpServletResponse response) {
  String value = request.getParameter("value");
  if (value.contains("\r") || value.contains("\n")) return;
  response.setHeader("X-Value", value);
}
@GetMapping("/safe-encode")
public void safeEncode(HttpServletRequest request, HttpServletResponse response) {
  String value = URLEncoder.encode(request.getParameter("value"), "UTF-8");
  response.setHeader("X-Value", value);
}
@GetMapping("/safe-cookie")
public void safeCookie(HttpServletRequest request, HttpServletResponse response) {
  Cookie cookie = new Cookie("session", request.getParameter("token"));
  cookie.setSecure(true);
  cookie.setHttpOnly(true);
  response.addCookie(cookie);
}
@GetMapping("/safe-origin")
public void safeOrigin(HttpServletRequest request, HttpServletResponse response) {
  String origin = request.getHeader("Origin");
  if (!Set.of("https://app.example.com").contains(origin)) return;
  response.setHeader("Access-Control-Allow-Origin", origin);
  response.setHeader("Access-Control-Allow-Credentials", "true");
}
@GetMapping("/jakarta")
public void jakarta(jakarta.servlet.http.HttpServletRequest request, jakarta.servlet.http.HttpServletResponse response) {
  response.addHeader("X-Jakarta", request.getParameter("value"));
  jakarta.servlet.http.Cookie cookie = new jakarta.servlet.http.Cookie("auth", "constant");
  cookie.setSecure(false);
  response.addCookie(cookie);
}
@GetMapping("/http-only")
public void httpOnly(HttpServletResponse response) {
  Cookie cookie = new Cookie("theme", "constant");
  cookie.setHttpOnly(false);
  response.addCookie(cookie);
}
@GetMapping("/set")
public void headerSet(HttpServletRequest request) {
  HttpHeaders headers = new HttpHeaders();
  headers.set("X-Set", request.getParameter("value"));
}
@GetMapping("/bad-guard")
public void badGuard(HttpServletRequest request, HttpServletResponse response) {
  String value = request.getParameter("value");
  if (value.contains("\r")) return;
  response.setHeader("X-Partial", value);
}
@GetMapping("/safe-parsers")
public void safeParsers(HttpServletRequest request, HttpServletResponse response) {
  String number = Integer.toString(Integer.parseInt(request.getParameter("number")));
  String identifier = UUID.fromString(request.getParameter("identifier")).toString();
  response.setHeader("X-Number", number);
  response.setHeader("X-Identifier", identifier);
}
}`

describe('Java header / cookie / CORS real CLI', function () {
  this.timeout(240000)
  for (const analyzer of ['JavaAnalyzer', 'SpringAnalyzer']) {
    it(`${analyzer}: exact SARIF 2.1.0 fallback / ruleConfigFile parity and guard precision`, () => {
      const source = path.join(ARTIFACTS, 'fixture')
      fs.mkdirSync(source, { recursive: true })
      fs.writeFileSync(path.join(source, 'HeaderCases.java'), CLI_FIXTURE)
      const reports: any[] = []
      for (const explicit of [false, true]) {
        const label = `${analyzer}-${explicit ? 'explicit' : 'fallback'}`
        const report = path.join(ARTIFACTS, label)
        const args = [
          '--require',
          'tsx/cjs',
          path.join(REPO, 'src/main.ts'),
          source,
          '--analyzer',
          analyzer,
          '--checkerIds',
          ID,
          '--report',
          report,
          '--incremental',
          'force',
          '--intermediate-dir',
          path.join(ARTIFACTS, `${label}-cache`),
          '--workerCount',
          '1',
          ...(explicit ? ['--ruleConfigFile', RULE_FILE] : []),
        ]
        const run = spawnSync(process.execPath, args, {
          cwd: REPO,
          encoding: 'utf8',
          timeout: 110000,
          maxBuffer: 16 * 1024 * 1024,
        })
        fs.writeFileSync(path.join(ARTIFACTS, `${label}.log`), `${run.stdout || ''}\n${run.stderr || ''}`)
        assert.ifError(run.error)
        assert.strictEqual(run.status, 0, `${label}: see logs/pr59-validation-artifacts/${label}.log`)
        assert.ok(
          !/Error occur|an error occurred|TypeError:|Exception:/.test(`${run.stdout}\n${run.stderr}`),
          `${label}: analyzer reported an internal error`
        )
        const sarif = JSON.parse(fs.readFileSync(path.join(report, 'report.sarif'), 'utf8'))
        assert.strictEqual(sarif.version, '2.1.0')
        reports.push(sarif)
      }
      assert.deepStrictEqual(reports[0], reports[1], 'The full SARIF report must match exactly, without normalization')
      const results = reports[0].runs[0].results
      const lines = CLI_FIXTURE.split('\n')
      const lineOf = (snippet: string): number => lines.findIndex((line) => line.trim() === snippet) + 1
      const expected = [
        ['CWE-113', lineOf('response.setHeader("X-Value", request.getParameter("value"));')],
        ['CWE-113', lineOf('response.addHeader(request.getParameter("name"), "constant");')],
        ['CWE-113', lineOf('headers.add("X-Value", request.getParameter("value"));')],
        ['CWE-614', lineOf('response.addCookie(cookie);')],
        ['CWE-942', lineOf('response.setHeader("Access-Control-Allow-Credentials", "true");')],
        ['CWE-113', lineOf('response.setHeader("Access-Control-Allow-Origin", origin);')],
        [
          'CWE-942',
          lines.findIndex(
            (line, index) =>
              index > lineOf('public void reflected(HttpServletRequest request, HttpServletResponse response) {') &&
              line.trim() === 'response.setHeader("Access-Control-Allow-Credentials", "true");'
          ) + 1,
        ],
        ['CWE-942', lineOf('config.setAllowCredentials(true);')],
        ['CWE-113', lineOf('response.addHeader("X-Jakarta", request.getParameter("value"));')],
        [
          'CWE-614',
          lines.findIndex(
            (line, index) =>
              index >
                lineOf(
                  'public void jakarta(jakarta.servlet.http.HttpServletRequest request, jakarta.servlet.http.HttpServletResponse response) {'
                ) && line.trim() === 'response.addCookie(cookie);'
          ) + 1,
        ],
        [
          'CWE-614',
          lines.findIndex(
            (line, index) =>
              index > lineOf('public void httpOnly(HttpServletResponse response) {') &&
              line.trim() === 'response.addCookie(cookie);'
          ) + 1,
        ],
        ['CWE-113', lineOf('headers.set("X-Set", request.getParameter("value"));')],
        ['CWE-113', lineOf('response.setHeader("X-Partial", value);')],
      ].sort()
      const actual = results
        .map((result: any) => [result.sinkInfo.sinkAttribute[0], result.locations[0].physicalLocation.region.startLine])
        .sort()
      assert.deepStrictEqual(actual, expected)
      assert.ok(results.length > 10, 'All distinct sites must be reported, without a ten-finding cap')
      for (const result of results) {
        const steps = result.codeFlows[0].threadFlows[0].locations
        assert.ok(steps.length >= 2)
        assert.ok(steps[0].location.physicalLocation.region.snippet.text.includes('SOURCE:'))
        assert.ok(steps[steps.length - 1].location.physicalLocation.region.snippet.text.includes('SINK:'))
        assert.ok(result.locations[0].physicalLocation.nodeHash)
      }
    })
  }
})
