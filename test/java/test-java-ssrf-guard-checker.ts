import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { before, describe, it } from 'mocha'
import {
  JavaSsrfGuardAnalysis,
  javaSsrfName,
  walkJavaSsrfAst,
  type JavaSsrfNode,
} from '../../src/checker/taint/java/java-ssrf-guards'

const JavaAstBuilder = require('../../src/engine/parser/java/java-ast-builder')
const ROOT = path.resolve(__dirname, '../..')
const ARTIFACTS = path.join(ROOT, 'logs/pr44-validation-artifacts')
const CHECKER_ID = 'taint_flow_java_ssrf_guard'
const RULES = require('../../resource/example-rule-config/rule_config_java_ssrf_guard.json')
const IMPORTS = `
import java.net.URI;
import java.net.URL;
import java.net.InetAddress;
import java.net.HttpURLConnection;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.Map;
import java.util.UUID;
import java.net.http.HttpRequest;
import java.net.http.HttpClient;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.client.methods.HttpPost;
import org.apache.http.impl.client.HttpClients;
import org.apache.http.impl.client.CloseableHttpClient;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.reactive.function.client.WebClient;
import javax.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
`
const SCHEME = '"https".equalsIgnoreCase(uri.getScheme())'
const HOST = 'Set.of("api.example.com").contains(uri.getHost())'
const USERINFO = 'uri.getUserInfo() == null'
const PARSE = 'URI uri = URI.create(raw);'
const GUARD = `if (!(${SCHEME} && ${HOST} && ${USERINFO})) throw new SecurityException();`
const ADDRESS_METHODS = [
  'isLoopbackAddress',
  'isSiteLocalAddress',
  'isLinkLocalAddress',
  'isAnyLocalAddress',
  'isMulticastAddress',
]
const DNS = `for (InetAddress address : InetAddress.getAllByName(uri.getHost())) {
  if (${ADDRESS_METHODS.map((method) => `address.${method}()`).join(' || ')}) throw new SecurityException();
}`
const DNS_GUARD = `${PARSE} if (!(${SCHEME})) throw new SecurityException(); ${DNS}`

function attachParents(ast: JavaSsrfNode): void {
  const seen = new Set<object>()
  const walk = (value: any, parent?: JavaSsrfNode): void => {
    if (!value || typeof value !== 'object' || seen.has(value)) return
    seen.add(value)
    if (Array.isArray(value)) {
      value.forEach((child) => walk(child, parent))
      return
    }
    if (!value.type) return
    for (const [key, child] of Object.entries(value)) {
      if (!['parent', '_meta', 'loc'].includes(key)) walk(child, value)
    }
    value.parent = parent
  }
  walk(ast)
}

function parse(body: string, extra = '', imports = IMPORTS): JavaSsrfNode {
  const code = `${imports}\nclass GuardFixture {
  void check(String raw, String other, boolean flag, RestTemplate rest, HttpClient client,
    HttpRequest.Builder requestBuilder, okhttp3.Request.Builder ok,
    WebClient.RequestHeadersUriSpec web) throws Exception {
    ${body}
  }
}\n${extra}`
  const ast = JavaAstBuilder.parseSingleFile(code, { sourcefile: 'GuardFixture.java' })
  assert.strictEqual(ast?.type, 'CompileUnit', 'fixture must be a real parsed Java AST')
  attachParents(ast)
  return ast
}

function guarded(body: string, selector = 'HttpGet', extra = '', imports = IMPORTS): boolean[] {
  const ast = parse(body, extra, imports)
  const analysis = new JavaSsrfGuardAnalysis()
  const result: boolean[] = []
  walkJavaSsrfAst(ast, (node) => {
    if (
      (node.type === 'NewExpression' && javaSsrfName(node.callee).split('.').pop() === selector) ||
      (node.type === 'CallExpression' && node.callee?.property?.name === selector)
    )
      result.push(analysis.isGuarded(node))
  })
  assert.ok(result.length, `no ${selector} sink found`)
  return result
}

function expectGuard(body: string, safe: boolean, selector = 'HttpGet', extra = '', imports = IMPORTS): void {
  const actual = guarded(body, selector, extra, imports)
  assert.deepStrictEqual(
    actual,
    actual.map(() => safe),
    body
  )
}

describe('Java SSRF: parsed exact-host dominance and value identity', () => {
  const hosts = [
    '"api.example.com".equals(uri.getHost())',
    '"api.example.com".equalsIgnoreCase(uri.getHost())',
    'uri.getHost().equalsIgnoreCase("api.example.com")',
    'Set.of("api.example.com").contains(uri.getHost())',
    'Set.of("api.example.com", "cdn.example.com").contains(uri.getHost())',
    'Map.of("api.example.com", "api", "cdn.example.com", "cdn").containsKey(uri.getHost())',
    '("api.example.com".equals(uri.getHost()) || "cdn.example.com".equals(uri.getHost()))',
  ]
  const schemes = [
    '"https".equals(uri.getScheme())',
    'uri.getScheme().equalsIgnoreCase("HTTPS")',
    '("http".equals(uri.getScheme()) || "https".equals(uri.getScheme()))',
    'Set.of("http", "https").contains(uri.getScheme())',
  ]
  for (const [hostIndex, host] of hosts.entries()) {
    for (const [schemeIndex, scheme] of schemes.entries()) {
      for (const style of ['reject', 'accept', 'sequential']) {
        it(`proves host ${hostIndex + 1}, scheme ${schemeIndex + 1}, ${style}`, () => {
          const condition = `${scheme} && ${host} && ${USERINFO}`
          const body =
            style === 'reject'
              ? `if (!(${condition})) throw new SecurityException(); new HttpGet(raw);`
              : style === 'accept'
                ? `if (${condition}) { new HttpGet(raw); }`
                : `if (!(${scheme})) return; if (!(${host})) return; if (uri.getUserInfo() != null) return; new HttpGet(raw);`
          expectGuard(`${PARSE} ${body}`, true)
        })
      }
    }
  }

  const unsafe: Array<[string, string]> = [
    ['no guard', 'new HttpGet(raw);'],
    ['scheme only', `${PARSE} if (!(${SCHEME})) return; new HttpGet(raw);`],
    ['host only', `${PARSE} if (!(${HOST})) return; new HttpGet(raw);`],
    ['missing userinfo rejection', `${PARSE} if (!(${SCHEME} && ${HOST})) return; new HttpGet(raw);`],
    ['weak prefix', 'if (!raw.startsWith("https://api.example.com")) return; new HttpGet(raw);'],
    [
      'weak suffix',
      `${PARSE} if (!(${SCHEME} && uri.getHost().endsWith("example.com") && ${USERINFO})) return; new HttpGet(raw);`,
    ],
    [
      'host contains',
      `${PARSE} if (!(${SCHEME} && uri.getHost().contains("api.example.com") && ${USERINFO})) return; new HttpGet(raw);`,
    ],
    ['raw regex', 'if (!raw.matches("https://api.example.com.*")) return; new HttpGet(raw);'],
    [
      'file scheme',
      `${PARSE} if (!("file".equals(uri.getScheme()) && ${HOST} && ${USERINFO})) return; new HttpGet(raw);`,
    ],
    [
      'gopher scheme',
      `${PARSE} if (!("gopher".equals(uri.getScheme()) && ${HOST} && ${USERINFO})) return; new HttpGet(raw);`,
    ],
    [
      'ftp scheme',
      `${PARSE} if (!("ftp".equals(uri.getScheme()) && ${HOST} && ${USERINFO})) return; new HttpGet(raw);`,
    ],
    [
      'mixed scheme allowlist',
      `${PARSE} if (!(Set.of("https", "ftp").contains(uri.getScheme()) && ${HOST} && ${USERINFO})) return; new HttpGet(raw);`,
    ],
    [
      'scheme prefix',
      `${PARSE} if (!(uri.getScheme().startsWith("http") && ${HOST} && ${USERINFO})) return; new HttpGet(raw);`,
    ],
    [
      'host prefix',
      `${PARSE} if (!(${SCHEME} && uri.getHost().startsWith("api.example.com") && ${USERINFO})) return; new HttpGet(raw);`,
    ],
    [
      'dynamic allowlist',
      `${PARSE} if (!(${SCHEME} && Set.of(other).contains(uri.getHost()) && ${USERINFO})) return; new HttpGet(raw);`,
    ],
    [
      'mixed allowlist',
      `${PARSE} if (!(${SCHEME} && Set.of("api.example.com", other).contains(uri.getHost()) && ${USERINFO})) return; new HttpGet(raw);`,
    ],
    [
      'wildcard host',
      `${PARSE} if (!(${SCHEME} && Set.of("*.example.com").contains(uri.getHost()) && ${USERINFO})) return; new HttpGet(raw);`,
    ],
    [
      'origin in host allowlist',
      `${PARSE} if (!(${SCHEME} && Set.of("https://api.example.com").contains(uri.getHost()) && ${USERINFO})) return; new HttpGet(raw);`,
    ],
    ['negative host comparison', `${PARSE} if (!(${SCHEME} && !(${HOST}) && ${USERINFO})) return; new HttpGet(raw);`],
    [
      'Java reference equality',
      `${PARSE} if (!(${SCHEME} && uri.getHost() == "api.example.com" && ${USERINFO})) return; new HttpGet(raw);`,
    ],
    ['nonterminating guard', `${PARSE} if (!(${SCHEME} && ${HOST} && ${USERINFO})) log(raw); new HttpGet(raw);`],
    ['empty rejecting branch', `${PARSE} if (!(${SCHEME} && ${HOST} && ${USERINFO})) {} new HttpGet(raw);`],
    ['late guard', `${PARSE} new HttpGet(raw); ${GUARD}`],
    ['other parsed value', `URI uri = URI.create(other); ${GUARD} new HttpGet(raw);`],
    ['raw reassigned', `${PARSE} ${GUARD} raw = other; new HttpGet(raw);`],
    ['parsed value reassigned before guard', `${PARSE} uri = URI.create(other); ${GUARD} new HttpGet(raw);`],
    ['different sink value', `${PARSE} ${GUARD} new HttpGet(other);`],
    [
      'mixed host provenance',
      `${PARSE} URI second = URI.create(other); if (!(${SCHEME} && Set.of("api.example.com").contains(second.getHost()) && ${USERINFO})) return; new HttpGet(raw);`,
    ],
    [
      'mixed scheme provenance',
      `${PARSE} URI second = URI.create(other); if (!("https".equals(second.getScheme()) && ${HOST} && ${USERINFO})) return; new HttpGet(raw);`,
    ],
    [
      'mixed userinfo provenance',
      `${PARSE} URI second = URI.create(other); if (!(${SCHEME} && ${HOST} && second.getUserInfo() == null)) return; new HttpGet(raw);`,
    ],
    ['guard in unrelated branch', `${PARSE} if (flag) { ${GUARD} } new HttpGet(raw);`],
    ['accept or bypass', `${PARSE} if ((${SCHEME} && ${HOST} && ${USERINFO}) || flag) new HttpGet(raw);`],
    ['caught rejection', `${PARSE} try { ${GUARD} } catch (Exception e) {} new HttpGet(raw);`],
    ['loop may not run', `${PARSE} while (flag) { ${GUARD} } new HttpGet(raw);`],
    [
      'switch without default',
      `${PARSE} if (!(${SCHEME} && ${USERINFO})) return; switch(uri.getHost()) { case "api.example.com": break; } new HttpGet(raw);`,
    ],
    [
      'nonterminating switch default',
      `${PARSE} if (!(${SCHEME} && ${USERINFO})) return; switch(uri.getHost()) { case "api.example.com": break; default: log(raw); } new HttpGet(raw);`,
    ],
    [
      'switch dynamic discriminant',
      `${PARSE} if (!(${SCHEME} && ${USERINFO})) return; switch(other) { case "api.example.com": break; default: return; } new HttpGet(raw);`,
    ],
    [
      'host variable reassigned',
      `${PARSE} String host = uri.getHost(); host = other; if (!(${SCHEME} && Set.of("api.example.com").contains(host) && ${USERINFO})) return; new HttpGet(raw);`,
    ],
    ['URI resolve changes authority', `${PARSE} ${GUARD} new HttpGet(uri.resolve(other));`],
    [
      'late map reassignment',
      `${PARSE} Map<String,String> allowed = Map.of("api.example.com", "api"); allowed = external; if (!(${SCHEME} && allowed.containsKey(uri.getHost()) && ${USERINFO})) return; new HttpGet(raw);`,
    ],
  ]
  for (const [name, body] of unsafe) it(`reports ${name}`, () => expectGuard(body, false))
  for (const value of [
    'https://api.example.com.evil.invalid/',
    'https://api.example.com@evil.invalid/',
    'file:///etc/hosts',
  ]) {
    it(`does not treat a weak-prefix check as a guard for ${value}`, () => {
      expectGuard(
        `String checked = raw; if (!checked.startsWith("https://api.example.com")) return; new HttpGet(checked);`,
        false
      )
    })
  }

  it('preserves a checked immutable string alias', () =>
    expectGuard(`${PARSE} String alias = raw; ${GUARD} raw = other; new HttpGet(alias);`, true))
  it('preserves parsed URI serialization', () =>
    expectGuard(`${PARSE} ${GUARD} new HttpGet(uri.toASCIIString());`, true))
  it('proves parsed new URI', () => expectGuard(`URI uri = new URI(raw); ${GUARD} new HttpGet(raw);`, true))
  it('proves URL protocol and exact host', () =>
    expectGuard(
      `URL uri = new URL(raw); if (!("https".equals(uri.getProtocol()) && ${HOST} && ${USERINFO})) return; new HttpGet(raw);`,
      true
    ))
  it('proves a host switch with a rejecting default', () =>
    expectGuard(
      `${PARSE} if (!(${SCHEME} && ${USERINFO})) return; switch(uri.getHost()) { case "api.example.com": case "cdn.example.com": break; default: throw new SecurityException(); } new HttpGet(raw);`,
      true
    ))
  it('proves a scheme switch with a rejecting default', () =>
    expectGuard(
      `${PARSE} if (!(${HOST} && ${USERINFO})) return; switch(uri.getScheme()) { case "http": case "https": break; default: return; } new HttpGet(raw);`,
      true
    ))
  it('proves a local immutable Set.of value', () =>
    expectGuard(
      `${PARSE} Set<String> allowed = Set.of("api.example.com"); if (!(${SCHEME} && allowed.contains(uri.getHost()) && ${USERINFO})) return; new HttpGet(raw);`,
      true
    ))
  it('proves a local constant Map.of value', () =>
    expectGuard(
      `${PARSE} Map<String,String> allowed = Map.of("api.example.com", "api"); if (!(${SCHEME} && allowed.containsKey(uri.getHost()) && ${USERINFO})) return; new HttpGet(raw);`,
      true
    ))
  it('proves Enum.name() as a constant allowlist entry using AST only', () =>
    expectGuard(
      `${PARSE} if (!(${SCHEME} && Set.of(Hosts.API.name()).contains(uri.getHost()) && ${USERINFO})) return; new HttpGet(raw);`,
      true,
      'HttpGet',
      'enum Hosts { API, CDN }'
    ))
  it('reports arbitrary enum fields whose immutability is not available in UAST', () =>
    expectGuard(
      `${PARSE} if (!(${SCHEME} && Set.of(Hosts.API.host).contains(uri.getHost()) && ${USERINFO})) return; new HttpGet(raw);`,
      false,
      'HttpGet',
      'enum Hosts { API("api.example.com"); String host; Hosts(String h) { host = h; } }'
    ))
  it('reports enum toString overrides', () =>
    expectGuard(
      `${PARSE} if (!(${SCHEME} && Set.of(Hosts.API.toString()).contains(uri.getHost()) && ${USERINFO})) return; new HttpGet(raw);`,
      false,
      'HttpGet',
      'enum Hosts { API; public String toString() { return external; } }'
    ))
})

describe('Java SSRF: fixed literal origins and bounded fragments', () => {
  const fragments = [
    'URLEncoder.encode(raw, StandardCharsets.UTF_8)',
    'Integer.parseInt(raw)',
    'Long.parseLong(raw)',
    'UUID.fromString(raw)',
  ]
  for (const origin of [
    'https://api.example.com/items/',
    'http://api.example.com/',
    'https://api.example.com:8443/v1/',
  ]) {
    for (const fragment of fragments) {
      it(`proves ${origin} with ${fragment}`, () => expectGuard(`new HttpGet("${origin}" + ${fragment});`, true))
      it(`proves alias for ${origin} with ${fragment}`, () =>
        expectGuard(`String endpoint = "${origin}" + ${fragment}; new HttpGet(endpoint);`, true))
    }
  }
  for (const origin of [
    'https://',
    'https://api.example.com',
    '//api.example.com/',
    'ftp://api.example.com/',
    'file:///',
    'gopher://api.example.com/',
    'https://api.example.com@evil.invalid/',
    'https://api.example.com\\\\evil.invalid/',
  ]) {
    for (const fragment of fragments)
      it(`reports unproven origin ${origin} with ${fragment}`, () =>
        expectGuard(`new HttpGet("${origin}" + ${fragment});`, false))
  }
  it('reports raw concatenation', () => expectGuard('new HttpGet("https://api.example.com/items/" + raw);', false))
  it('reports trailing unencoded input', () =>
    expectGuard('new HttpGet("https://api.example.com/items/" + Integer.parseInt(raw) + other);', false))
  it('reports an encoder with an untrusted receiver', () =>
    expectGuard('new HttpGet("https://api.example.com/items/" + other.encode(raw));', false))
  it('reports a user-defined URLEncoder', () =>
    expectGuard(
      'new HttpGet("https://api.example.com/items/" + URLEncoder.encode(raw, StandardCharsets.UTF_8));',
      false,
      'HttpGet',
      'class URLEncoder { static String encode(String v, Object c) { return v; } }'
    ))
  it('reports a custom URI parser', () =>
    expectGuard(
      `${PARSE} ${GUARD} new HttpGet(raw);`,
      false,
      'HttpGet',
      'class URI { static URI create(String v) { return null; } }'
    ))
})

describe('Java SSRF: quantified DNS and the actual connection/client redirect policy', () => {
  const connection = `HttpURLConnection connection = (HttpURLConnection) new URL(raw).openConnection(); connection.setInstanceFollowRedirects(false); connection.getInputStream();`
  const http =
    'HttpClient safeClient = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build(); HttpRequest request = HttpRequest.newBuilder(uri).build(); safeClient.send(request, handler);'
  const apache =
    'CloseableHttpClient safeClient = HttpClients.custom().disableRedirectHandling().build(); HttpGet request = new HttpGet(raw); safeClient.execute(request);'
  for (const [name, body, selector] of [
    ['URL constructor', connection, 'URL'],
    ['openConnection', connection, 'openConnection'],
    ['HttpRequest builder', http, 'newBuilder'],
    ['HttpClient send', http, 'send'],
    ['Apache request', apache, 'HttpGet'],
  ])
    it(`proves complete DNS rejection with ${name}`, () => {
      const result = guarded(`${DNS_GUARD} ${body}`, selector)
      // The HttpClient builder is configuration, not a destination-bearing sink.
      assert.strictEqual(result[result.length - 1], true)
    })
  for (const missing of ADDRESS_METHODS) {
    for (const [kind, tail, selector] of [
      ['connection', connection, 'openConnection'],
      ['HttpClient', http, 'send'],
      ['Apache', apache, 'HttpGet'],
    ]) {
      it(`reports ${kind} when DNS omits ${missing}`, () => {
        const dns = DNS.replace(`address.${missing}()`, 'false')
        expectGuard(`${PARSE} if (!(${SCHEME})) return; ${dns} ${tail}`, false, selector)
      })
    }
  }
  const dnsUnsafe: Array<[string, string, string]> = [
    [
      'single address lookup',
      `${PARSE} if (!(${SCHEME})) return; InetAddress address = InetAddress.getByName(uri.getHost()); if (address.isLoopbackAddress()) return; ${connection}`,
      'openConnection',
    ],
    ['redirects enabled', `${DNS_GUARD} ${connection.replace('false', 'true')}`, 'openConnection'],
    [
      'redirects restored before I/O',
      `${DNS_GUARD} ${connection.replace('connection.getInputStream();', 'connection.setInstanceFollowRedirects(true); connection.getInputStream();')}`,
      'openConnection',
    ],
    [
      'redirects disabled too late',
      `${DNS_GUARD} ${connection.replace('connection.setInstanceFollowRedirects(false); connection.getInputStream();', 'connection.getInputStream(); connection.setInstanceFollowRedirects(false);')}`,
      'openConnection',
    ],
    [
      'unrelated connection',
      `${DNS_GUARD} HttpURLConnection connection = (HttpURLConnection) new URL(raw).openConnection(); otherConnection.setInstanceFollowRedirects(false); connection.getInputStream();`,
      'openConnection',
    ],
    ['unrelated client', `${DNS_GUARD} ${http.replace('safeClient.send', 'client.send')}`, 'send'],
    ['redirect ALWAYS', `${DNS_GUARD} ${http.replace('Redirect.NEVER', 'Redirect.ALWAYS')}`, 'send'],
    [
      'no client redirect policy',
      `${DNS_GUARD} ${http.replace('.followRedirects(HttpClient.Redirect.NEVER)', '')}`,
      'send',
    ],
    ['Apache redirects on', `${DNS_GUARD} ${apache.replace('.disableRedirectHandling()', '')}`, 'HttpGet'],
    ['missing scheme restriction', `${PARSE} ${DNS} ${connection}`, 'openConnection'],
    [
      'wrong DNS hostname',
      `${PARSE} URI otherUri = URI.create(other); if (!(${SCHEME})) return; ${DNS.replace('uri.getHost()', 'otherUri.getHost()')} ${connection}`,
      'openConnection',
    ],
    [
      'nonterminating DNS check',
      `${DNS_GUARD.replace('throw new SecurityException();', 'log(raw);')} ${connection}`,
      'openConnection',
    ],
    [
      'DNS early break',
      `${DNS_GUARD.replace('if (address', 'if (flag) break; if (address')} ${connection}`,
      'openConnection',
    ],
    [
      'DNS bypass via continue',
      `${DNS_GUARD.replace('if (address', 'if (flag) continue; if (address')} ${connection}`,
      'openConnection',
    ],
    ['late DNS loop', `${PARSE} if (!(${SCHEME})) return; ${connection} ${DNS}`, 'openConnection'],
    ['raw reassignment after DNS', `${DNS_GUARD} raw = other; ${connection}`, 'openConnection'],
    ['URI reassignment after DNS', `${DNS_GUARD} uri = URI.create(other); ${http}`, 'send'],
    [
      'request escape',
      `${DNS_GUARD} ${apache.replace('safeClient.execute(request);', 'external(request); safeClient.execute(request);')}`,
      'HttpGet',
    ],
    [
      'connection escape',
      `${DNS_GUARD} ${connection.replace('connection.getInputStream();', 'external(connection); connection.getInputStream();')}`,
      'openConnection',
    ],
    ['openStream redirects', `${DNS_GUARD} new URL(raw).openStream();`, 'openStream'],
    [
      'only one branch configures redirects',
      `${DNS_GUARD} ${connection.replace('connection.setInstanceFollowRedirects(false);', 'if (flag) connection.setInstanceFollowRedirects(false);')}`,
      'openConnection',
    ],
    [
      'second unsafe use',
      `${DNS_GUARD} ${connection} connection.setInstanceFollowRedirects(true); connection.getInputStream();`,
      'openConnection',
    ],
  ]
  for (const [name, body, selector] of dnsUnsafe) it(`reports ${name}`, () => expectGuard(body, false, selector))
})

const SINKS: Array<{ name: string; selector: string; expression: string }> = [
  { name: 'URL constructor', selector: 'URL', expression: 'new URL(raw);' },
  { name: 'URL openConnection', selector: 'openConnection', expression: 'new URL(raw).openConnection();' },
  { name: 'URL openStream', selector: 'openStream', expression: 'new URL(raw).openStream();' },
  { name: 'HttpRequest newBuilder', selector: 'newBuilder', expression: 'HttpRequest.newBuilder(URI.create(raw));' },
  { name: 'HttpRequest Builder.uri', selector: 'uri', expression: 'requestBuilder.uri(URI.create(raw));' },
  {
    name: 'HttpClient send',
    selector: 'send',
    expression: 'client.send(HttpRequest.newBuilder(URI.create(raw)).build(), handler);',
  },
  { name: 'Apache HttpGet', selector: 'HttpGet', expression: 'new HttpGet(raw);' },
  { name: 'Apache HttpPost', selector: 'HttpPost', expression: 'new HttpPost(raw);' },
  {
    name: 'Apache5 HttpGet',
    selector: 'HttpGet',
    expression: 'new org.apache.hc.client5.http.classic.methods.HttpGet(raw);',
  },
  {
    name: 'Apache5 HttpPost',
    selector: 'HttpPost',
    expression: 'new org.apache.hc.client5.http.classic.methods.HttpPost(raw);',
  },
  {
    name: 'HttpUriRequestBase',
    selector: 'HttpUriRequestBase',
    expression: 'new org.apache.hc.client5.http.classic.methods.HttpUriRequestBase("GET", URI.create(raw));',
  },
  { name: 'OkHttp Builder.url', selector: 'url', expression: 'ok.url(raw);' },
  { name: 'RestTemplate getForObject', selector: 'getForObject', expression: 'rest.getForObject(raw, String.class);' },
  { name: 'RestTemplate getForEntity', selector: 'getForEntity', expression: 'rest.getForEntity(raw, String.class);' },
  {
    name: 'RestTemplate exchange',
    selector: 'exchange',
    expression: 'rest.exchange(raw, method, entity, String.class);',
  },
  { name: 'WebClient uri', selector: 'uri', expression: 'web.uri(raw);' },
]

describe('Java SSRF: complete sink-family AST matrix', () => {
  for (const sink of SINKS) {
    it(`reports unguarded ${sink.name}`, () => expectGuard(sink.expression, false, sink.selector))
    it(`suppresses proven ${sink.name}`, () => expectGuard(`${PARSE} ${GUARD} ${sink.expression}`, true, sink.selector))
    it(`reports reassigned ${sink.name}`, () =>
      expectGuard(`${PARSE} ${GUARD} raw = other; ${sink.expression}`, false, sink.selector))
  }
  it('keeps multi-argument URL construction conservative', () =>
    expectGuard(`${PARSE} ${GUARD} new URL(base, raw);`, false, 'URL'))
  it('isolates same-line methods and cached answers by AST identity', () => {
    const ast = parse(`${PARSE} ${GUARD} new HttpGet(raw);`, 'class Other { void f(String raw) { new HttpGet(raw); } }')
    const analysis = new JavaSsrfGuardAnalysis()
    const values: boolean[] = []
    walkJavaSsrfAst(ast, (node) => {
      if (node.type === 'NewExpression' && javaSsrfName(node.callee) === 'HttpGet') {
        values.push(analysis.isGuarded(node))
        assert.strictEqual(analysis.isGuarded(node), values[values.length - 1])
      }
    })
    assert.deepStrictEqual(values, [true, false])
  })
  it('does not inherit outer method guards into nested callbacks', () =>
    expectGuard(`${PARSE} ${GUARD} Runnable task = new Runnable() { public void run() { new HttpGet(raw); } };`, false))
  it('fails closed when no enclosing function is available', () =>
    assert.strictEqual(new JavaSsrfGuardAnalysis().isGuarded({ type: 'NewExpression' }), false))
})

interface CliCase {
  name: string
  body: string
  vulnerable: boolean
}
const CLI_CASES: CliCase[] = SINKS.flatMap((sink, index) => [
  { name: `vulnerable${index}`, body: sink.expression, vulnerable: true },
  { name: `safe${index}`, body: `${PARSE} ${GUARD} ${sink.expression}`, vulnerable: false },
])
CLI_CASES.push(
  {
    name: 'prefixGuard',
    body: 'if (!raw.startsWith("https://api.example.com")) return; new HttpGet(raw);',
    vulnerable: true,
  },
  { name: 'schemeOnly', body: `${PARSE} if (!(${SCHEME})) return; new HttpPost(raw);`, vulnerable: true },
  { name: 'hostOnly', body: `${PARSE} if (!(${HOST})) return; new HttpGet(raw);`, vulnerable: true },
  { name: 'lateGuard', body: `${PARSE} new HttpGet(raw); ${GUARD}`, vulnerable: true },
  {
    name: 'nonterminatingGuard',
    body: `${PARSE} if (!(${SCHEME} && ${HOST} && ${USERINFO})) System.out.println(raw); new HttpGet(raw);`,
    vulnerable: true,
  },
  {
    name: 'reassignedGuard',
    body: `${PARSE} ${GUARD} raw = request.getHeader("url"); new HttpGet(raw);`,
    vulnerable: true,
  },
  {
    name: 'safeEncodedPath',
    body: 'new HttpGet("https://api.example.com/items/" + URLEncoder.encode(raw, StandardCharsets.UTF_8));',
    vulnerable: false,
  },
  {
    name: 'safeNumericPath',
    body: 'new HttpGet("https://api.example.com/items/" + Integer.parseInt(raw));',
    vulnerable: false,
  },
  {
    name: 'safeUuidPath',
    body: 'new HttpGet("https://api.example.com/items/" + UUID.fromString(raw));',
    vulnerable: false,
  },
  {
    name: 'safeSwitch',
    body: `${PARSE} if (!(${SCHEME} && ${USERINFO})) return; switch(uri.getHost()) { case "api.example.com": break; default: return; } new HttpGet(raw);`,
    vulnerable: false,
  },
  {
    name: 'safeDnsConnection',
    body: `${DNS_GUARD} HttpURLConnection connection = (HttpURLConnection) new URL(raw).openConnection(); connection.setInstanceFollowRedirects(false); connection.getInputStream();`,
    vulnerable: false,
  },
  { name: 'unsafeDnsRedirect', body: `${DNS_GUARD} new URL(raw).openStream();`, vulnerable: true },
  {
    name: 'safeDnsClient',
    body: `${DNS_GUARD} HttpClient safeClient = HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NEVER).build(); safeClient.send(HttpRequest.newBuilder(uri).build(), handler);`,
    vulnerable: false,
  },
  {
    name: 'safeDnsApache',
    body: `${DNS_GUARD} CloseableHttpClient safeClient = HttpClients.custom().disableRedirectHandling().build(); safeClient.execute(new HttpGet(raw));`,
    vulnerable: false,
  }
)

function fixture(): string {
  // No enum declarations: the upstream Java callgraph collector can hang on them.
  return `${IMPORTS}\n@RestController\nclass SsrfController {\n${CLI_CASES.map(
    (item) => `
  @GetMapping("/${item.name}")
  public void ${item.name}(@RequestParam String input, HttpServletRequest request,
    RestTemplate rest, HttpClient client, HttpRequest.Builder requestBuilder,
    okhttp3.Request.Builder ok, WebClient.RequestHeadersUriSpec web) throws Exception {
    String raw = request.getParameter("url");
    ${item.body}
  }
`
  ).join('\n')}\n}`
}

function canonicalResults(report: any): unknown[] {
  return report.runs
    .flatMap((run: any) => run.results || [])
    .map((result: any) => ({
      message: result.message,
      entrypoint: result.entrypoint?.functionName,
      sinkInfo: result.sinkInfo,
      locations: result.locations?.map((location: any) => ({
        uri: path.basename(location.physicalLocation?.artifactLocation?.uri || ''),
        region: location.physicalLocation?.region,
      })),
      trace: result.codeFlows
        ?.flatMap((flow: any) => flow.threadFlows || [])
        .flatMap((flow: any) => flow.locations || [])
        .map((location: any) => location.location?.physicalLocation?.region),
    }))
    .sort((a: any, b: any) => JSON.stringify(a).localeCompare(JSON.stringify(b)))
}

describe('Java SSRF: real CLI, SARIF 2.1.0 and exact fallback/configured parity', function () {
  this.timeout(180000)
  const reports = new Map<string, any>()
  before(() => {
    fs.mkdirSync(ARTIFACTS, { recursive: true })
    const source = path.join(ARTIFACTS, 'fixture')
    fs.mkdirSync(source, { recursive: true })
    fs.writeFileSync(path.join(source, 'SsrfController.java'), fixture())
    for (const analyzer of ['JavaAnalyzer', 'SpringAnalyzer']) {
      for (const configured of [false, true]) {
        const key = `${analyzer}-${configured ? 'configured' : 'fallback'}`
        const report = path.join(ARTIFACTS, key)
        const args = [
          '--require',
          'tsx/cjs',
          'src/main.ts',
          source,
          '--analyzer',
          analyzer,
          '--checkerIds',
          CHECKER_ID,
          '--report',
          report,
          '--workerCount',
          '1',
        ]
        if (configured)
          args.push(
            '--ruleConfigFile',
            path.join(ROOT, 'resource/example-rule-config/rule_config_java_ssrf_guard.json')
          )
        const result = spawnSync(process.execPath, args, {
          cwd: ROOT,
          encoding: 'utf8',
          timeout: 150000,
          maxBuffer: 16 * 1024 * 1024,
        })
        fs.writeFileSync(path.join(ARTIFACTS, `${key}.log`), `${result.stdout || ''}\n${result.stderr || ''}`)
        assert.ifError(result.error)
        assert.strictEqual(result.status, 0, `${key}: see logs/pr44-validation-artifacts/${key}.log`)
        const file = path.join(report, 'report.sarif')
        assert.ok(fs.existsSync(file), `${key}: missing SARIF`)
        reports.set(key, JSON.parse(fs.readFileSync(file, 'utf8')))
      }
    }
  })
  for (const analyzer of ['JavaAnalyzer', 'SpringAnalyzer']) {
    for (const mode of ['fallback', 'configured']) {
      const key = `${analyzer}-${mode}`
      it(`${key}: emits SARIF 2.1.0 with CWE-918 findings and source/sink locations`, () => {
        const report = reports.get(key)
        assert.strictEqual(report.version, '2.1.0')
        assert.ok(Array.isArray(report.runs) && report.runs.length > 0)
        const results = report.runs.flatMap((run: any) => run.results || [])
        assert.ok(results.length > 0)
        for (const result of results) {
          assert.ok(JSON.stringify(result.sinkInfo).includes('CWE-918'))
          assert.ok(result.locations?.[0]?.physicalLocation?.region?.startLine > 0)
          const trace = result.codeFlows.flatMap((flow: any) => flow.threadFlows).flatMap((flow: any) => flow.locations)
          assert.ok(trace.length >= 2)
          assert.ok(JSON.stringify(trace).includes('SOURCE'))
          assert.ok(JSON.stringify(trace).includes('SINK'))
        }
      })
      for (const item of CLI_CASES)
        it(`${key}: ${item.name} ${item.vulnerable ? 'reports' : 'suppresses'}`, () => {
          const results = reports.get(key).runs.flatMap((run: any) => run.results || [])
          const findings = results.filter((result: any) => result.entrypoint?.functionName === item.name)
          assert.strictEqual(findings.length > 0, item.vulnerable, `${key}/${item.name}`)
        })
    }
    it(`${analyzer}: exact fallback/configured result and code-flow parity`, () => {
      assert.deepStrictEqual(
        canonicalResults(reports.get(`${analyzer}-configured`)),
        canonicalResults(reports.get(`${analyzer}-fallback`))
      )
    })
  }
  it('uses canonical simple constructor signatures and the exact opt-in registration anchor', () => {
    const config = JSON.parse(fs.readFileSync(path.join(ROOT, 'resource/checker/checker-config.json'), 'utf8'))
    const index = config.findIndex((item: any) => item.checkerId === CHECKER_ID)
    assert.strictEqual(config[index - 1].checkerId, 'taint_flow_express_input')
    const packs = fs.readFileSync(path.join(ROOT, 'resource/checker/checker-pack-config.json'), 'utf8')
    assert.ok(!packs.includes(CHECKER_ID))
    for (const rule of RULES[0].sinks.FuncCallTaintSink) {
      if (/\.(URL|HttpGet|HttpPost|HttpUriRequestBase)$/.test(rule.calleeType)) {
        if (['URL', 'HttpGet', 'HttpPost', 'HttpUriRequestBase'].includes(rule.fsig))
          assert.strictEqual(rule.fsig, rule.calleeType.split('.').pop())
      }
    }
  })
})
