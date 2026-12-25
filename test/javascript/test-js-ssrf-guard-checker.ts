import { afterEach, beforeEach, describe, it } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { hasSsrfUrlGuard, urlExpressionName, type UrlGuardNode } from '../../src/checker/taint/js/js-ssrf-guards'

const Config = require('../../src/config')
const BasicRules = require('../../src/checker/common/rules-basic-handler')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const Checker = require('../../src/checker/taint/js/js-ssrf-guard-checker')
const { PrimitiveValue } = require('../../src/engine/analyzer/common/value/primitive')
const { ObjectValue } = require('../../src/engine/analyzer/common/value/object')
const { markTaintSource } = require('../../src/checker/taint/common-kit/source-util')
const { parseSingleFile } = require('../../src/engine/parser/javascript/js-ast-builder')
const AstUtil = require('../../src/util/ast-util')

const SOURCE_FILE = path.join(__dirname, 'ssrf-guard-fixture.ts').replace(/\\/g, '/')
const PRELUDE = 'const u = req.query.url; const parsed = new URL(u);'
const ORIGIN_GUARD = "if (parsed.origin !== 'https://api.example.com') return;"
const SINKS: string[] = [
  'fetch',
  'globalThis.fetch',
  'axios.get',
  'axios.post',
  'axios.put',
  'axios.delete',
  'axios.request',
  'axios',
  'http.get',
  'http.request',
  'https.get',
  'https.request',
  'got',
  'got.get',
  'got.post',
  'undici.request',
  'undici.fetch',
  'superagent.get',
  'superagent.post',
]

function allNodes(root: UrlGuardNode): UrlGuardNode[] {
  const result: UrlGuardNode[] = []
  const visit = (node: UrlGuardNode): void => {
    result.push(node)
    for (const [key, value] of Object.entries(node)) {
      if (['parent', 'loc', '_meta', 'extra'].includes(key)) continue
      for (const child of Array.isArray(value) ? value : [value]) {
        if (child && typeof child === 'object' && typeof child.type === 'string') visit(child)
      }
    }
  }
  visit(root)
  return result
}

function fixture(
  body: string,
  sinkName = 'fetch',
  outer = ''
): { root: UrlGuardNode; sink: UrlGuardNode; source: UrlGuardNode } {
  const root: UrlGuardNode = parseSingleFile(`${outer}\nasync function handler(req) {\n${body}\n}`, {
    sourcefile: SOURCE_FILE,
  })
  AstUtil.annotateAST(root, { sourcefile: SOURCE_FILE })
  const nodes = allNodes(root)
  const sink = nodes.find((node) => node.type === 'CallExpression' && urlExpressionName(node.callee) === sinkName)
  assert.ok(sink, `No ${sinkName} call in fixture`)
  const source =
    nodes.find((node) => urlExpressionName(node) === 'req.query.url') ||
    nodes.find((node) => node.type === 'Identifier' && node.name === 'req')!
  return { root, sink: sink!, source }
}

function primitive(name: string): any {
  return new PrimitiveValue('', name, name, 'string')
}

function check(body: string, sinkName = 'fetch', values?: unknown[], outer = ''): any[] {
  const { root, sink, source } = fixture(body, sinkName, outer)
  const checker = new Checker(new ResultManager())
  const tainted = primitive('request URL')
  markTaintSource(tainted, { path: source, kind: 'JS_INPUT' })
  const args = values || (sink.arguments || []).map((_, index) => (index === 0 ? tainted : primitive('constant')))
  const entry = allNodes(root).find((node) => node.type === 'FunctionDefinition')!
  checker.triggerAtFunctionCallBefore(
    null,
    null,
    sink,
    { callstack: [{ vtype: 'fclos', ast: { node: entry } }] },
    {
      fclos: { vtype: 'fclos' },
      callInfo: { callArgs: { args: args.map((value, index) => ({ index, value, kind: 'positional' })) } },
    }
  )
  return checker.resultManager.getFindings().taintflow || []
}

describe('opt-in guard-aware JS/TS SSRF checker (CWE-918)', () => {
  let previous: Record<string, unknown>
  let preprocessReady: boolean
  beforeEach(() => {
    previous = Object.fromEntries(
      ['analyzer', 'language', 'entryPointMode', 'checkerIds', 'checkerPackIds', 'ruleConfigFile'].map((key) => [
        key,
        Config[key],
      ])
    )
    preprocessReady = BasicRules.getPreprocessReady()
    Config.analyzer = 'JavaScriptAnalyzer'
    Config.language = 'javascript'
    Config.entryPointMode = 'BOTH'
    BasicRules.setPreprocessReady(true)
  })
  afterEach(() => {
    Object.assign(Config, previous)
    BasicRules.setPreprocessReady(preprocessReady)
  })

  for (const sink of SINKS) {
    it(`reports unguarded input at ${sink}`, () => {
      const findings = check(`${PRELUDE} ${sink}(u);`, sink)
      assert.strictEqual(findings.length, 1)
      assert.strictEqual(findings[0].type, 'taint_flow_js_ssrf_guard')
      assert.strictEqual(findings[0].cwe, 'CWE-918')
      assert.ok(findings[0].trace.some((item: { tag: string }) => item.tag === 'SOURCE: '))
      assert.ok(findings[0].trace.some((item: { tag: string }) => item.tag === 'SINK: '))
    })
    it(`suppresses a dominating exact-origin guard at ${sink}`, () => {
      assert.strictEqual(check(`${PRELUDE} ${ORIGIN_GUARD} ${sink}(u);`, sink).length, 0)
    })
  }

  const safeCases: Array<[string, string, string?]> = [
    [
      'throw on origin mismatch',
      `${PRELUDE} if (parsed.origin !== 'https://api.example.com') throw new Error('invalid'); fetch(u);`,
    ],
    ['request the validated URL object', `${PRELUDE} ${ORIGIN_GUARD} fetch(parsed);`],
    ['request the validated href', `${PRELUDE} ${ORIGIN_GUARD} fetch(parsed.href);`],
    [
      'hostname equality plus HTTPS',
      `${PRELUDE} if (parsed.hostname !== 'api.example.com' || parsed.protocol !== 'https:') return; fetch(u);`,
    ],
    [
      'separate terminating checks',
      `${PRELUDE} if (parsed.hostname !== 'api.example.com') return; if (parsed.protocol !== 'https:') throw new Error(); fetch(u);`,
    ],
    [
      'Array.includes allowlist',
      `${PRELUDE} const ALLOWED_HOSTS = ['api.example.com', 'cdn.example.com']; if (!ALLOWED_HOSTS.includes(parsed.hostname) || parsed.protocol !== 'https:') return; fetch(u);`,
    ],
    [
      'Set.has allowlist',
      `${PRELUDE} const ALLOWED_HOSTS = new Set(['api.example.com']); if (!ALLOWED_HOSTS.has(parsed.hostname) || parsed.protocol !== 'https:') return; fetch(u);`,
    ],
    [
      'module allowlist',
      `${PRELUDE} if (!ALLOWED_HOSTS.includes(parsed.hostname) || parsed.protocol !== 'https:') return; fetch(u);`,
      "const ALLOWED_HOSTS = ['api.example.com'];",
    ],
    [
      'HTTP or HTTPS protocol checks',
      `${PRELUDE} if (parsed.hostname !== 'api.example.com') return; if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') return; fetch(u);`,
    ],
    [
      'protocol array',
      `${PRELUDE} if (parsed.hostname !== 'api.example.com' || !['http:', 'https:'].includes(parsed.protocol)) return; fetch(u);`,
    ],
    [
      'positive guarded branch',
      `${PRELUDE} if (parsed.hostname === 'api.example.com' && parsed.protocol === 'https:') { fetch(u); }`,
    ],
    [
      'accepted else branch',
      `${PRELUDE} if (parsed.origin !== 'https://api.example.com') console.log('invalid'); else fetch(u);`,
    ],
    [
      'rejecting else branch',
      `${PRELUDE} if (parsed.origin === 'https://api.example.com') console.log('ok'); else return; fetch(u);`,
    ],
    ['reversed equality', `${PRELUDE} if ('https://api.example.com' !== parsed.origin) return; fetch(u);`],
    ['stable string alias', `${PRELUDE} const alias = u; ${ORIGIN_GUARD} fetch(alias);`],
    [
      'fixed origin and encoded segment',
      'const id = req.query.url; fetch(`https://api.example.com/items/${encodeURIComponent(id)}`);',
    ],
    [
      'fixed origin and encoded segment alias',
      'const id = req.query.url; const url = `https://api.example.com/items/${encodeURIComponent(id)}`; fetch(url);',
    ],
    [
      'fixed concatenated path',
      "const id = req.query.url; fetch('https://api.example.com/items/' + encodeURIComponent(id));",
    ],
    ['unrelated logging after validation', `${PRELUDE} ${ORIGIN_GUARD} console.log('validated'); fetch(u);`],
    [
      'ipaddr public unicast range',
      `${PRELUDE} if (parsed.protocol !== 'https:') return; if (!ipaddr.isValid(parsed.hostname)) return; if (ipaddr.parse(parsed.hostname).range() !== 'unicast') return; fetch(u);`,
    ],
    [
      'net syntax and ipaddr public range',
      `${PRELUDE} if (parsed.protocol !== 'https:' || net.isIP(parsed.hostname) === 0 || ipaddr.parse(parsed.hostname).range() !== 'unicast') return; fetch(u);`,
    ],
    [
      'imported ipaddr module',
      `const ipaddr = require('ipaddr.js'); ${PRELUDE} if (parsed.protocol !== 'https:' || !ipaddr.isValid(parsed.hostname) || ipaddr.parse(parsed.hostname).range() !== 'unicast') return; fetch(u);`,
    ],
  ]
  for (const [name, body, outer] of safeCases) {
    it(`recognizes ${name}`, () => assert.strictEqual(check(body, 'fetch', undefined, outer).length, 0))
  }

  const unsafeCases: Array<[string, string, string?]> = [
    ['raw URL prefix check', `${PRELUDE} if (!u.startsWith('https://trusted.com')) return; fetch(u);`],
    ['raw URL substring check', `${PRELUDE} if (!u.includes('trusted.com')) return; fetch(u);`],
    ['late guard', `${PRELUDE} fetch(u); ${ORIGIN_GUARD}`],
    [
      'different target',
      `${PRELUDE} const other = new URL(req.query.other); if (other.origin !== 'https://api.example.com') return; fetch(u);`,
    ],
    ['log-only guard', `${PRELUDE} if (parsed.origin !== 'https://api.example.com') console.log('bad'); fetch(u);`],
    ['reassigned raw URL', `${PRELUDE} ${ORIGIN_GUARD} u = req.query.other; fetch(u);`],
    ['reassigned parsed URL', `${PRELUDE} ${ORIGIN_GUARD} parsed = new URL(req.query.other); fetch(parsed.href);`],
    ['mutated URL property', `${PRELUDE} ${ORIGIN_GUARD} parsed.hostname = req.query.other; fetch(parsed);`],
    [
      'mutated URL alias',
      `${PRELUDE} const alias = parsed; ${ORIGIN_GUARD} alias.hostname = req.query.other; fetch(parsed.href);`,
    ],
    [
      'URL mutation before checking original',
      `${PRELUDE} parsed.hostname = 'api.example.com'; parsed.protocol = 'https:'; ${ORIGIN_GUARD} fetch(u);`,
    ],
    ['conditional reassignment', `${PRELUDE} ${ORIGIN_GUARD} if (req.query.change) u = req.query.other; fetch(u);`],
    [
      'accepted branch reassignment',
      `${PRELUDE} if (parsed.origin !== 'https://api.example.com') return; else u = req.query.other; fetch(u);`,
    ],
    ['missing scheme check', `${PRELUDE} if (parsed.hostname !== 'api.example.com') return; fetch(u);`],
    ['scheme alone', `${PRELUDE} if (parsed.protocol !== 'https:') return; fetch(u);`],
    [
      'hostname substring',
      `${PRELUDE} if (!parsed.hostname.includes('example.com') || parsed.protocol !== 'https:') return; fetch(u);`,
    ],
    [
      'string includes masquerading as allowlist',
      `${PRELUDE} const ALLOWED_HOSTS = 'api.example.com'; if (!ALLOWED_HOSTS.includes(parsed.hostname) || parsed.protocol !== 'https:') return; fetch(u);`,
    ],
    [
      'dynamic allowlist',
      `${PRELUDE} const ALLOWED_HOSTS = req.query.hosts; if (!ALLOWED_HOSTS.includes(parsed.hostname) || parsed.protocol !== 'https:') return; fetch(u);`,
    ],
    [
      'mutated allowlist',
      `${PRELUDE} const ALLOWED_HOSTS = ['api.example.com']; ALLOWED_HOSTS.push(req.query.host); if (!ALLOWED_HOSTS.includes(parsed.hostname) || parsed.protocol !== 'https:') return; fetch(u);`,
    ],
    [
      'OR instead of AND in acceptance branch',
      `${PRELUDE} if (parsed.hostname === 'api.example.com' || parsed.protocol === 'https:') fetch(u);`,
    ],
    [
      'AND instead of OR in rejection',
      `${PRELUDE} if (parsed.hostname !== 'api.example.com' && parsed.protocol !== 'https:') return; fetch(u);`,
    ],
    [
      'conditionally terminating rejection',
      `${PRELUDE} if (parsed.origin !== 'https://api.example.com') { if (req.query.stop) return; } fetch(u);`,
    ],
    [
      'caught rejection',
      `${PRELUDE} try { if (parsed.origin !== 'https://api.example.com') throw new Error(); } catch (e) { console.log(e); } fetch(u);`,
    ],
    ['guard in a different function', `${PRELUDE} function validate() { ${ORIGIN_GUARD} } fetch(u);`],
    ['loop-local rejection', `${PRELUDE} while (req.query.again) { ${ORIGIN_GUARD} } fetch(u);`],
    ['loop-carried mutation', `${PRELUDE} ${ORIGIN_GUARD} while (req.query.again) { fetch(u); u = req.query.other; }`],
    ['arbitrary host template', 'const userHost = req.query.url; fetch(`${userHost}/api`);'],
    ['encoding the whole URL', 'const u = req.query.url; fetch(encodeURIComponent(u));'],
    ['encoding only the hostname', 'const u = req.query.url; fetch(`https://${encodeURIComponent(u)}/items/`);'],
    [
      'shadowed encoder',
      'const id = req.query.url; const encodeURIComponent = customEncoder; fetch(`https://api.example.com/items/${encodeURIComponent(id)}`);',
    ],
    ['shadowed URL constructor', `${PRELUDE} ${ORIGIN_GUARD} fetch(u);`, 'const URL = customParser;'],
    ['private literal origin allowlist', `${PRELUDE} if (parsed.origin !== 'http://localhost') return; fetch(u);`],
    [
      'private IP in hostname allowlist',
      `${PRELUDE} if (parsed.hostname !== '127.0.0.1' || parsed.protocol !== 'https:') return; fetch(u);`,
    ],
    [
      'net.isIP without private range validation',
      `${PRELUDE} if (!net.isIP(parsed.hostname) || parsed.protocol !== 'https:') return; fetch(u);`,
    ],
    [
      'ipaddr.isValid without range validation',
      `${PRELUDE} if (!ipaddr.isValid(parsed.hostname) || parsed.protocol !== 'https:') return; fetch(u);`,
    ],
    [
      'range validation without syntax validation',
      `${PRELUDE} if (ipaddr.parse(parsed.hostname).range() !== 'unicast' || parsed.protocol !== 'https:') return; fetch(u);`,
    ],
    [
      'partial loopback rejection',
      `${PRELUDE} if (parsed.hostname.startsWith('127.') || parsed.hostname === 'localhost' || parsed.protocol !== 'https:') return; fetch(u);`,
    ],
    [
      'metadata rejection alone',
      `${PRELUDE} if (parsed.hostname === '169.254.169.254' || parsed.protocol !== 'https:') return; fetch(u);`,
    ],
    [
      'IPv6 loopback rejection alone',
      `${PRELUDE} if (parsed.hostname === '::1' || parsed.protocol !== 'https:') return; fetch(u);`,
    ],
    ['unknown mutation helper', `${PRELUDE} ${ORIGIN_GUARD} rewrite(parsed); fetch(parsed);`],
    ['unencoded path expression', 'const id = req.query.url; fetch(`https://api.example.com/items/${id}`);'],
    [
      'hoisted encoder shadow',
      'const id = req.query.url; fetch(`https://api.example.com/items/${encodeURIComponent(id)}`); function encodeURIComponent(value) { return value; }',
    ],
    ['hoisted URL shadow', `${PRELUDE} ${ORIGIN_GUARD} fetch(u); function URL(value) { return customParser(value); }`],
    [
      'locally shadowed ipaddr validator',
      `const ipaddr = customValidator; ${PRELUDE} if (parsed.protocol !== 'https:' || !ipaddr.isValid(parsed.hostname) || ipaddr.parse(parsed.hostname).range() !== 'unicast') return; fetch(u);`,
    ],
    [
      'later module allowlist mutation',
      `${PRELUDE} if (!ALLOWED_HOSTS.includes(parsed.hostname) || parsed.protocol !== 'https:') return; fetch(u);`,
      "const ALLOWED_HOSTS = ['api.example.com']; ALLOWED_HOSTS.push(req.query.host);",
    ],
    ['argument-side URL mutation', `${PRELUDE} ${ORIGIN_GUARD} fetch(parsed, rewrite(parsed));`],
  ]
  for (const [name, body, outer] of unsafeCases) {
    it(`keeps a finding for ${name}`, () => assert.strictEqual(check(body, 'fetch', undefined, outer).length, 1))
  }

  it('recognizes a complete explicit IPv4 private, loopback and metadata-range rejection', () => {
    const prefixes = [
      '0.',
      '10.',
      '127.',
      '169.254.',
      '192.168.',
      ...Array.from({ length: 16 }, (_, i) => `172.${i + 16}.`),
    ]
    const rejects = prefixes.map((prefix) => `parsed.hostname.startsWith('${prefix}')`).join(' || ')
    assert.strictEqual(
      check(
        `${PRELUDE} if (parsed.protocol !== 'https:' || net.isIP(parsed.hostname) !== 4) return; if (${rejects} || parsed.hostname === '169.254.169.254' || parsed.hostname === 'localhost' || parsed.hostname === '::1') return; fetch(u);`
      ).length,
      0
    )
  })

  it('requires every RFC1918 prefix in an explicit IPv4 rejection', () => {
    const prefixes = [
      '0.',
      '10.',
      '127.',
      '169.254.',
      '192.168.',
      ...Array.from({ length: 15 }, (_, i) => `172.${i + 16}.`),
    ]
    const rejects = prefixes.map((prefix) => `parsed.hostname.startsWith('${prefix}')`).join(' || ')
    assert.strictEqual(
      check(
        `${PRELUDE} if (parsed.protocol !== 'https:' || net.isIP(parsed.hostname) !== 4) return; if (${rejects}) return; fetch(u);`
      ).length,
      1
    )
  })

  it('loads the checker and reports a real analyzer file-entrypoint flow', async function () {
    this.timeout(30000)
    const Analyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
    const previousConfig = { ...Config }
    try {
      Object.assign(Config, {
        checkerIds: ['taint_flow_js_ssrf_guard'],
        checkerPackIds: [],
        ruleConfigFile: './resource/example-rule-config/rule_config_js_ssrf_guard.json',
      })
      const analyzer = new Analyzer({
        ...Config,
        language: 'javascript',
        checkers: { taint_flow_js_ssrf_guard: true },
        mode: { intra: true },
        sanity: true,
      })
      const result = await analyzer.analyzeSingleFile('const u = process.argv[2];\nfetch(u);', SOURCE_FILE)
      assert.strictEqual(result.taintflow.length, 1)
      assert.strictEqual(result.taintflow[0].type, 'taint_flow_js_ssrf_guard')
    } finally {
      Object.assign(Config, previousConfig)
    }
  })

  it('does not report an untainted outbound destination', () => {
    assert.strictEqual(check('const u = req.query.url; fetch(u);', 'fetch', [primitive('constant')]).length, 0)
  })

  for (const name of ['axios', 'axios.request', 'got', 'undici.request']) {
    it(`selects a tainted url in ${name} options`, () => {
      assert.strictEqual(check(`${PRELUDE} ${name}({ url: u, method: 'GET' });`, name).length, 1)
    })
    it(`recognizes a guarded url in ${name} options`, () => {
      assert.strictEqual(check(`${PRELUDE} ${ORIGIN_GUARD} ${name}({ url: u });`, name).length, 0)
    })
  }

  it('reports an arbitrary baseURL in request options', () => {
    assert.strictEqual(
      check("const u = req.query.url; axios.request({ baseURL: u, url: '/api' });", 'axios.request').length,
      1
    )
  })
  it('reports an arbitrary baseURL in axios.get config', () => {
    const { source } = fixture("const u = req.query.url; axios.get('/api', { baseURL: u });", 'axios.get')
    const base = primitive('base URL')
    markTaintSource(base, { path: source, kind: 'JS_INPUT' })
    const config = new ObjectValue({ sid: 'config' })
    config.members.set('baseURL', base)
    assert.strictEqual(
      check("const u = req.query.url; axios.get('/api', { baseURL: u });", 'axios.get', [primitive('/api'), config])
        .length,
      1
    )
  })
  for (const name of ['axios.get', 'http.request', 'got.get']) {
    it(`checks opaque override options at ${name}`, () => {
      const { source } = fixture(`const u = req.query.url; ${name}('https://api.example.com/items', req.body);`, name)
      const options = primitive('untrusted overrides')
      markTaintSource(options, { path: source, kind: 'JS_INPUT' })
      assert.strictEqual(
        check(`const u = req.query.url; ${name}('https://api.example.com/items', req.body);`, name, [
          primitive('URL'),
          options,
        ]).length,
        1
      )
    })
  }
  it('ignores tainted axios.post request bodies with a fixed destination', () => {
    const body = primitive('body')
    const { source } = fixture("const u = req.query.url; axios.post('https://api.example.com/items', u);", 'axios.post')
    markTaintSource(body, { path: source, kind: 'JS_INPUT' })
    assert.strictEqual(
      check("const u = req.query.url; axios.post('https://api.example.com/items', u);", 'axios.post', [
        primitive('URL'),
        body,
      ]).length,
      0
    )
  })
  it('does not let safe request fields hide a tainted url', () => {
    assert.strictEqual(
      check(
        "const u = req.query.url; axios.request({ url: u, method: 'GET', headers: { host: 'api.example.com' } });",
        'axios.request'
      ).length,
      1
    )
  })
  it('invalidates a mutated options alias', () => {
    assert.strictEqual(
      check(
        "const u = req.query.url; const options = {url: 'https://api.example.com/items'}; options.url = u; axios.request(options);",
        'axios.request'
      ).length,
      1
    )
  })
  it('invalidates writes through another options alias', () => {
    assert.strictEqual(
      check(
        "const u = req.query.url; const options = {url: 'https://api.example.com/items'}; const alias = options; alias.url = u; axios.request(options);",
        'axios.request'
      ).length,
      1
    )
  })
  it('keeps a finding for options with an unknown spread', () => {
    assert.strictEqual(
      check(
        "const u = req.query.url; axios.request({url: 'https://api.example.com/items', ...req.body});",
        'axios.request'
      ).length,
      1
    )
  })
  it('does not treat fetch objects as URL-free payload options', () => {
    assert.strictEqual(check('const u = req.query.url; fetch({body: u});').length, 1)
  })
  it('reports a hostname override in http.request options', () => {
    const { source } = fixture(
      `${PRELUDE} ${ORIGIN_GUARD} http.request(u, {hostname: req.query.host});`,
      'http.request'
    )
    const host = primitive('host override')
    markTaintSource(host, { path: source, kind: 'JS_INPUT' })
    const options = new ObjectValue({ sid: 'options' })
    options.members.set('hostname', host)
    assert.strictEqual(
      check(`${PRELUDE} ${ORIGIN_GUARD} http.request(u, {hostname: req.query.host});`, 'http.request', [
        primitive('validated URL'),
        options,
      ]).length,
      1
    )
  })
  it('uses the checker language gate', () => {
    Config.analyzer = 'JavaAnalyzer'
    assert.strictEqual(check(`${PRELUDE} fetch(u);`).length, 0)
  })
  it('requires an AST target before suppressing', () => {
    const { sink } = fixture(`${PRELUDE} fetch(u);`)
    assert.strictEqual(hasSsrfUrlGuard(sink, undefined), false)
  })
  it('registers immediately after the required checker anchor', () => {
    const registrations = JSON.parse(
      fs.readFileSync(path.resolve(__dirname, '../../resource/checker/checker-config.json'), 'utf8')
    )
    const anchor = registrations.findIndex(
      (entry: { checkerId: string }) => entry.checkerId === 'taint_flow_gin_input_inner'
    )
    assert.strictEqual(registrations[anchor + 1].checkerId, 'taint_flow_js_ssrf_guard')
  })
  it('registers an opt-in pack immediately after the required pack anchor', () => {
    const packs = JSON.parse(
      fs.readFileSync(path.resolve(__dirname, '../../resource/checker/checker-pack-config.json'), 'utf8')
    )
    const anchor = packs.findIndex(
      (entry: { checkerPackId: string }) => entry.checkerPackId === 'taint-flow-golang-default'
    )
    assert.strictEqual(packs[anchor + 1].checkerPackId, 'taint-flow-js-ssrf-guard')
    for (const pack of packs.filter((entry: { checkerPackId: string }) =>
      /javascript-(default|inner)$/.test(entry.checkerPackId)
    )) {
      assert.ok(!pack.checkerIds.includes('taint_flow_js_ssrf_guard'))
    }
  })
  it('keeps example sinks and built-in fallback sinks in sync', () => {
    const [rules] = JSON.parse(
      fs.readFileSync(
        path.resolve(__dirname, '../../resource/example-rule-config/rule_config_js_ssrf_guard.json'),
        'utf8'
      )
    )
    assert.deepStrictEqual(
      rules.sinks.FuncCallTaintSink.map((rule: { fsig: string }) => rule.fsig).sort(),
      [...SINKS].sort()
    )
    const checker = new Checker(new ResultManager())
    assert.deepStrictEqual(
      checker.checkerRuleConfigContent.sinks.FuncCallTaintSink.map((rule: { fsig: string }) => rule.fsig).sort(),
      [...SINKS].sort()
    )
  })
})
