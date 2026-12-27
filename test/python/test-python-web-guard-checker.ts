import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { describe, it } from 'mocha'
import { analyzePythonWebGuards, DEFAULT_WEB_SINKS } from '../../src/checker/taint/python/python-web-guards'
import type { PythonNode, WebCwe, WebSink } from '../../src/checker/taint/python/python-web-guards'

const PythonWebGuardChecker = require('../../src/checker/taint/python/python-web-guard-checker')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const TaintOutputStrategy = require('../../src/checker/common/output/taint-output-strategy')
const root = path.resolve(__dirname, '../..')
const filename = path.join(root, 'logs/pr41-validation-artifacts/fixture.py')
const id = (name: string): PythonNode => ({ type: 'Identifier', name })
const lit = (value: unknown): PythonNode => ({ type: 'Literal', value })
const member = (object: PythonNode, name: string): PythonNode => ({ type: 'MemberAccess', object, property: id(name) })
const ref = (name: string): PythonNode => {
  const parts = name.split('.')
  return parts.slice(1).reduce((node, part) => member(node, part), id(parts[0]))
}
const call = (
  name: string | PythonNode,
  args: PythonNode[] = [],
  kwargs: Record<string, PythonNode> = {}
): PythonNode => ({
  type: 'CallExpression',
  callee: typeof name === 'string' ? ref(name) : name,
  arguments: [...args, ...Object.values(kwargs)],
  names: [...args.map(() => ''), ...Object.keys(kwargs)],
})
const bin = (left: PythonNode, operator: string, right: PythonNode): PythonNode => ({
  type: 'BinaryExpression',
  operator,
  left,
  right,
})
const not = (argument: PythonNode): PythonNode => ({ type: 'UnaryExpression', operator: 'not', argument })
const tuple = (...elements: PythonNode[]): PythonNode => ({ type: 'TupleExpression', elements })
const allow = (...strings: string[]): PythonNode => tuple(...strings.map(lit))
const assign = (name: string, init: PythonNode): PythonNode => ({ type: 'VariableDeclaration', id: id(name), init })
const ret = (): PythonNode => ({ type: 'ReturnStatement' })
const iff = (test: PythonNode, consequent: PythonNode[], alternative: PythonNode[] = []): PythonNode => ({
  type: 'IfStatement',
  test,
  consequent: { type: 'ScopedStatement', body: consequent },
  alternative: { type: 'ScopedStatement', body: alternative },
})
const reject = (test: PythonNode): PythonNode => iff(test, [ret()])
const parse = (url = 'user', name = 'parsed'): PythonNode => assign(name, call('urllib.parse.urlparse', [id(url)]))
const scheme = (name = 'parsed'): PythonNode => bin(member(id(name), 'scheme'), 'in', allow('http', 'https'))
const host = (name = 'parsed'): PythonNode =>
  bin(member(id(name), 'hostname'), 'in', allow('api.example.com', 'cdn.example.com'))
const ipFlags = ['is_private', 'is_loopback', 'is_link_local', 'is_reserved', 'is_multicast']
const ipSetup = (): PythonNode[] => [
  parse(),
  assign('address', call('ipaddress.ip_address', [member(id('parsed'), 'hostname')])),
]
const ipReject = (flags = ipFlags): PythonNode =>
  reject(flags.map((flag) => member(id('address'), flag)).reduce((a, b) => bin(a, 'or', b)))

function annotate(ast: PythonNode): PythonNode {
  let line = 0
  const visited = new Set<PythonNode>()
  const visit = (node: PythonNode): void => {
    if (visited.has(node)) return
    visited.add(node)
    node.loc = { sourcefile: filename, start: { line: ++line, column: 1 }, end: { line, column: 15 } }
    node._meta = { nodehash: `web-${line}` }
    for (const [key, value] of Object.entries(node)) {
      if (key === 'loc' || key === '_meta' || key === 'parent') continue
      for (const child of Array.isArray(value) ? value : [value]) if (child?.type) visit(child)
    }
  }
  visit(ast)
  return ast
}

function program(statements: PythonNode[], params = ['user', 'other']): PythonNode {
  return annotate({
    type: 'CompileUnit',
    body: [
      {
        type: 'FunctionDefinition',
        id: id('endpoint'),
        parameters: params.map((name) => ({ type: 'Parameter', id: id(name) })),
        body: { type: 'ScopedStatement', body: statements },
      },
    ],
  })
}

function invoke(
  sink: WebSink,
  value: PythonNode,
  kwargs: Record<string, PythonNode> = {},
  keyword = false
): PythonNode {
  const args = sink.argumentIndex === 1 ? [lit('GET')] : []
  return keyword
    ? call(sink.fsig.replace('*.', 'Model.'), args, { [sink.argumentNames[0]]: value, ...kwargs })
    : call(sink.fsig.replace('*.', 'Model.'), [...args, value], kwargs)
}

interface Scenario {
  name: string
  build: () => PythonNode
  expected: WebCwe[]
}
const cases: Scenario[] = []
function scenario(name: string, statements: () => PythonNode[], expected: WebCwe[] = []): void {
  cases.push({ name, build: () => program(statements()), expected })
}
const expected = (sink: WebSink): WebCwe[] => [sink.cwe]

for (const sink of DEFAULT_WEB_SINKS) {
  const label = sink.fsig
  scenario(`${label}: raw source`, () => [invoke(sink, id('user'))], expected(sink))
  scenario(`${label}: concatenation`, () => [invoke(sink, bin(lit('prefix '), '+', id('user')))], expected(sink))
  scenario(`${label}: percent formatting`, () => [invoke(sink, bin(lit('prefix %s'), '%', id('user')))], expected(sink))
  scenario(
    `${label}: format method`,
    () => [invoke(sink, call(member(lit('prefix {}'), 'format'), [id('user')]))],
    expected(sink)
  )
  scenario(
    `${label}: f-string AST`,
    () => [invoke(sink, { type: 'TemplateLiteral', quasis: [lit('prefix ')], expressions: [id('user')] })],
    expected(sink)
  )
  scenario(`${label}: keyword source`, () => [invoke(sink, id('user'), {}, true)], expected(sink))
  scenario(`${label}: constant source with tainted context/params`, () => [
    invoke(sink, lit('constant'), { params: id('user'), name: id('other') }),
  ])
  scenario(`${label}: constant local`, () => [assign('value', lit('constant')), invoke(sink, id('value'))])
  scenario(`${label}: tainted alias`, () => [assign('value', id('user')), invoke(sink, id('value'))], expected(sink))
  scenario(
    `${label}: constant overwritten`,
    () => [assign('value', lit('constant')), assign('value', id('user')), invoke(sink, id('value'))],
    expected(sink)
  )
  scenario(`${label}: taint overwritten`, () => [
    assign('value', id('user')),
    assign('value', lit('constant')),
    invoke(sink, id('value')),
  ])
  scenario(`${label}: ignores unrelated tainted keyword`, () => [
    invoke(sink, lit('constant'), { headers: id('user') }),
  ])
}

for (const sink of DEFAULT_WEB_SINKS.filter((s) => s.cwe === 'CWE-89')) {
  for (const placeholder of ['%s', '?', ':name']) {
    scenario(`${sink.fsig}: bound parameter ${placeholder}`, () => [
      call(sink.fsig.replace('*.', 'Model.'), [lit(`SELECT * FROM u WHERE name = ${placeholder}`), tuple(id('user'))]),
    ])
  }
  const query = () => bin(lit('SELECT '), '+', id('user'))
  const valid = () => bin(id('user'), 'in', allow('name', 'age'))
  scenario(`${sink.fsig}: rejecting identifier allowlist`, () => [reject(not(valid())), invoke(sink, query())])
  scenario(`${sink.fsig}: positive identifier branch`, () => [iff(valid(), [invoke(sink, query())])])
  scenario(
    `${sink.fsig}: nonexiting identifier check`,
    () => [iff(not(valid()), [call('print', [lit('bad')])]), invoke(sink, query())],
    expected(sink)
  )
  scenario(`${sink.fsig}: late identifier check`, () => [invoke(sink, query()), reject(not(valid()))], expected(sink))
  scenario(
    `${sink.fsig}: identifier reassignment`,
    () => [reject(not(valid())), assign('user', id('other')), invoke(sink, query())],
    expected(sink)
  )
  scenario(
    `${sink.fsig}: dangerous literal allowlist`,
    () => [reject(bin(id('user'), 'not in', allow('name', 'name; statement'))), invoke(sink, query())],
    expected(sink)
  )
  scenario(
    `${sink.fsig}: nonconstant allowlist`,
    () => [reject(bin(id('user'), 'not in', tuple(lit('name'), id('other')))), invoke(sink, query())],
    expected(sink)
  )
  scenario(
    `${sink.fsig}: only one concatenated input checked`,
    () => [reject(not(valid())), invoke(sink, bin(query(), '+', id('other')))],
    expected(sink)
  )
  scenario(
    `${sink.fsig}: transformed value check cannot validate its operands`,
    () => [
      assign('combined', bin(id('user'), '+', id('other'))),
      reject(bin(id('combined'), 'not in', allow('name'))),
      invoke(sink, query()),
    ],
    expected(sink)
  )
  scenario(`${sink.fsig}: validated alias survives original reassignment`, () => [
    assign('column', id('user')),
    reject(bin(id('column'), 'not in', allow('name'))),
    assign('user', id('other')),
    invoke(sink, bin(lit('SELECT '), '+', id('column'))),
  ])
}

for (const sink of DEFAULT_WEB_SINKS.filter((s) => s.cwe === 'CWE-918')) {
  const send = (kwargs: Record<string, PythonNode> = {}) => invoke(sink, id('user'), kwargs)
  const redirects = () => ({ [sink.fsig.startsWith('httpx.') ? 'follow_redirects' : 'allow_redirects']: lit(false) })
  scenario(`${sink.fsig}: both URL allowlists`, () => [parse(), reject(not(scheme())), reject(not(host())), send()])
  scenario(`${sink.fsig}: combined rejecting URL allowlists`, () => [
    parse(),
    reject(bin(not(scheme()), 'or', not(host()))),
    send(),
  ])
  scenario(`${sink.fsig}: positive conjunction`, () => [parse(), iff(bin(scheme(), 'and', host()), [send()])])
  scenario(`${sink.fsig}: scheme alone`, () => [parse(), reject(not(scheme())), send()], expected(sink))
  scenario(`${sink.fsig}: hostname alone`, () => [parse(), reject(not(host())), send()], expected(sink))
  scenario(
    `${sink.fsig}: positive disjunction insufficient`,
    () => [parse(), iff(bin(scheme(), 'or', host()), [send()])],
    expected(sink)
  )
  scenario(
    `${sink.fsig}: wrong URL checked`,
    () => [parse('other'), reject(not(scheme())), reject(not(host())), send()],
    expected(sink)
  )
  scenario(
    `${sink.fsig}: late URL checks`,
    () => [parse(), send(), reject(not(scheme())), reject(not(host()))],
    expected(sink)
  )
  scenario(
    `${sink.fsig}: URL reassigned`,
    () => [parse(), reject(not(scheme())), reject(not(host())), assign('user', id('other')), send()],
    expected(sink)
  )
  scenario(
    `${sink.fsig}: parsed object reassigned`,
    () => [parse(), reject(not(scheme())), parse('other'), reject(not(host())), send()],
    expected(sink)
  )
  scenario(
    `${sink.fsig}: nonexiting URL rejection`,
    () => [parse(), iff(not(bin(scheme(), 'and', host())), [call('print', [lit('bad')])]), send()],
    expected(sink)
  )
  scenario(
    `${sink.fsig}: weak prefix`,
    () => [reject(not(call('user.startswith', [lit('https://api.example.com')]))), send()],
    expected(sink)
  )
  scenario(
    `${sink.fsig}: non-http scheme allowlist`,
    () => [
      parse(),
      reject(bin(member(id('parsed'), 'scheme'), 'not in', allow('https', 'file'))),
      reject(not(host())),
      send(),
    ],
    expected(sink)
  )
  scenario(
    `${sink.fsig}: dynamic hostname allowlist`,
    () => [
      parse(),
      reject(not(scheme())),
      reject(bin(member(id('parsed'), 'hostname'), 'not in', tuple(lit('api.example.com'), id('other')))),
      send(),
    ],
    expected(sink)
  )
  scenario(`${sink.fsig}: encoded path segment`, () => [
    invoke(
      sink,
      bin(lit('https://api.example.com/items/'), '+', call('urllib.parse.quote', [id('user')], { safe: lit('') }))
    ),
  ])
  scenario(`${sink.fsig}: encoded positional safe`, () => [
    invoke(sink, bin(lit('https://api.example.com/items/'), '+', call('urllib.parse.quote', [id('user'), lit('')]))),
  ])
  scenario(
    `${sink.fsig}: default quote safe`,
    () => [invoke(sink, bin(lit('https://api.example.com/items/'), '+', call('urllib.parse.quote', [id('user')])))],
    expected(sink)
  )
  scenario(
    `${sink.fsig}: quote slash safe`,
    () => [
      invoke(
        sink,
        bin(lit('https://api.example.com/items/'), '+', call('urllib.parse.quote', [id('user')], { safe: lit('/') }))
      ),
    ],
    expected(sink)
  )
  scenario(
    `${sink.fsig}: quote dynamic safe`,
    () => [
      invoke(
        sink,
        bin(lit('https://api.example.com/items/'), '+', call('urllib.parse.quote', [id('user')], { safe: id('other') }))
      ),
    ],
    expected(sink)
  )
  scenario(
    `${sink.fsig}: bare authority plus quote`,
    () => [
      invoke(
        sink,
        bin(lit('https://api.example.com'), '+', call('urllib.parse.quote', [id('user')], { safe: lit('') }))
      ),
    ],
    expected(sink)
  )
  scenario(
    `${sink.fsig}: encoded URL then raw addition`,
    () => [
      invoke(
        sink,
        bin(
          bin(lit('https://api.example.com/'), '+', call('urllib.parse.quote', [id('user')], { safe: lit('') })),
          '+',
          id('other')
        )
      ),
    ],
    expected(sink)
  )
  scenario(
    `${sink.fsig}: tainted base URL`,
    () => [invoke(sink, bin(id('other'), '+', call('urllib.parse.quote', [id('user')], { safe: lit('') })))],
    expected(sink)
  )
  scenario(
    `${sink.fsig}: complete IP check and redirect control`,
    () => [...ipSetup(), ipReject(), send(redirects())],
    sink.fsig === 'urllib.request.urlopen' ? expected(sink) : []
  )
  scenario(`${sink.fsig}: IP check default redirects`, () => [...ipSetup(), ipReject(), send()], expected(sink))
  scenario(
    `${sink.fsig}: IP check explicitly enabled redirects`,
    () => [
      ...ipSetup(),
      ipReject(),
      send({ [sink.fsig.startsWith('httpx.') ? 'follow_redirects' : 'allow_redirects']: lit(true) }),
    ],
    expected(sink)
  )
  scenario(
    `${sink.fsig}: IP check wrong URL`,
    () => [
      parse('other'),
      assign('address', call('ipaddress.ip_address', [member(id('parsed'), 'hostname')])),
      ipReject(),
      send(redirects()),
    ],
    expected(sink)
  )
  scenario(`${sink.fsig}: IP check late`, () => [...ipSetup(), send(redirects()), ipReject()], expected(sink))
  scenario(
    `${sink.fsig}: IP URL reassigned`,
    () => [...ipSetup(), ipReject(), assign('user', id('other')), send(redirects())],
    expected(sink)
  )
  for (const flag of ipFlags) {
    scenario(
      `${sink.fsig}: IP check missing ${flag}`,
      () => [...ipSetup(), ipReject(ipFlags.filter((f) => f !== flag)), send(redirects())],
      expected(sink)
    )
  }
}

scenario(
  'SSTI: context cannot validate concatenated template',
  () => [call('flask.render_template_string', [bin(lit('<p>'), '+', id('user'))], { name: id('other') })],
  ['CWE-1336']
)
scenario('SSTI: static file template context', () => [
  call('flask.render_template', [lit('page.html')], { name: id('user') }),
])
scenario('SQL: session text binding', () => [
  call('session.execute', [
    call('sqlalchemy.text', [lit('SELECT * FROM u WHERE id = :id')]),
    { type: 'ObjectExpression', properties: [{ type: 'ObjectProperty', key: lit('id'), value: id('user') }] },
  ]),
])
scenario(
  'SQL: session dynamic text reports wrapper and execute',
  () => [
    call('session.execute', [call('sqlalchemy.text', [bin(lit('SELECT '), '+', id('user'))]), tuple(id('other'))]),
  ],
  ['CWE-89', 'CWE-89']
)
scenario(
  'SSTI: environment instance',
  () => [assign('env', call('jinja2.Environment')), call('env.from_string', [id('user')])],
  ['CWE-1336']
)
scenario('SSRF: guarded URL alias', () => [
  assign('url', id('user')),
  parse('url'),
  reject(not(scheme())),
  reject(not(host())),
  call('requests.get', [id('url')]),
])
scenario(
  'SSRF: guarded alias does not cover changed URL',
  () => [
    assign('url', id('user')),
    parse('url'),
    reject(not(scheme())),
    reject(not(host())),
    assign('url', bin(id('url'), '+', id('other'))),
    call('requests.get', [id('url')]),
  ],
  ['CWE-918']
)
scenario(
  'SSRF: guard on sibling branch does not dominate',
  () => [parse(), iff(id('other'), [reject(not(scheme())), reject(not(host()))]), call('requests.get', [id('user')])],
  ['CWE-918']
)
scenario(
  'SQL: guard on sibling branch does not dominate',
  () => [
    iff(id('other'), [reject(bin(id('user'), 'not in', allow('name')))]),
    call('cursor.execute', [bin(lit('SELECT '), '+', id('user'))]),
  ],
  ['CWE-89']
)
scenario(
  'SQL: identical values at branch join',
  () => [
    assign('column', id('user')),
    iff(id('other'), [assign('column', id('user'))]),
    call('cursor.execute', [id('column')]),
  ],
  ['CWE-89']
)
scenario(
  'SSRF: loop check does not dominate following sink',
  () => [
    parse(),
    {
      type: 'WhileStatement',
      test: id('other'),
      body: { type: 'ScopedStatement', body: [reject(not(scheme())), reject(not(host()))] },
    },
    call('requests.get', [id('user')]),
  ],
  ['CWE-918']
)
scenario(
  'SQL: caught rejection does not dominate',
  () => [
    {
      type: 'TryStatement',
      body: {
        type: 'ScopedStatement',
        body: [iff(bin(id('user'), 'not in', allow('name')), [{ type: 'ThrowStatement' }])],
      },
      handlers: [{ type: 'CatchClause', body: { type: 'ScopedStatement', body: [] } }],
    },
    call('cursor.execute', [id('user')]),
  ],
  ['CWE-89']
)

function runChecker(ast: PythonNode, fileManager = false): { checker: any; manager: any; findings: any[]; sarif: any } {
  const manager = new ResultManager()
  const checker = new PythonWebGuardChecker(manager)
  checker.triggerAtStartOfAnalyze(
    fileManager
      ? { fileManager: { [filename]: { astNode: ast } } }
      : { language: 'python', pyAstParseManager: { [filename]: ast } }
  )
  const findings = manager.getFindings()[TaintOutputStrategy.outputStrategyId] || []
  const sarif = new TaintOutputStrategy().getTaintFlowAsSarif(findings, [])
  return { checker, manager, findings, sarif }
}

describe('Python web guard portable UAST matrix', function () {
  for (const entry of cases) {
    it(entry.name, function () {
      assert.deepStrictEqual(
        analyzePythonWebGuards(entry.build()).map((f) => f.sink.cwe),
        entry.expected
      )
    })
  }
})

describe('Python web guard real checker and SARIF matrix', function () {
  for (const entry of cases) {
    it(entry.name, function () {
      const { checker, findings, sarif } = runChecker(entry.build())
      assert.strictEqual(checker.getCheckerId(), 'taint_flow_python_web_guard')
      assert.deepStrictEqual(
        findings.map((f: any) => f.sinkInfo.cwe),
        entry.expected
      )
      const results = sarif.runs[0].results
      assert.strictEqual(results.length, entry.expected.length)
      for (const [i, result] of results.entries()) {
        assert.ok(result.message.text.includes(entry.expected[i]))
        assert.strictEqual(result.sinkInfo.cwe, entry.expected[i])
        assert.strictEqual(result.locations[0].physicalLocation.artifactLocation.uri, filename)
        assert.ok(result.locations[0].physicalLocation.region.startLine > 0)
        assert.strictEqual(result.entrypoint.functionName, 'endpoint')
        assert.strictEqual(result.codeFlows[0].threadFlows[0].locations.length, 2)
      }
    })
  }
})

describe('Python web guard registration and scope regressions', function () {
  it('loads through CheckerManager with the explicit checker ID', function () {
    const CheckerManager = require('../../src/engine/analyzer/common/checker-manager')
    const manager = new ResultManager()
    const ids = ['taint_flow_python_web_guard']
    const registry = new CheckerManager({}, ids, [], [], undefined, manager)
    assert.deepStrictEqual(Object.keys(registry.registered_checkers), ids)
    registry.checkAtStartOfAnalyze(
      { pyAstParseManager: { [filename]: program([call('requests.get', [id('user')])]) } },
      null,
      null,
      null,
      null
    )
    assert.strictEqual(manager.findings.taintflow.length, 1)
  })
  it('writes a report with the engine output strategy', function () {
    const config = require('../../src/config')
    const originalDir = config.reportDir
    const dir = path.join(root, 'logs/pr41-validation-artifacts')
    fs.mkdirSync(dir, { recursive: true })
    try {
      config.reportDir = dir
      const { manager } = runChecker(program([call('requests.get', [id('user')])]))
      new TaintOutputStrategy().outputFindings(manager, 'portable-report.sarif', config)
      const written = JSON.parse(fs.readFileSync(path.join(dir, 'portable-report.sarif'), 'utf8'))
      assert.strictEqual(written.version, '2.1.0')
      assert.strictEqual(written.runs[0].results[0].sinkInfo.cwe, 'CWE-918')
    } finally {
      config.reportDir = originalDir
    }
  })
  it('walks shared expression dependencies without exponential revisits', function () {
    const ast = program([
      reject(bin(id('user'), 'not in', allow('name'))),
      assign('query', id('user')),
      ...Array.from({ length: 80 }, () => assign('query', bin(id('query'), '+', id('query')))),
      call('cursor.execute', [id('query')]),
    ])
    assert.strictEqual(runChecker(ast).findings.length, 0)
  })
  it('resolves dotted module imports with their Python binding semantics', function () {
    const ast = program([
      assign('urllib', { type: 'ImportExpression', imported: id('urllib.parse') }),
      call('requests.get', [
        bin(lit('https://api.example.com/'), '+', call('urllib.parse.quote', [id('user')], { safe: lit('') })),
      ]),
    ])
    assert.strictEqual(runChecker(ast).findings.length, 0)
  })
  it('resolves aliases for dotted modules', function () {
    const ast = program([
      assign('parser', { type: 'ImportExpression', imported: id('urllib.parse') }),
      call('requests.get', [
        bin(lit('https://api.example.com/'), '+', call('parser.quote', [id('user')], { safe: lit('') })),
      ]),
    ])
    assert.strictEqual(runChecker(ast).findings.length, 0)
  })
  it('resolves conventional database receiver aliases', function () {
    const ast = program([assign('c', id('cursor')), call('c.execute', [id('user')])], ['cursor', 'user'])
    assert.strictEqual(runChecker(ast).findings.length, 1)
  })
  it('does not use guarded callee taint to sanitize a new source argument', function () {
    const ast = program([
      assign('column', call('request.args.get', [lit('column')])),
      reject(bin(id('column'), 'not in', allow('name'))),
      call('cursor.execute', [
        bin(bin(lit('SELECT '), '+', id('column')), '+', call('request.args.get', [lit('where')])),
      ]),
    ])
    assert.strictEqual(runChecker(ast).findings.length, 1)
  })
  it('suppresses an allowlisted request value', function () {
    const ast = program([
      assign('column', call('request.args.get', [lit('column')])),
      reject(bin(id('column'), 'not in', allow('name', 'age'))),
      call('cursor.execute', [bin(lit('SELECT '), '+', id('column'))]),
    ])
    assert.strictEqual(runChecker(ast).findings.length, 0)
  })
  it('does not trust a guard for a previously built query after source reassignment', function () {
    const ast = program([
      assign('query', bin(lit('SELECT '), '+', id('user'))),
      assign('user', id('other')),
      reject(bin(id('user'), 'not in', allow('name', 'age'))),
      call('cursor.execute', [id('query')]),
    ])
    assert.strictEqual(runChecker(ast).findings.length, 1)
  })
  it('invalidates URL facts on property writes', function () {
    const ast = program([
      parse(),
      reject(not(scheme())),
      reject(not(host())),
      { type: 'AssignmentExpression', operator: '=', left: member(id('parsed'), 'hostname'), right: id('other') },
      call('requests.get', [id('user')]),
    ])
    assert.strictEqual(runChecker(ast).findings.length, 1)
  })
  it('retains both guarded paths at a join', function () {
    const checks = () => [reject(not(scheme())), reject(not(host()))]
    const ast = program([parse(), iff(id('other'), checks(), checks()), call('requests.get', [id('user')])])
    assert.strictEqual(runChecker(ast).findings.length, 0)
  })
  it('does not accept the Requests redirect keyword for HTTPX', function () {
    const ast = program([...ipSetup(), ipReject(), call('httpx.get', [id('user')], { allow_redirects: lit(false) })])
    assert.strictEqual(runChecker(ast).findings.length, 1)
  })
  it('does not accept redirect options supplied only through a dynamic mapping', function () {
    const send = call('requests.get', [id('user')], { allow_redirects: lit(false) })
    send.arguments.push({ type: 'SpreadElement', argument: id('other') })
    send.names.push('**')
    const ast = program([...ipSetup(), ipReject(), send])
    assert.strictEqual(runChecker(ast).findings.length, 1)
  })
  it('keeps the fallback and example rules identical', function () {
    const example = JSON.parse(
      fs.readFileSync(path.join(root, 'resource/example-rule-config/rule_config_python_web_guard.json'), 'utf8')
    )
    assert.deepStrictEqual(example[0].sinks.FuncCallTaintSink, DEFAULT_WEB_SINKS)
  })
  it('uses exactly the requested registry anchor and stays opt-in', function () {
    const registry = JSON.parse(fs.readFileSync(path.join(root, 'resource/checker/checker-config.json'), 'utf8'))
    const index = registry.findIndex((r: any) => r.checkerId === 'taint_flow_python_web_guard')
    assert.strictEqual(registry[index - 1].checkerId, 'taint_flow_python_agentuniverse_input')
    const packs = fs.readFileSync(path.join(root, 'resource/checker/checker-pack-config.json'), 'utf8')
    assert.ok(!packs.includes('taint_flow_python_web_guard'))
  })
  it('supports SDK fileManager records and deduplicates repeat hooks', function () {
    const ast = program([call('requests.get', [id('user')])])
    const { checker, manager } = runChecker(ast, true)
    checker.triggerAtStartOfAnalyze({ fileManager: { [filename]: { astNode: ast } } })
    assert.strictEqual(manager.findings.taintflow.length, 1)
  })
  it('handles symbol-table file records', function () {
    const ast = program([call('requests.get', [id('user')])])
    const manager = new ResultManager()
    new PythonWebGuardChecker(manager).triggerAtStartOfAnalyze({
      fileManager: { [filename]: 'symuuid_test' },
      symbolTable: new Map([['symuuid_test', { ast: { node: ast } }]]),
    })
    assert.strictEqual(manager.findings.taintflow.length, 1)
  })
  it('does not scan another language', function () {
    const manager = new ResultManager()
    new PythonWebGuardChecker(manager).triggerAtStartOfAnalyze({
      language: 'java',
      pyAstParseManager: { [filename]: program([call('requests.get', [id('user')])]) },
    })
    assert.deepStrictEqual(manager.findings, {})
  })
  it('resolves imported sink aliases', function () {
    const ast = program([
      assign('fetch', { type: 'ImportExpression', from: lit('requests'), imported: id('get') }),
      call('fetch', [id('user')]),
    ])
    assert.strictEqual(runChecker(ast).findings.length, 1)
  })
  it('resolves imported sanitizer aliases', function () {
    const ast = program([
      assign('encode', { type: 'ImportExpression', from: lit('urllib.parse'), imported: id('quote') }),
      call('requests.get', [
        bin(lit('https://api.example.com/'), '+', call('encode', [id('user')], { safe: lit('') })),
      ]),
    ])
    assert.strictEqual(runChecker(ast).findings.length, 0)
  })
  it('does not trust a shadowed quote helper', function () {
    const ast = program([
      assign('urllib', id('other')),
      call('requests.get', [
        bin(lit('https://api.example.com/'), '+', call('urllib.parse.quote', [id('user')], { safe: lit('') })),
      ]),
    ])
    assert.strictEqual(runChecker(ast).findings.length, 1)
  })
  it('marks Flask request access without parameters', function () {
    const ast = program([call('cursor.execute', [call('request.args.get', [lit('q')])])], [])
    assert.strictEqual(runChecker(ast).findings.length, 1)
  })
  it('marks Django request parameter access', function () {
    const ast = program([call('cursor.execute', [call('user.GET.get', [lit('q')])])])
    assert.strictEqual(runChecker(ast).findings.length, 1)
  })
  it('supports module-level input sources', function () {
    const ast = annotate({
      type: 'CompileUnit',
      body: [assign('value', call('input')), call('requests.get', [id('value')])],
    })
    const { findings, sarif } = runChecker(ast)
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(sarif.runs[0].results[0].entrypoint.functionName, '<module>')
  })
  it('keeps functions isolated', function () {
    const first = program([parse(), reject(not(scheme())), reject(not(host()))])
    const second = program([call('requests.get', [id('user')])])
    first.body.push(second.body[0])
    assert.strictEqual(runChecker(annotate(first)).findings.length, 1)
  })
  it('accepts additive sink configuration', function () {
    const manager = new ResultManager()
    const checker = new PythonWebGuardChecker(manager)
    checker.checkerRuleConfigContent = {
      sinks: {
        FuncCallTaintSink: [{ fsig: 'custom.fetch', cwe: 'CWE-918', argumentIndex: 0, argumentNames: ['url'] }],
      },
    }
    checker.triggerAtStartOfAnalyze({
      pyAstParseManager: { [filename]: program([call('custom.fetch', [id('user')])]) },
    })
    assert.strictEqual(manager.findings.taintflow.length, 1)
  })
  it('ignores malformed sink configuration', function () {
    const manager = new ResultManager()
    const checker = new PythonWebGuardChecker(manager)
    checker.checkerRuleConfigContent = { sinks: { FuncCallTaintSink: [{ fsig: 'custom.fetch', cwe: 'CWE-918' }] } }
    checker.triggerAtStartOfAnalyze({
      pyAstParseManager: { [filename]: program([call('custom.fetch', [id('user')])]) },
    })
    assert.deepStrictEqual(manager.findings, {})
  })
  it('handles parent links without walking cycles', function () {
    const ast = program([call('requests.get', [id('user')])])
    ast.body[0].parent = ast
    assert.strictEqual(runChecker(ast).findings.length, 1)
  })
  it('does not cap the finding count at ten', function () {
    const ast = program(Array.from({ length: 35 }, () => call('requests.get', [id('user')])))
    assert.strictEqual(runChecker(ast).sarif.runs[0].results.length, 35)
  })
})

// Enable on a Linux/WSL checkout with native node_modules and uast4py installed.
// The portable matrix always runs; no Python web endpoints are executed.
describe('Python web guard live PythonAnalyzer/uast4py', function () {
  it('checks parsed Python and writes real SARIF through --checkerIds', async function () {
    if (process.env.YASA_WEB_GUARD_LIVE !== '1') this.skip()
    this.timeout(120000)
    const sdk = process.env.YASA_UAST_SDK_PATH || path.join(root, 'deps')
    assert.ok(fs.existsSync(path.join(sdk, 'uast4py/uast4py')), 'live mode requires uast4py')
    const dir = path.join(root, 'logs/pr41-validation-artifacts/live')
    fs.mkdirSync(dir, { recursive: true })
    fs.writeFileSync(
      path.join(dir, 'web.py'),
      [
        'import requests',
        'from flask import render_template_string',
        'def endpoint(user, cursor):',
        '    cursor.execute("SELECT " + user)',
        '    cursor.execute("SELECT * FROM u WHERE id = %s", (user,))',
        '    render_template_string("<p>" + user)',
        '    render_template_string("<p>{{ name }}</p>", name=user)',
        '    requests.get(user)',
        '',
      ].join('\n')
    )
    const { execute } = require('../../src/interface/starter')
    await execute(
      null,
      [
        dir,
        '--analyzer',
        'PythonAnalyzer',
        '--checkerIds',
        'taint_flow_python_web_guard',
        '--uastSDKPath',
        sdk,
        '--report',
        path.join(dir, 'report'),
      ],
      () => {}
    )
    const sarif = JSON.parse(fs.readFileSync(path.join(dir, 'report/report.sarif'), 'utf8'))
    assert.deepStrictEqual(sarif.runs[0].results.map((r: any) => r.sinkInfo.cwe).sort(), [
      'CWE-1336',
      'CWE-89',
      'CWE-918',
    ])
    assert.deepStrictEqual(
      sarif.runs[0].results
        .map((r: any) => r.locations[0].physicalLocation.region.startLine)
        .sort((a: number, b: number) => a - b),
      [4, 6, 8]
    )
  })
})
