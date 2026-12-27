import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { describe, it } from 'mocha'
import {
  analyzePythonPathGuards,
  DEFAULT_PATH_SINKS,
} from '../../src/checker/taint/python/python-path-traversal-guards'
import type { PathSink, PythonNode } from '../../src/checker/taint/python/python-path-traversal-guards'

const Checker = require('../../src/checker/taint/python/python-path-traversal-guard-checker')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const Output = require('../../src/checker/common/output/taint-output-strategy')
const root = path.resolve(__dirname, '../..')
const artifacts = path.join(root, 'logs/pr50-validation-artifacts')
const filename = path.join(artifacts, 'portable.py')
const checkerId = 'taint_flow_python_path_traversal_guard'
const examplePath = path.join(root, 'resource/example-rule-config/rule_config_python_path_traversal_guard.json')
const example = JSON.parse(fs.readFileSync(examplePath, 'utf8'))[0]
const id = (name: string): PythonNode => ({ type: 'Identifier', name })
const lit = (value: unknown): PythonNode => ({ type: 'Literal', value })
const member = (object: PythonNode, name: string): PythonNode => ({ type: 'MemberAccess', object, property: id(name) })
const ref = (name: string): PythonNode =>
  name
    .split('.')
    .slice(1)
    .reduce((node, part) => member(node, part), id(name.split('.')[0]))
const call = (
  name: string | PythonNode,
  args: PythonNode[] = [],
  kwargs: Record<string, PythonNode> = {}
): PythonNode => ({
  type: 'CallExpression',
  callee: typeof name === 'string' ? ref(name) : name,
  arguments: [
    ...args,
    ...Object.entries(kwargs).map(([name, init]) => ({ type: 'VariableDeclaration', id: id(name), init })),
  ],
})
const assign = (name: string, right: PythonNode): PythonNode => ({
  type: 'AssignmentExpression',
  left: ref(name),
  right,
  operator: '=',
})
const bin = (left: PythonNode, operator: string, right: PythonNode): PythonNode => ({
  type: 'BinaryExpression',
  left,
  operator,
  right,
})
const not = (argument: PythonNode): PythonNode => ({ type: 'UnaryExpression', operator: '!', argument })
const list = (...elements: PythonNode[]): PythonNode => ({ type: 'ArrayExpression', elements })
const tuple = (...elements: PythonNode[]): PythonNode => ({ type: 'TupleExpression', elements })
const set = (...elements: PythonNode[]): PythonNode => ({ type: 'SetExpression', elements })
const dict = (values: Record<string, PythonNode>): PythonNode => ({
  type: 'ObjectExpression',
  properties: Object.entries(values).map(([name, value]) => ({ type: 'ObjectProperty', key: lit(name), value })),
})
const subscript = (object: PythonNode, property: PythonNode): PythonNode => ({
  type: 'MemberAccess',
  object,
  property,
  computed: true,
})
const ret = (): PythonNode => ({ type: 'ReturnStatement' })
const raise = (): PythonNode => ({ type: 'ThrowStatement', argument: call('ValueError', [lit('rejected')]) })
const iff = (test: PythonNode, consequent: PythonNode[], alternative: PythonNode[] = []): PythonNode => ({
  type: 'IfStatement',
  test,
  consequent: { type: 'ScopedStatement', body: consequent },
  alternative: { type: 'ScopedStatement', body: alternative },
})
const reject = (test: PythonNode, exit: PythonNode = ret()): PythonNode => iff(test, [exit])
const loop = (iterable: PythonNode, statements: PythonNode[]): PythonNode => ({
  type: 'RangeStatement',
  value: id('item'),
  right: iterable,
  body: { type: 'ScopedStatement', body: statements },
})
const imported = (name: string, from: string, alias = name): PythonNode => ({
  type: 'VariableDeclaration',
  id: id(alias),
  init: { type: 'ImportExpression', imported: id(name), from: lit(from) },
})
const base = (): PythonNode => lit('/srv/files')
const joinPath = (name: PythonNode = id('user')): PythonNode => call('os.path.join', [base(), name])
const canon = (node: PythonNode, method = 'realpath'): PythonNode => call(`os.path.${method}`, [node])
const pathlib = (node: PythonNode): PythonNode => call('pathlib.Path', [node])
const resolved = (node: PythonNode): PythonNode => call(member(pathlib(node), 'resolve'))
const canonicalSetup = (method = 'realpath'): PythonNode[] => [
  assign('base_real', canon(base(), method)),
  assign('target', canon(joinPath(), method)),
]
const commonCheck = (): PythonNode =>
  bin(call('os.path.commonpath', [list(id('base_real'), id('target'))]), '==', id('base_real'))
const prefixCheck = (separator = true): PythonNode =>
  call(member(id('target'), 'startswith'), [separator ? bin(id('base_real'), '+', ref('os.sep')) : id('base_real')])
const relativeSetup = (): PythonNode[] => [
  assign('base_real', resolved(base())),
  assign('target', call(member(bin(pathlib(base()), '/', id('user')), 'resolve'))),
]
const relativeCheck = (): PythonNode => call(member(id('target'), 'is_relative_to'), [id('base_real')])
const safeRegex = (): PythonNode => call('re.fullmatch', [lit('[A-Za-z0-9_-]+\\.txt'), id('user')])

function annotate(ast: PythonNode): PythonNode {
  let line = 0
  const visited = new Set<PythonNode>()
  function visit(node: PythonNode): void {
    if (visited.has(node)) return
    visited.add(node)
    node.loc = { sourcefile: filename, start: { line: ++line, column: 1 }, end: { line, column: 15 } }
    node._meta = { nodehash: `path-${line}` }
    for (const [key, value] of Object.entries(node)) {
      if (['loc', '_meta', 'parent'].includes(key)) continue
      for (const child of Array.isArray(value) ? value : [value]) if (child?.type) visit(child)
    }
  }
  visit(ast)
  return ast
}
function program(
  statements: PythonNode[],
  params = ['user', 'other', 'tar', 'zf', 'item'],
  functionName = 'endpoint'
): PythonNode {
  return annotate({
    type: 'CompileUnit',
    body: [
      {
        type: 'FunctionDefinition',
        id: id(functionName),
        parameters: params.map((name) => ({ type: 'Parameter', id: id(name) })),
        body: { type: 'ScopedStatement', body: statements },
      },
    ],
  })
}
function invoke(sink: PathSink, value: PythonNode, keyword = false, destination = false): PythonNode {
  let node: PythonNode
  if (sink.receiver) {
    const method = sink.fsig.split('.').pop()!
    node = call(member(pathlib(value), method), method.startsWith('write_') ? [id('other')] : [])
  } else if (sink.argumentIndexes.length === 2) {
    const values = destination ? [lit('/srv/source.txt'), value] : [value, lit('/srv/destination.txt')]
    node = keyword ? call(sink.fsig, [], { src: values[0], dst: values[1] }) : call(sink.fsig, values)
  } else node = keyword ? call(sink.fsig, [], { [sink.argumentNames[0]]: value }) : call(sink.fsig, [value])
  node._sink = sink.fsig
  return node
}
interface Scenario {
  name: string
  build: () => PythonNode[]
  expected: number
  sink: string
}
const cases: Scenario[] = []
function scenario(name: string, sink: string, build: () => PythonNode[], expected = 0): void {
  cases.push({ name, sink, build, expected })
}

for (const sink of DEFAULT_PATH_SINKS.filter((sink) => !sink.archive && !sink.directory)) {
  const vulnerable: Record<string, () => PythonNode[]> = {
    'direct input': () => [invoke(sink, id('user'))],
    'keyword input': () => [invoke(sink, id('user'), true)],
    'unconfined join': () => [invoke(sink, joinPath())],
    'normpath alone': () => [invoke(sink, call('os.path.normpath', [joinPath()]))],
    'naive replace': () => [invoke(sink, call(member(id('user'), 'replace'), [lit('../'), lit('')]))],
    'dot exclusion alone': () => [reject(bin(lit('..'), 'in', id('user'))), invoke(sink, joinPath())],
    'sibling prefix': () => [...canonicalSetup(), reject(not(prefixCheck(false))), invoke(sink, id('target'))],
    'missing early exit': () => [
      ...canonicalSetup(),
      iff(not(commonCheck()), [call('print', [lit('rejected')])]),
      invoke(sink, id('target')),
    ],
    'post-guard reassignment': () => [
      ...canonicalSetup(),
      reject(not(commonCheck())),
      assign('target', id('other')),
      invoke(sink, id('target')),
    ],
    'late guard': () => [...canonicalSetup(), invoke(sink, id('target')), reject(not(commonCheck()))],
    'different value': () => [...canonicalSetup(), reject(not(commonCheck())), invoke(sink, id('other'))],
    'branch-only guard': () => [
      ...canonicalSetup(),
      iff(id('other'), [reject(not(commonCheck()))]),
      invoke(sink, id('target')),
    ],
    'tainted base': () => [
      invoke(sink, call('os.path.join', [id('other'), call('werkzeug.utils.secure_filename', [id('user')])])),
    ],
    'secure filename without base': () => [invoke(sink, call('werkzeug.utils.secure_filename', [id('user')]))],
    'unchecked basename': () => [invoke(sink, joinPath(call('os.path.basename', [id('user')])))],
    'incomplete basename rejection': () => [
      assign('name', call('os.path.basename', [id('user')])),
      reject(bin(id('name'), '==', lit('..'))),
      invoke(sink, joinPath(id('name'))),
    ],
    'regex search': () => [
      reject(not(call('re.search', [lit('[A-Za-z0-9_-]+\\.txt'), id('user')]))),
      invoke(sink, id('user')),
    ],
    'permissive fullmatch': () => [
      reject(not(call('re.fullmatch', [lit('.+'), id('user')]))),
      invoke(sink, id('user')),
    ],
    'raw is_relative_to': () => [
      assign('target', pathlib(joinPath())),
      reject(not(relativeCheck())),
      invoke(sink, id('target')),
    ],
    'commonprefix instead of commonpath': () => [
      ...canonicalSetup(),
      reject(bin(call('os.path.commonprefix', [list(id('base_real'), id('target'))]), '!=', id('base_real'))),
      invoke(sink, id('target')),
    ],
    'mutated allowlist': () => [
      assign('allowed', list(lit('/srv/one.txt'))),
      call(member(id('allowed'), 'append'), [id('other')]),
      reject(bin(id('user'), 'not in', id('allowed'))),
      invoke(sink, id('user')),
    ],
    'allowlist with tainted value': () => [
      assign('allowed', dict({ one: id('other') })),
      invoke(sink, subscript(id('allowed'), id('user'))),
    ],
    'mapping tainted default': () => [
      assign('allowed', dict({ one: lit('/srv/one.txt') })),
      invoke(sink, call(member(id('allowed'), 'get'), [id('user'), id('other')])),
    ],
    'caught validation failure': () => [
      {
        type: 'TryStatement',
        body: { type: 'ScopedStatement', body: [...canonicalSetup(), reject(not(commonCheck()), raise())] },
        handlers: [
          { type: 'CatchClause', body: { type: 'ScopedStatement', body: [call('print', [lit('rejected')])] } },
        ],
      },
      invoke(sink, id('user')),
    ],
  }
  const safeCases: Record<string, () => PythonNode[]> = {
    'constant path': () => [invoke(sink, lit('/srv/static.txt'))],
    'realpath commonpath return': () => [...canonicalSetup(), reject(not(commonCheck())), invoke(sink, id('target'))],
    'abspath commonpath raise': () => [
      ...canonicalSetup('abspath'),
      reject(not(commonCheck()), raise()),
      invoke(sink, id('target')),
    ],
    'boundary prefix': () => [...canonicalSetup(), reject(not(prefixCheck())), invoke(sink, id('target'))],
    'boundary prefix or equality': () => [
      ...canonicalSetup(),
      reject(not(bin(prefixCheck(), 'or', bin(id('target'), '==', id('base_real'))))),
      invoke(sink, id('target')),
    ],
    'resolved relative path': () => [...relativeSetup(), reject(not(relativeCheck())), invoke(sink, id('target'))],
    'resolved parents membership': () => [
      ...relativeSetup(),
      reject(bin(id('base_real'), 'not in', member(id('target'), 'parents'))),
      invoke(sink, id('target')),
    ],
    'secure filename under constant base': () => [
      invoke(sink, joinPath(call('werkzeug.utils.secure_filename', [id('user')]))),
    ],
    'checked basename': () => [
      assign('name', call('os.path.basename', [id('user')])),
      reject(bin(id('name'), 'in', tuple(lit(''), lit('.'), lit('..')))),
      invoke(sink, joinPath(id('name'))),
    ],
    'separate basename checks': () => [
      assign('name', call('os.path.basename', [id('user')])),
      reject(bin(not(id('name')), 'or', bin(id('name'), 'in', tuple(lit('.'), lit('..'))))),
      invoke(sink, joinPath(id('name'))),
    ],
    'strict filename fullmatch': () => [reject(not(safeRegex())), invoke(sink, id('user'))],
    'compiled strict fullmatch': () => [
      assign('pattern', call('re.compile', [lit('[A-Za-z0-9_-]+\\.txt')])),
      reject(not(call(member(id('pattern'), 'fullmatch'), [id('user')]))),
      invoke(sink, id('user')),
    ],
    'constant dictionary selection': () => [
      assign('allowed', dict({ one: lit('/srv/one.txt'), two: lit('/srv/two.txt') })),
      invoke(sink, subscript(id('allowed'), id('user'))),
    ],
    'constant mapping get': () => [
      assign('allowed', dict({ one: lit('/srv/one.txt') })),
      invoke(sink, call(member(id('allowed'), 'get'), [id('user')])),
    ],
    'constant tuple selection': () => [
      assign('allowed', tuple(lit('/srv/one.txt'), lit('/srv/two.txt'))),
      invoke(sink, subscript(id('allowed'), id('user'))),
    ],
    'constant tuple membership': () => [
      reject(bin(id('user'), 'not in', tuple(lit('/srv/one.txt'), lit('/srv/two.txt')))),
      invoke(sink, id('user')),
    ],
    'constant set membership': () => [
      reject(bin(id('user'), 'not in', set(lit('/srv/one.txt'), lit('/srv/two.txt')))),
      invoke(sink, id('user')),
    ],
    'guarded positive branch': () => [...canonicalSetup(), iff(commonCheck(), [invoke(sink, id('target'))])],
    'old checked value after input changes': () => [
      ...canonicalSetup(),
      reject(not(commonCheck())),
      assign('user', id('other')),
      invoke(sink, id('target')),
    ],
  }
  for (const [name, build] of Object.entries(vulnerable)) scenario(`${sink.fsig}: ${name}`, sink.fsig, build, 1)
  for (const [name, build] of Object.entries(safeCases)) scenario(`${sink.fsig}: ${name}`, sink.fsig, build)
  if (sink.argumentIndexes.length === 2) {
    scenario(`${sink.fsig}: destination input`, sink.fsig, () => [invoke(sink, id('user'), false, true)], 1)
    scenario(`${sink.fsig}: destination keyword input`, sink.fsig, () => [invoke(sink, id('user'), true, true)], 1)
  }
}

for (const sink of DEFAULT_PATH_SINKS.filter((sink) => sink.archive)) {
  const tar = sink.archive === 'tar'
  const all = sink.fsig.endsWith('extractall')
  const constructor = tar ? 'tarfile.open' : 'zipfile.ZipFile'
  const collection = (): PythonNode => call('arc.' + (tar ? 'getmembers' : 'infolist'))
  const setup = (): PythonNode[] => [assign('arc', call(constructor, [id('user')])), assign('dest', canon(base()))]
  const target = (): PythonNode =>
    assign('target', canon(call('os.path.join', [id('dest'), member(id('item'), tar ? 'name' : 'filename')])))
  const check = (): PythonNode => bin(call('os.path.commonpath', [list(id('dest'), id('target'))]), '==', id('dest'))
  const links = (): PythonNode => reject(bin(call('item.issym'), 'or', call('item.islnk')), raise())
  const extraction = (dest = id('dest'), kwargs = false): PythonNode => {
    const method = all ? 'extractall' : 'extract'
    const node = kwargs
      ? call('arc.' + method, all ? [] : [id('item')], { path: dest })
      : call('arc.' + method, all ? [dest] : [id('item'), dest])
    node._sink = sink.fsig
    return node
  }
  const checked = (checks: PythonNode[], tail: PythonNode[] = []): PythonNode[] => [
    ...setup(),
    loop(collection(), [target(), ...checks, ...(all ? [] : [extraction()]), ...tail]),
    ...(all ? [extraction()] : []),
  ]
  scenario(`${sink.fsig}: no member validation`, sink.fsig, () => [...setup(), extraction()], 1)
  scenario(
    `${sink.fsig}: keyword destination without validation`,
    sink.fsig,
    () => [...setup(), extraction(id('dest'), true)],
    1
  )
  scenario(`${sink.fsig}: member containment and link rejection`, sink.fsig, () =>
    checked([reject(not(check()), raise()), ...(tar ? [links()] : [])])
  )
  scenario(
    `${sink.fsig}: containment without link rejection`,
    sink.fsig,
    () => checked([reject(not(check()), raise())]),
    tar ? 1 : 0
  )
  scenario(
    `${sink.fsig}: missing hardlink rejection`,
    sink.fsig,
    () => checked([reject(not(check()), raise()), reject(call('item.issym'), raise())]),
    tar ? 1 : 0
  )
  scenario(
    `${sink.fsig}: nonexiting rejection`,
    sink.fsig,
    () => checked([iff(not(check()), [call('print', [lit('rejected')])]), links()]),
    1
  )
  scenario(
    `${sink.fsig}: weak member prefix`,
    sink.fsig,
    () => checked([reject(not(call('target.startswith', [id('dest')])), raise()), links()]),
    1
  )
  scenario(
    `${sink.fsig}: different destination`,
    sink.fsig,
    () => {
      const nodes = checked([reject(not(check()), raise()), links()])
      const owner = all ? nodes : nodes.find((n) => n.type === 'RangeStatement')!.body.body
      owner.splice(owner.length - 1, 0, assign('dest', id('other')))
      return nodes
    },
    1
  )
  scenario(
    `${sink.fsig}: mutated member name`,
    sink.fsig,
    () => checked([reject(not(check()), raise()), links(), assign(tar ? 'item.name' : 'item.filename', id('other'))]),
    1
  )
  scenario(`${sink.fsig}: pathlib member containment`, sink.fsig, () => {
    const nodes = setup()
    nodes[1] = assign('dest', resolved(base()))
    nodes.push(
      loop(collection(), [
        assign(
          'target',
          call(member(bin(pathlib(id('dest')), '/', member(id('item'), tar ? 'name' : 'filename')), 'resolve'))
        ),
        reject(not(call('target.is_relative_to', [id('dest')])), raise()),
        ...(tar ? [links()] : []),
        ...(all ? [] : [extraction()]),
      ]),
      ...(all ? [extraction()] : [])
    )
    return nodes
  })
  if (all) {
    for (const type of ['ContinueStatement', 'BreakStatement'])
      scenario(
        `${sink.fsig}: ${type} skips validation`,
        sink.fsig,
        () => checked([reject(not(check()), { type }), links()]),
        1
      )
    scenario(
      `${sink.fsig}: validation of another archive`,
      sink.fsig,
      () => [
        ...setup(),
        assign('other_arc', call(constructor, [id('other')])),
        loop(call(member(id('other_arc'), tar ? 'getmembers' : 'infolist')), [
          target(),
          reject(not(check()), raise()),
          links(),
        ]),
        extraction(),
      ],
      1
    )
    scenario(
      `${sink.fsig}: dynamic members override`,
      sink.fsig,
      () => {
        const nodes = checked([reject(not(check()), raise()), links()])
        const last = nodes[nodes.length - 1]
        last.arguments.push({ type: 'VariableDeclaration', id: id('members'), init: id('other') })
        return nodes
      },
      1
    )
  }
}
scenario('safe send_from_directory', 'flask.send_from_directory', () => [
  call('flask.send_from_directory', [base(), id('user')]),
])
scenario(
  'dynamic send_from_directory root',
  'flask.send_from_directory',
  () => [invoke(DEFAULT_PATH_SINKS.find((s) => s.directory)!, id('user'))],
  1
)

function runChecker(ast: PythonNode, configured = false): { checker: any; manager: any; findings: any[]; sarif: any } {
  const manager = new ResultManager()
  const checker = new Checker(manager)
  checker.checkerRuleConfigContent = configured ? JSON.parse(JSON.stringify(example)) : {}
  checker.triggerAtStartOfAnalyze({ language: 'python', pyAstParseManager: { [filename]: ast } })
  const findings = manager.getFindings()[Output.outputStrategyId] || []
  return { checker, manager, findings, sarif: new Output().getTaintFlowAsSarif(findings, []) }
}

describe('Python path traversal portable UAST matrix', function () {
  for (const entry of cases)
    it(entry.name, function () {
      const findings = analyzePythonPathGuards(program(entry.build()))
      assert.strictEqual(findings.length, entry.expected)
      for (const finding of findings) assert.strictEqual(finding.sink.fsig, entry.sink)
    })
})
describe('Python path traversal checker and exact SARIF parity matrix', function () {
  for (const entry of cases)
    it(entry.name, function () {
      const ast = program(entry.build())
      const fallback = runChecker(ast)
      const configured = runChecker(ast, true)
      assert.strictEqual(fallback.findings.length, entry.expected)
      assert.deepStrictEqual(fallback.sarif, configured.sarif)
      assert.strictEqual(fallback.sarif.version, '2.1.0')
      for (const result of fallback.sarif.runs[0].results) {
        assert.strictEqual(result.sinkInfo.cwe, 'CWE-22')
        assert.strictEqual(result.sinkInfo.fsig, entry.sink)
        assert.strictEqual(result.entrypoint.functionName, 'endpoint')
        assert.strictEqual(result.locations[0].physicalLocation.artifactLocation.uri, filename)
        assert.ok(result.locations[0].physicalLocation.region.startLine > 0)
        assert.strictEqual(result.codeFlows[0].threadFlows[0].locations.length, 2)
      }
    })
})

describe('Python path traversal registration, sources and mutation regressions', function () {
  this.timeout(15000)
  it('has identical fallback and example sinks', function () {
    assert.deepStrictEqual(example.sinks.FuncCallTaintSink, DEFAULT_PATH_SINKS)
  })
  it('uses the required registry anchor and remains opt-in', function () {
    const registry = JSON.parse(fs.readFileSync(path.join(root, 'resource/checker/checker-config.json'), 'utf8'))
    const index = registry.findIndex((entry: any) => entry.checkerId === checkerId)
    assert.strictEqual(registry[index - 1].checkerId, 'taint_flow_python_input_inner')
    assert.ok(
      !fs.readFileSync(path.join(root, 'resource/checker/checker-pack-config.json'), 'utf8').includes(checkerId)
    )
  })
  it('loads through CheckerManager using the explicit ID', function () {
    const Manager = require('../../src/engine/analyzer/common/checker-manager')
    const result = new ResultManager()
    const manager = new Manager({}, [checkerId], [], [], undefined, result)
    assert.deepStrictEqual(Object.keys(manager.registered_checkers), [checkerId])
    manager.checkAtStartOfAnalyze(
      { pyAstParseManager: { [filename]: program([call('open', [id('user')])]) } },
      null,
      null,
      null,
      null
    )
    assert.strictEqual(result.getFindings().taintflow.length, 1)
  })
  it('supports SDK fileManager and symbol-table records and repeat hooks', function () {
    const manager = new ResultManager()
    const checker = new Checker(manager)
    const ast = program([call('open', [id('user')])])
    checker.triggerAtStartOfAnalyze({ fileManager: { [filename]: { astNode: ast } } })
    checker.triggerAtStartOfAnalyze({
      fileManager: { [filename]: 'file' },
      symbolTable: new Map([['file', { ast: { node: ast } }]]),
    })
    assert.strictEqual(manager.getFindings().taintflow.length, 1)
  })
  it('does not analyze another language', function () {
    const manager = new ResultManager()
    new Checker(manager).triggerAtStartOfAnalyze({
      language: 'javascript',
      pyAstParseManager: { [filename]: program([call('open', [id('user')])]) },
    })
    assert.deepStrictEqual(manager.getFindings(), {})
  })
  it('does not cap the finding count at ten', function () {
    const nodes = Array.from({ length: 137 }, () => call('open', [id('user')]))
    assert.strictEqual(runChecker(program(nodes)).findings.length, nodes.length)
  })
  for (const source of [
    call('input'),
    call('os.getenv', [lit('FILE')]),
    subscript(ref('sys.argv'), lit(1)),
    subscript(ref('os.environ'), lit('FILE')),
    call('flask.request.args.get', [lit('file')]),
  ]) {
    it(`recognizes module-level ${JSON.stringify(source.callee || source.object)} source`, function () {
      assert.strictEqual(
        runChecker(annotate({ type: 'CompileUnit', body: [call('open', [source])] })).findings.length,
        1
      )
    })
  }
  it('resolves imported sink and sanitizer aliases', function () {
    const ast = program([
      imported('send_file', 'flask', 'send'),
      imported('secure_filename', 'werkzeug.utils', 'clean'),
      call('send', [id('user')]),
      call('send', [joinPath(call('clean', [id('user')]))]),
    ])
    assert.strictEqual(runChecker(ast).findings.length, 1)
  })
  it('does not trust shadowed sanitizers, including before local assignment', function () {
    const ast = program([
      imported('secure_filename', 'werkzeug.utils', 'clean'),
      {
        type: 'FunctionDefinition',
        id: id('nested'),
        parameters: [{ type: 'Parameter', id: id('user') }],
        body: {
          type: 'ScopedStatement',
          body: [call('open', [joinPath(call('clean', [id('user')]))]), assign('clean', id('user'))],
        },
      },
    ])
    assert.strictEqual(runChecker(ast).findings.length, 1)
  })
  it('preserves input taint through unknown subscripts with computed=false', function () {
    const value = member(id('unknown_mapping'), 'user')
    assert.strictEqual(runChecker(program([call('open', [value])])).findings.length, 1)
  })
  it('does not treat keyword declarations as local reassignment', function () {
    const ast = program([
      call('open', [], { file: lit('/srv/static.txt'), mode: id('user') }),
      call('open', [id('user')]),
    ])
    assert.strictEqual(runChecker(ast).findings.length, 1)
  })
  it('ignores tainted file contents and modes on constant paths', function () {
    const ast = program([
      call('open', [lit('/srv/fixed.txt'), id('user')]),
      call(member(pathlib(lit('/srv/fixed.txt')), 'write_text'), [id('user')]),
    ])
    assert.strictEqual(runChecker(ast).findings.length, 0)
  })
  it('invalidates literal mappings through aliases and item writes', function () {
    const ast = program([
      assign('allowed', dict({ one: lit('/srv/one.txt') })),
      assign('alias', id('allowed')),
      { type: 'AssignmentExpression', left: subscript(id('alias'), lit('one')), right: id('other'), operator: '=' },
      call('open', [subscript(id('allowed'), id('user'))]),
    ])
    assert.strictEqual(runChecker(ast).findings.length, 1)
  })
  it('reports augmented assignment after a canonical guard', function () {
    const ast = program([
      ...canonicalSetup(),
      reject(not(commonCheck())),
      { type: 'AssignmentExpression', left: id('target'), right: id('other'), operator: '+=' },
      call('open', [id('target')]),
    ])
    assert.strictEqual(runChecker(ast).findings.length, 1)
  })
  it('keeps facts from both safe branches', function () {
    const ast = program([
      iff(
        id('other'),
        [...canonicalSetup(), reject(not(commonCheck()))],
        [...relativeSetup(), reject(not(relativeCheck()))]
      ),
      call('open', [id('target')]),
    ])
    assert.strictEqual(runChecker(ast).findings.length, 0)
  })
  it('does not reuse facts on later loop iterations', function () {
    const ast = program([
      ...canonicalSetup(),
      reject(not(commonCheck())),
      loop(list(lit(1)), [call('open', [id('target')]), assign('target', id('other'))]),
    ])
    assert.strictEqual(runChecker(ast).findings.length, 1)
  })
  it('handles parent links without traversing cycles', function () {
    const ast = program([call('open', [id('user')])])
    ast.body[0].parent = ast
    assert.strictEqual(runChecker(ast).findings.length, 1)
  })
  it('accepts additive sink rules and ignores malformed rules', function () {
    const manager = new ResultManager()
    const checker = new Checker(manager)
    checker.checkerRuleConfigContent = {
      sinks: {
        FuncCallTaintSink: [
          { fsig: 'custom.read', cwe: 'CWE-22', argumentIndexes: [0], argumentNames: ['path'] },
          { fsig: 'bad', cwe: 'CWE-22', argumentIndexes: [-1], argumentNames: [] },
          null,
        ],
      },
    }
    checker.triggerAtStartOfAnalyze({
      pyAstParseManager: { [filename]: program([call('custom.read', [id('user')]), call('open', [id('user')])]) },
    })
    assert.strictEqual(manager.getFindings().taintflow.length, 2)
  })
  it('writes SARIF with the engine output strategy', function () {
    fs.mkdirSync(artifacts, { recursive: true })
    const config = require('../../src/config')
    const prior = config.reportDir
    try {
      config.reportDir = artifacts
      new Output().outputFindings(
        runChecker(program([call('open', [id('user')])])).manager,
        'portable-report.sarif',
        config
      )
      assert.strictEqual(
        JSON.parse(fs.readFileSync(path.join(artifacts, 'portable-report.sarif'), 'utf8')).version,
        '2.1.0'
      )
    } finally {
      config.reportDir = prior
    }
  })
})

// A small fixture serializer lets the *same expected matrix* exercise the real
// Python parser. Python fixtures are analyzed only; their file APIs never run.
function expression(node: PythonNode): string {
  switch (node.type) {
    case 'Identifier':
      return node.name
    case 'Literal':
      return node.value === null
        ? 'None'
        : typeof node.value === 'boolean'
          ? node.value
            ? 'True'
            : 'False'
          : JSON.stringify(node.value)
    case 'MemberAccess':
      return node.computed
        ? `${expression(node.object)}[${expression(node.property)}]`
        : `${expression(node.object)}.${expression(node.property)}`
    case 'CallExpression':
      return `${expression(node.callee)}(${node.arguments.map((arg: PythonNode) => (arg.type === 'VariableDeclaration' ? `${arg.id.name}=${expression(arg.init)}` : expression(arg))).join(', ')})`
    case 'BinaryExpression':
      return `(${expression(node.left)} ${node.operator} ${expression(node.right)})`
    case 'UnaryExpression':
      return `(not ${expression(node.argument)})`
    case 'ArrayExpression':
      return `[${node.elements.map(expression).join(', ')}]`
    case 'TupleExpression':
      return `(${node.elements.map(expression).join(', ')}${node.elements.length === 1 ? ',' : ''})`
    case 'SetExpression':
      return `{${node.elements.map(expression).join(', ')}}`
    case 'ObjectExpression':
      return `{${node.properties.map((p: PythonNode) => `${expression(p.key)}: ${expression(p.value)}`).join(', ')}}`
    default:
      throw new Error(`Unsupported fixture expression ${node.type}`)
  }
}
function pythonFixture(): { code: string; expected: Array<{ fn: string; fsig: string; line: number }> } {
  const lines = [
    'import os, io, shutil, tarfile, zipfile, flask, re, pathlib',
    'import werkzeug.utils, starlette.responses, fastapi.responses',
    '',
  ]
  const expected: Array<{ fn: string; fsig: string; line: number }> = []
  function emit(node: PythonNode, indent: number, entry: Scenario, fn: string): void {
    const pad = ' '.repeat(indent)
    const add = (text: string): void => {
      lines.push(pad + text)
    }
    switch (node.type) {
      case 'AssignmentExpression':
        add(`${expression(node.left)} ${node.operator} ${expression(node.right)}`)
        break
      case 'ReturnStatement':
        add('return')
        break
      case 'ThrowStatement':
        add(`raise ${expression(node.argument)}`)
        break
      case 'ContinueStatement':
        add('continue')
        break
      case 'BreakStatement':
        add('break')
        break
      case 'IfStatement':
        add(`if ${expression(node.test)}:`)
        for (const child of node.consequent.body) emit(child, indent + 4, entry, fn)
        if (!node.consequent.body.length) lines.push(pad + '    pass')
        if (node.alternative.body.length) {
          add('else:')
          for (const child of node.alternative.body) emit(child, indent + 4, entry, fn)
        }
        break
      case 'RangeStatement':
        add(`for ${expression(node.value)} in ${expression(node.right)}:`)
        for (const child of node.body.body) emit(child, indent + 4, entry, fn)
        break
      case 'TryStatement':
        add('try:')
        for (const child of node.body.body) emit(child, indent + 4, entry, fn)
        for (const handler of node.handlers || []) {
          add('except Exception:')
          for (const child of handler.body.body) emit(child, indent + 4, entry, fn)
        }
        break
      default:
        add(expression(node))
        if (node._sink && entry.expected) expected.push({ fn, fsig: node._sink, line: lines.length })
    }
  }
  cases.forEach((entry, i) => {
    const fn = `case_${String(i).padStart(4, '0')}`
    lines.push(`def ${fn}(user, other, tar, zf, item):`)
    for (const node of entry.build()) emit(node, 4, entry, fn)
    lines.push('')
  })
  return { code: lines.join('\n'), expected }
}

if (process.env.YASA_PATH_GUARD_LIVE === '1')
  describe('Python path traversal live CLI SARIF 2.1.0 parity (uast4py)', function () {
    this.timeout(600000)
    it('checks the complete matrix through real Python CLI, with exact fallback/configured reports', function () {
      const sdk = process.env.YASA_UAST_SDK_PATH || path.join(root, 'deps')
      assert.ok(fs.existsSync(path.join(sdk, 'uast4py/uast4py')), 'Live mode requires the official uast4py executable')
      const dir = path.join(artifacts, 'live')
      const source = path.join(dir, 'source')
      fs.mkdirSync(source, { recursive: true })
      const fixture = pythonFixture()
      fs.writeFileSync(path.join(source, 'matrix.py'), fixture.code)
      const reports: any[] = []
      for (const configured of [false, true]) {
        const label = configured ? 'configured' : 'fallback'
        const report = path.join(dir, label)
        const args = [
          '--require',
          'tsx/cjs',
          path.join(root, 'src/main.ts'),
          source,
          '--analyzer',
          'PythonAnalyzer',
          '--checkerIds',
          checkerId,
          '--uastSDKPath',
          sdk,
          '--report',
          report,
        ]
        if (configured) args.push('--ruleConfigFile', examplePath)
        const result = spawnSync(process.execPath, args, {
          cwd: root,
          encoding: 'utf8',
          timeout: 300000,
          maxBuffer: 32 * 1024 * 1024,
        })
        fs.writeFileSync(path.join(dir, `${label}-cli.log`), result.stdout + result.stderr)
        assert.ifError(result.error)
        assert.strictEqual(result.status, 0, result.stderr)
        const sarif = JSON.parse(fs.readFileSync(path.join(report, 'report.sarif'), 'utf8'))
        assert.strictEqual(sarif.version, '2.1.0')
        const locations = sarif.runs[0].results.map((r: any) => ({
          fn: r.entrypoint.functionName,
          fsig: r.sinkInfo.fsig,
          line: r.locations[0].physicalLocation.region.startLine,
        }))
        assert.deepStrictEqual(
          locations.sort((a: any, b: any) => a.line - b.line),
          fixture.expected.sort((a, b) => a.line - b.line)
        )
        for (const finding of sarif.runs[0].results) {
          assert.strictEqual(finding.sinkInfo.cwe, 'CWE-22')
          assert.ok(finding.codeFlows[0].threadFlows[0].locations.length >= 2)
        }
        reports.push(sarif)
      }
      assert.deepStrictEqual(reports[0], reports[1], 'The complete SARIF objects must match without normalization')
    })
  })
