import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { after, before, describe, it } from 'mocha'
import {
  isProvenSafePythonCmdDeserCall as safe,
  PYTHON_CMD_DESER_SINKS,
  pythonCallArgument,
  pythonCmdDeserSink,
  pythonDottedName,
  type PythonGuardNode as Node,
} from '../../src/checker/taint/python/python-cmd-deser-guards'
import { PrimitiveValue } from '../../src/engine/analyzer/common/value/primitive'

const Checker = require('../../src/checker/taint/python/python-cmd-deser-guard-checker')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const TaintOutputStrategy = require('../../src/checker/common/output/taint-output-strategy')
const Rules = require('../../src/checker/common/rules-basic-handler')
const Config = require('../../src/config')
const { markTaintSource } = require('../../src/checker/taint/common-kit/source-util')
const ROOT = path.resolve(__dirname, '../..')
const ARTIFACTS = path.join(ROOT, 'logs/pr37-validation-artifacts')
const CHECKER_ID = 'taint_flow_python_cmd_deser_guard'
const subprocessSinks = [
  'subprocess.run',
  'subprocess.Popen',
  'subprocess.call',
  'subprocess.check_call',
  'subprocess.check_output',
]
const shellSinks = ['os.system', 'os.popen', 'subprocess.getoutput', 'subprocess.getstatusoutput']
const deserializeSinks = [
  'pickle.loads',
  'pickle.load',
  'yaml.load',
  'yaml.unsafe_load',
  'marshal.loads',
  'eval',
  'exec',
]

const id = (name = 'arg'): Node => ({ type: 'Identifier', name })
const literal = (value: unknown): Node => ({ type: 'Literal', value })
const member = (name: string): Node =>
  name
    .split('.')
    .map((part) => id(part))
    .reduce((object, property) => ({ type: 'MemberAccess', object, property }))
const call = (name: string, ...args: Node[]): Node => ({
  type: 'CallExpression',
  callee: member(name),
  arguments: args,
})
const keyword = (name: string, init?: Node): Node => ({ type: 'VariableDeclaration', id: id(name), init })
const list = (...items: Node[]): Node => ({
  type: 'ObjectExpression',
  properties: items.map((value, index) => ({ type: 'ObjectProperty', key: literal(index), value })),
})
const binary = (operator: string, left: Node, right: Node): Node => ({
  type: 'BinaryExpression',
  operator,
  left,
  right,
})
const not = (argument: Node): Node => ({ type: 'UnaryExpression', operator: '!', argument })
const block = (...body: Node[]): Node => ({ type: 'ScopedStatement', body })
const ret = (): Node => ({ type: 'ReturnStatement' })
const assign = (name: string, right: Node): Node => ({
  type: 'AssignmentExpression',
  operator: '=',
  left: id(name),
  right,
})
const branch = (test: Node, ...body: Node[]): Node => ({ type: 'IfStatement', test, consequent: block(...body) })
const allow = (values = ['info', 'status'], name = 'arg'): Node =>
  branch(binary('!in', id(name), list(...values.map(literal))), ret())
const regex = (pattern = '[0-9]+'): Node => branch(not(call('re.fullmatch', literal(pattern), id())), ret())
const numeric = (): Node => call('str', call('int', id()))
const quote = (): Node => call('shlex.quote', id())
const command = (value = quote()): Node => binary('+', literal('echo '), value)
const argv = (value = id(), boundary = true, executable: Node = literal('/usr/bin/git')): Node =>
  list(executable, literal('show'), ...(boundary ? [literal('--')] : []), value)

function link(node: Node, parent?: Node, seen = new Set<Node>()): void {
  if (seen.has(node)) return
  seen.add(node)
  if (parent) node.parent = parent
  for (const [key, value] of Object.entries(node)) {
    if (['parent', 'loc', '_meta'].includes(key)) continue
    for (const child of Array.isArray(value) ? value : [value]) {
      if (child && typeof child === 'object' && typeof child.type === 'string') link(child, node, seen)
    }
  }
}

function inFunction(sink: Node, before: Node[] = [], after: Node[] = []): Node {
  const root: Node = {
    type: 'FunctionDefinition',
    id: id('fixture'),
    parameters: [keyword('arg')],
    body: block(...before, sink, ...after),
  }
  link(root)
  return sink
}

type GuardCase = { name: string; expected: boolean; build: (sink: string) => Node }
const argvCases: GuardCase[] = [
  { name: 'raw command', expected: false, build: (s) => inFunction(call(s, id())) },
  {
    name: 'unbounded argv executable',
    expected: false,
    build: (s) => inFunction(call(s, argv(literal('show'), true, id()))),
  },
  { name: 'unbounded argv argument', expected: false, build: (s) => inFunction(call(s, argv())) },
  { name: 'literal argv', expected: true, build: (s) => inFunction(call(s, argv(literal('info')))) },
  {
    name: 'terminating constant allowlist',
    expected: true,
    build: (s) => inFunction(call(s, argv(id(), false)), [allow()]),
  },
  { name: 'strict digits', expected: true, build: (s) => inFunction(call(s, argv(id(), false)), [regex()]) },
  {
    name: 'safe character boundary',
    expected: true,
    build: (s) => inFunction(call(s, argv()), [regex('[A-Za-z0-9_./-]+')]),
  },
  { name: 'numeric cast and boundary', expected: true, build: (s) => inFunction(call(s, argv(numeric()))) },
  {
    name: 'negative numeric option without boundary',
    expected: false,
    build: (s) => inFunction(call(s, argv(numeric(), false))),
  },
  {
    name: 'allowlisted option without boundary',
    expected: false,
    build: (s) => inFunction(call(s, argv(id(), false)), [allow(['-n', 'status'])]),
  },
  {
    name: 'allowlisted option after boundary',
    expected: true,
    build: (s) => inFunction(call(s, argv()), [allow(['-n', 'status'])]),
  },
  {
    name: 'hyphen character class without boundary',
    expected: false,
    build: (s) => inFunction(call(s, argv(id(), false)), [regex('[a-z-]+')]),
  },
  {
    name: 'shell false explicit',
    expected: true,
    build: (s) => inFunction(call(s, argv(), keyword('shell', literal(false))), [allow()]),
  },
  { name: 'shell true raw', expected: false, build: (s) => inFunction(call(s, id(), keyword('shell', literal(true)))) },
  {
    name: 'shell true quoted piece',
    expected: true,
    build: (s) => inFunction(call(s, command(), keyword('shell', literal(true)))),
  },
  {
    name: 'shell true bounded piece',
    expected: true,
    build: (s) => inFunction(call(s, command(id()), keyword('shell', literal(true))), [allow()]),
  },
  {
    name: 'shell true numeric piece',
    expected: true,
    build: (s) => inFunction(call(s, command(numeric()), keyword('shell', literal(true)))),
  },
  {
    name: 'shell true list',
    expected: false,
    build: (s) => inFunction(call(s, argv(), keyword('shell', literal(true))), [allow()]),
  },
  {
    name: 'unknown shell',
    expected: false,
    build: (s) => inFunction(call(s, argv(), keyword('shell', id('mode'))), [allow()]),
  },
  {
    name: 'shell interpreter argv',
    expected: false,
    build: (s) => inFunction(call(s, list(literal('sh'), literal('-c'), id())), [allow()]),
  },
  {
    name: 'absolute shell interpreter argv',
    expected: false,
    build: (s) => inFunction(call(s, list(literal('/bin/bash'), literal('-c'), numeric()))),
  },
  {
    name: 'weak blacklist',
    expected: false,
    build: (s) => inFunction(call(s, argv(call('arg.replace', literal(';'), literal(''))))),
  },
  { name: 'late guard', expected: false, build: (s) => inFunction(call(s, argv()), [], [allow()]) },
  {
    name: 'reassignment after guard',
    expected: false,
    build: (s) => inFunction(call(s, argv()), [allow(), assign('arg', call('input'))]),
  },
  {
    name: 'conditional reassignment after guard',
    expected: false,
    build: (s) => inFunction(call(s, argv()), [allow(), branch(id('condition'), assign('arg', call('input')))]),
  },
  {
    name: 'wrong variable guard',
    expected: false,
    build: (s) => inFunction(call(s, argv()), [allow(undefined, 'other')]),
  },
  {
    name: 'nonterminating rejection',
    expected: false,
    build: (s) =>
      inFunction(call(s, argv()), [
        branch(binary('!in', id(), list(literal('status'))), call('print', literal('invalid'))),
      ]),
  },
  {
    name: 'positive branch dominance',
    expected: true,
    build: (s) => {
      const sink = call(s, argv())
      inFunction(branch(binary('in', id(), list(literal('status'))), sink))
      return sink
    },
  },
  {
    name: 'guard in sibling branch',
    expected: false,
    build: (s) => inFunction(call(s, argv()), [branch(id('condition'), allow())]),
  },
  {
    name: 'nested function guard',
    expected: false,
    build: (s) => inFunction(call(s, argv()), [{ type: 'FunctionDefinition', id: id('helper'), body: block(allow()) }]),
  },
  {
    name: 'kwargs expansion',
    expected: false,
    build: (s) => inFunction(call(s, argv(), { type: 'SpreadElement', argument: id('options') }), [allow()]),
  },
  {
    name: 'positional shell override',
    expected: false,
    build: (s) =>
      inFunction(
        call(
          s,
          argv(),
          literal(0),
          literal(null),
          literal(null),
          literal(null),
          literal(null),
          literal(null),
          literal(true),
          literal(true)
        ),
        [allow()]
      ),
  },
  {
    name: 'tainted executable keyword',
    expected: false,
    build: (s) => inFunction(call(s, argv(), keyword('executable', id('exe'))), [allow()]),
  },
  {
    name: 'literal command with tainted executable',
    expected: false,
    build: (s) => inFunction(call(s, literal('git'), keyword('executable', id('exe')))),
  },
  {
    name: 'safe named args',
    expected: true,
    build: (s) => inFunction(call(s, keyword('shell', literal(false)), keyword('args', argv())), [allow()]),
  },
  {
    name: 'numeric assignment snapshot',
    expected: true,
    build: (s) => inFunction(call(s, argv(id('number'))), [assign('number', numeric())]),
  },
  {
    name: 'numeric assignment overwritten',
    expected: false,
    build: (s) =>
      inFunction(call(s, argv(id('number'))), [assign('number', numeric()), assign('number', call('input'))]),
  },
  {
    name: 'saved argv proof',
    expected: true,
    build: (s) => inFunction(call(s, id('arguments')), [allow(), assign('arguments', argv())]),
  },
  {
    name: 'saved argv mutation',
    expected: false,
    build: (s) =>
      inFunction(call(s, id('arguments')), [
        allow(),
        assign('arguments', argv()),
        call('arguments.append', id('other')),
      ]),
  },
  {
    name: 'stale alias after source change',
    expected: false,
    build: (s) => inFunction(call(s, argv(id('saved'))), [assign('saved', id()), allow()]),
  },
  {
    name: 'list mutation through an alias',
    expected: false,
    build: (s) =>
      inFunction(call(s, id('arguments')), [
        allow(),
        assign('arguments', argv()),
        assign('alias', id('arguments')),
        {
          type: 'AssignmentExpression',
          operator: '=',
          left: { type: 'MemberAccess', object: id('alias'), property: literal(0), computed: true },
          right: id('other'),
        },
      ]),
  },
  {
    name: 'unknown helper can reassign a captured argument',
    expected: false,
    build: (s) => inFunction(call(s, argv()), [allow(), call('update_captured_argument')]),
  },
  {
    name: 'unknown condition can reassign a captured argument',
    expected: false,
    build: (s) => inFunction(call(s, argv()), [allow(), branch(call('update_captured_argument'), ret())]),
  },
  {
    name: 'unknown enclosing branch condition can reassign a captured argument',
    expected: false,
    build: (s) => {
      const sink = call(s, argv())
      inFunction(branch(call('update_captured_argument'), sink), [allow()])
      return sink
    },
  },
  {
    name: 'destructuring reassignment after guard',
    expected: false,
    build: (s) =>
      inFunction(call(s, argv()), [
        allow(),
        { type: 'AssignmentExpression', operator: '=', left: list(id(), id('other')), right: call('input') },
      ]),
  },
  {
    name: 'augmented reassignment after guard',
    expected: false,
    build: (s) => inFunction(call(s, argv()), [allow(), { ...assign('arg', call('input')), operator: '+=' }]),
  },
  {
    name: 'loop binding after guard',
    expected: false,
    build: (s) => {
      const sink = call(s, argv())
      inFunction({ type: 'RangeStatement', left: id(), right: id('inputs'), body: block(sink) }, [allow()])
      return sink
    },
  },
  {
    name: 'guard established inside a loop',
    expected: true,
    build: (s) => {
      const sink = call(s, argv())
      inFunction({ type: 'RangeStatement', left: id(), right: id('inputs'), body: block(allow(), sink) })
      return sink
    },
  },
  {
    name: 'return on accepted values does not validate fallthrough',
    expected: false,
    build: (s) => inFunction(call(s, argv()), [branch(binary('in', id(), list(literal('status'))), ret())]),
  },
]

const shellCases: GuardCase[] = [
  { name: 'unbounded command', expected: false, build: (s) => inFunction(call(s, id())) },
  { name: 'literal', expected: true, build: (s) => inFunction(call(s, literal('echo constant'))) },
  { name: 'quoted single argument', expected: true, build: (s) => inFunction(call(s, command())) },
  { name: 'quoted executable', expected: false, build: (s) => inFunction(call(s, quote())) },
  { name: 'unquoted interpolation', expected: false, build: (s) => inFunction(call(s, command(id()))) },
  {
    name: 'unquoted allowlist on implicit shell',
    expected: false,
    build: (s) => inFunction(call(s, command(id())), [allow()]),
  },
  {
    name: 'one quoted one raw',
    expected: false,
    build: (s) => inFunction(call(s, binary('+', command(), binary('+', literal(' '), id('other'))))),
  },
  {
    name: 'all pieces quoted',
    expected: true,
    build: (s) =>
      inFunction(call(s, binary('+', command(), binary('+', literal(' '), call('shlex.quote', id('other')))))),
  },
  {
    name: 'quote inside single quotes',
    expected: false,
    build: (s) => inFunction(call(s, binary('+', binary('+', literal("echo '"), quote()), literal("'")))),
  },
  {
    name: 'quote inside double quotes',
    expected: false,
    build: (s) => inFunction(call(s, binary('+', binary('+', literal('echo "'), quote()), literal('"')))),
  },
  {
    name: 'no argument boundary',
    expected: false,
    build: (s) => inFunction(call(s, binary('+', literal('echo'), quote()))),
  },
  {
    name: 'quoted shell -c payload',
    expected: false,
    build: (s) => inFunction(call(s, binary('+', literal('sh -c '), quote()))),
  },
  {
    name: 'quote then weak replace',
    expected: false,
    build: (s) =>
      inFunction(
        call(
          s,
          command({
            type: 'CallExpression',
            callee: { type: 'MemberAccess', object: quote(), property: id('replace') },
            arguments: [literal(';'), literal('')],
          })
        )
      ),
  },
  {
    name: 'saved quoted argument',
    expected: true,
    build: (s) => inFunction(call(s, command(id('quoted'))), [assign('quoted', quote())]),
  },
  {
    name: 'saved quote overwritten',
    expected: false,
    build: (s) => inFunction(call(s, command(id('quoted'))), [assign('quoted', quote()), assign('quoted', id())]),
  },
  {
    name: 'percent formatting',
    expected: true,
    build: (s) => inFunction(call(s, binary('%', literal('echo %s'), quote()))),
  },
  {
    name: 'format method',
    expected: true,
    build: (s) =>
      inFunction(
        call(s, {
          type: 'CallExpression',
          callee: { type: 'MemberAccess', object: literal('echo {}'), property: id('format') },
          arguments: [quote()],
        })
      ),
  },
  {
    name: 'format conversion unsupported',
    expected: false,
    build: (s) =>
      inFunction(
        call(s, {
          type: 'CallExpression',
          callee: { type: 'MemberAccess', object: literal('echo {!r}'), property: id('format') },
          arguments: [quote()],
        })
      ),
  },
  {
    name: 'shadowed quote module',
    expected: false,
    build: (s) => inFunction(call(s, command()), [assign('shlex', id('untrusted'))]),
  },
]

describe('Python command/deserialization guard proofs (no external parser)', () => {
  for (const sink of subprocessSinks)
    for (const test of argvCases) {
      it(`${sink}: ${test.name}`, () => assert.strictEqual(safe(test.build(sink), sink), test.expected))
    }
  for (const sink of shellSinks)
    for (const test of shellCases) {
      it(`${sink}: ${test.name}`, () => assert.strictEqual(safe(test.build(sink), sink), test.expected))
    }
  for (const sink of deserializeSinks)
    for (const value of [id, quote, numeric]) {
      it(`${sink}: command guards never sanitize ${value.name || 'input'}`, () => {
        const node = inFunction(call(sink, value()), [allow(), regex()])
        assert.strictEqual(safe(node, sink), false)
      })
    }
  for (const loader of ['SafeLoader', 'CSafeLoader'])
    for (const named of [false, true]) {
      it(`yaml.load: ${named ? 'named' : 'positional'} ${loader}`, () => {
        assert.strictEqual(
          safe(
            inFunction(
              call('yaml.load', id(), named ? keyword('Loader', member(`yaml.${loader}`)) : member(`yaml.${loader}`))
            ),
            'yaml.load'
          ),
          true
        )
      })
    }
  for (const loader of ['UnsafeLoader', 'FullLoader', 'Loader', 'safeLoader', 'Other.SafeLoader']) {
    it(`yaml.load rejects ${loader}`, () =>
      assert.strictEqual(
        safe(inFunction(call('yaml.load', id(), keyword('Loader', member(`yaml.${loader}`)))), 'yaml.load'),
        false
      ))
  }
  for (const pattern of ['.*', '[A-z]+', '[^;]+', '[0-9]*', '[0-9]+|.*', '[0-9]+.*', '\\w+', '[0-9]+$\\n']) {
    it(`does not trust permissive/unsupported regex ${pattern}`, () =>
      assert.strictEqual(safe(inFunction(call('subprocess.run', argv()), [regex(pattern)]), 'subprocess.run'), false))
  }
  it('does not accept re.search as full validation', () => {
    const guard = branch(not(call('re.search', literal('[0-9]+'), id())), ret())
    assert.strictEqual(safe(inFunction(call('subprocess.run', argv()), [guard]), 'subprocess.run'), false)
  })
  it('does not accept a caught validation exception', () => {
    const sink = call('subprocess.run', argv())
    const validation = branch(not(call('re.fullmatch', literal('[0-9]+'), id())), { type: 'ThrowStatement' })
    const attempt: Node = {
      type: 'TryStatement',
      body: block(validation),
      handlers: [{ type: 'CatchClause', body: block() }],
    }
    inFunction(sink, [attempt])
    assert.strictEqual(safe(sink, 'subprocess.run'), false)
  })
  it('retains a source snapshot rather than applying a later guard to an alias', () => {
    const sink = inFunction(call('os.system', id('saved')), [assign('saved', command(id())), allow()])
    assert.strictEqual(safe(sink, 'os.system'), false)
  })
  it('rejects shadowed numeric conversion', () => {
    assert.strictEqual(
      safe(inFunction(call('subprocess.run', argv(numeric())), [assign('int', id('convert'))]), 'subprocess.run'),
      false
    )
  })
  it('rejects shadowed regex validation', () => {
    assert.strictEqual(
      safe(inFunction(call('subprocess.run', argv()), [assign('re', id('validator')), regex()]), 'subprocess.run'),
      false
    )
  })
  it('rejects shadowed yaml modules', () => {
    assert.strictEqual(
      safe(
        inFunction(call('yaml.load', id(), keyword('Loader', member('yaml.SafeLoader'))), [
          assign('yaml', id('loader')),
        ]),
        'yaml.load'
      ),
      false
    )
  })
})

describe('Python guard helper integrity', () => {
  it('rejects a lookalike imported helper', () => {
    const fake: Node = {
      type: 'VariableDeclaration',
      id: id('shlex'),
      init: { type: 'ImportExpression', from: literal('helpers'), imported: literal('shlex') },
    }
    assert.strictEqual(safe(inFunction(call('os.system', command()), [fake]), 'os.system'), false)
  })
  it('bounds malformed recursive expressions', () => {
    const recursive: Node = {
      type: 'CallExpression',
      callee: { type: 'MemberAccess', object: literal('echo {}'), property: id('format') },
    }
    recursive.arguments = [recursive]
    assert.strictEqual(safe(call('os.system', recursive), 'os.system'), false)
  })
})

describe('Python command/deserialization registration and fallback rules', () => {
  for (const rule of PYTHON_CMD_DESER_SINKS) {
    it(`resolves ${rule.fsig} and import-qualified qids`, () => {
      assert.deepStrictEqual(pythonCmdDeserSink(rule.fsig), rule)
      assert.deepStrictEqual(pythonCmdDeserSink(`<module>.${rule.fsig}`), rule)
      assert.deepStrictEqual(pythonCmdDeserSink(`project.route.${rule.fsig}`), rule)
    })
  }
  for (const name of [
    'ast.literal_eval',
    'yaml.safe_load',
    'json.loads',
    'run',
    'loads',
    'system',
    'pickle.dumps',
    'os.systematic',
  ]) {
    it(`does not register safe or unrelated ${name}`, () => assert.strictEqual(pythonCmdDeserSink(name), undefined))
  }
  it('example rules exactly match all sixteen built-in sinks', () => {
    const rules = JSON.parse(
      fs.readFileSync(path.join(ROOT, 'resource/example-rule-config/rule_config_python_cmd_deser_guard.json'), 'utf8')
    )
    assert.deepStrictEqual(
      rules[0].sinks.FuncCallTaintSink.map((r: { fsig: string }) => r.fsig).sort(),
      PYTHON_CMD_DESER_SINKS.map((r) => r.fsig).sort()
    )
    assert.deepStrictEqual(rules[0].checkerIds, [CHECKER_ID])
  })
  it('registers immediately after httpserver without enabling a default pack', () => {
    const registry = JSON.parse(fs.readFileSync(path.join(ROOT, 'resource/checker/checker-config.json'), 'utf8'))
    const index = registry.findIndex((r: { checkerId: string }) => r.checkerId === CHECKER_ID)
    assert.strictEqual(registry[index - 1].checkerId, 'taint_flow_python_httpserver_input')
    assert.ok(
      !fs.readFileSync(path.join(ROOT, 'resource/checker/checker-pack-config.json'), 'utf8').includes(CHECKER_ID)
    )
  })
  it('reads command keywords independently of their argument order', () => {
    const node = call('subprocess.run', keyword('shell', literal(false)), keyword('args', id()))
    assert.strictEqual(pythonDottedName(pythonCallArgument(node, ['args'])), 'arg')
    assert.strictEqual(
      pythonDottedName({ type: 'MemberAccess', object: id('os'), property: id('system'), computed: true }),
      ''
    )
  })
})

describe('Windows-runnable real checker trigger and production SARIF integration', () => {
  let previous: { analyzer: unknown; ruleConfigFile: unknown; trace: unknown; ready: boolean }
  const file = path.join(ARTIFACTS, 'deterministic-trigger.py')
  before(() => {
    previous = {
      analyzer: Config.analyzer,
      ruleConfigFile: Config.ruleConfigFile,
      trace: Config.taintTraceOutputStrategy,
      ready: Rules.getPreprocessReady(),
    }
    Config.analyzer = 'PythonAnalyzer'
    Config.ruleConfigFile = ''
    Config.taintTraceOutputStrategy = 'full'
    Rules.setPreprocessReady(true)
    fs.mkdirSync(ARTIFACTS, { recursive: true })
    fs.writeFileSync(file, 'import os, subprocess, pickle, yaml, marshal\narg = input()\nos.system(arg)\n')
  })
  after(() => {
    Config.analyzer = previous.analyzer
    Config.ruleConfigFile = previous.ruleConfigFile
    Config.taintTraceOutputStrategy = previous.trace
    Rules.setPreprocessReady(previous.ready)
  })

  function trigger(
    sink: string,
    node = inFunction(call(sink, id())),
    tainted = true,
    options: { keyword?: string; extras?: boolean; resolved?: string } = {}
  ) {
    const sourceFile = path.join(ARTIFACTS, `deterministic-${sink}.py`)
    fs.writeFileSync(
      sourceFile,
      `import os, subprocess, pickle, yaml, marshal, json, ast\narg = input()\n${sink}(arg)\n`
    )
    const location = (line: number) => ({
      sourcefile: sourceFile,
      start: { line, column: 1 },
      end: { line, column: 15 },
    })
    node.loc = location(3)
    node._meta = { nodehash: `${sink}:3` }
    const source: Node = { ...call('input'), loc: location(2), _meta: { nodehash: 'source:2' } }
    const value = new PrimitiveValue('fixture', 'arg', 'sample', 'string')
    if (tainted) markTaintSource(value, { path: source, kind: 'PYTHON_INPUT' })
    const manager = new ResultManager()
    const checker = new Checker(manager)
    const args = [
      {
        index: 0,
        kind: options.keyword ? 'keyword' : 'positional',
        name: options.keyword,
        value,
        node: node.arguments?.[0],
      },
    ]
    if (options.extras) args.push({ index: 1, kind: 'keyword', name: 'stderr', value, node: undefined })
    checker.triggerAtFunctionCallBefore(
      null,
      null,
      node,
      { callstack: [], callsites: [] },
      {
        fclos: { qid: options.resolved || `<module>.${sink}` },
        callInfo: { callArgs: { args } },
      }
    )
    const findings = manager.getFindings().taintflow || []
    return { findings, manager, checker, report: new TaintOutputStrategy().getTaintFlowAsSarif(findings, []) }
  }

  for (const rule of PYTHON_CMD_DESER_SINKS) {
    it(`reports tainted ${rule.fsig} through ResultManager and SARIF 2.1.0`, () => {
      const { findings, report } = trigger(rule.fsig)
      assert.strictEqual(findings.length, 1)
      assert.strictEqual(findings[0].type, CHECKER_ID)
      assert.deepStrictEqual(findings[0].sinkAttribute, [rule.attribute])
      assert.strictEqual(report.version, '2.1.0')
      const result = report.runs[0].results[0]
      const steps = result.codeFlows[0].threadFlows[0].locations
      assert.strictEqual(result.locations[0].physicalLocation.region.startLine, 3)
      assert.strictEqual(steps[0].location.physicalLocation.region.startLine, 2)
      assert.strictEqual(steps.at(-1).location.physicalLocation.region.startLine, 3)
      assert.ok(
        steps.every((step: { location: { physicalLocation: { artifactLocation: { uri: string } } } }) =>
          step.location.physicalLocation.artifactLocation.uri.endsWith(`deterministic-${rule.fsig}.py`)
        )
      )
      fs.writeFileSync(path.join(ARTIFACTS, `trigger-${rule.fsig}.sarif`), JSON.stringify(report, null, 2))
    })
    it(`does not report untainted ${rule.fsig}`, () =>
      assert.strictEqual(trigger(rule.fsig, undefined, false).findings.length, 0))
    it(`retains ${rule.fsig} when another argument is also tainted`, () =>
      assert.strictEqual(trigger(rule.fsig, undefined, true, { extras: true }).findings.length, 1))
  }
  for (const sink of subprocessSinks) {
    it(`${sink}: suppresses proven argv in the actual trigger`, () =>
      assert.strictEqual(trigger(sink, inFunction(call(sink, argv()), [allow()])).findings.length, 0))
    it(`${sink}: reports command passed by keyword`, () =>
      assert.strictEqual(
        trigger(sink, call(sink, keyword('args', id())), true, { keyword: 'args' }).findings.length,
        1
      ))
    it(`${sink}: resolves an imported alias through the function qid`, () =>
      assert.strictEqual(trigger(sink, call('sp', id()), true, { resolved: `<module>.${sink}` }).findings.length, 1))
  }
  for (const name of ['ast.literal_eval', 'yaml.safe_load', 'json.loads']) {
    it(`excludes tainted safe alternative ${name}`, () => assert.strictEqual(trigger(name).findings.length, 0))
  }
  it('SafeLoader suppression reaches the actual trigger', () =>
    assert.strictEqual(
      trigger('yaml.load', call('yaml.load', id(), keyword('Loader', member('yaml.SafeLoader')))).findings.length,
      0
    ))
  it('only reports the command value, not tainted stderr', () => {
    const { checker, manager } = trigger('subprocess.run', undefined, false)
    const value = new PrimitiveValue('fixture', 'stderr', 'sample', 'string')
    value.taint.addTag('PYTHON_INPUT')
    checker.triggerAtFunctionCallBefore(
      null,
      null,
      call('subprocess.run', literal('echo constant'), keyword('stderr', id())),
      {},
      {
        fclos: { qid: 'subprocess.run' },
        callInfo: { callArgs: { args: [{ index: 1, kind: 'keyword', name: 'stderr', value }] } },
      }
    )
    assert.strictEqual((manager.getFindings().taintflow || []).length, 0)
  })
  for (const sink of subprocessSinks)
    for (const named of [false, true]) {
      it(`${sink}: reports a tainted ${named ? 'keyword' : 'positional'} executable override with constant args`, () => {
        const { checker, manager } = trigger(sink, undefined, false)
        const sourceFile = path.join(ARTIFACTS, `deterministic-${sink}.py`)
        const node = call(
          sink,
          argv(literal('info')),
          ...(named ? [keyword('executable', id('exe'))] : [literal(0), id('exe')])
        )
        node.loc = { sourcefile: sourceFile, start: { line: 3, column: 1 }, end: { line: 3, column: 15 } }
        const tainted = new PrimitiveValue('fixture', 'exe', 'sample', 'string')
        markTaintSource(tainted, {
          path: { ...call('input'), loc: { sourcefile: sourceFile, start: { line: 2 }, end: { line: 2 } } },
          kind: 'PYTHON_INPUT',
        })
        const constant = new PrimitiveValue('fixture', 'command', 'constant', 'string')
        const args = [
          { index: 0, kind: 'positional', value: constant },
          ...(named
            ? [{ index: 1, kind: 'keyword', name: 'executable', value: tainted }]
            : [
                { index: 1, kind: 'positional', value: constant },
                { index: 2, kind: 'positional', value: tainted },
              ]),
        ]
        checker.triggerAtFunctionCallBefore(
          null,
          null,
          node,
          { callstack: [] },
          { fclos: { qid: sink }, callInfo: { callArgs: { args } } }
        )
        assert.strictEqual((manager.getFindings().taintflow || []).length, 1)
      })
    }
  it('inherits real input() source marking without an example config', () => {
    const { checker } = trigger('os.system', undefined, false)
    const value = new PrimitiveValue('fixture', 'ret', 'sample', 'string')
    checker.triggerAtFunctionCallAfter(
      null,
      null,
      { ...call('input'), loc: { sourcefile: file, start: { line: 2 }, end: { line: 2 } } },
      {},
      { fclos: { qid: '<module>.input' }, ret: value }
    )
    assert.ok(value.taint.containsTag('PYTHON_INPUT'))
  })
})

type CliCase = { name: string; body: string; findings: number }
const cliCases: CliCase[] = [
  ...PYTHON_CMD_DESER_SINKS.flatMap(({ fsig }) => [
    { name: `unsafe_${fsig.replace('.', '_')}`, body: `${fsig}(arg)`, findings: 1 },
    { name: `literal_${fsig.replace('.', '_')}`, body: `${fsig}("constant")`, findings: 0 },
  ]),
  ...subprocessSinks.flatMap((sink) => {
    const name = sink.replace('.', '_')
    return [
      {
        name: `${name}_allow`,
        body: `if arg not in {"info", "status"}:\n    return\n${sink}(["/usr/bin/git", "show", "--", arg])`,
        findings: 0,
      },
      {
        name: `${name}_regex`,
        body: `if not re.fullmatch(r"[0-9]+", arg):\n    return\n${sink}(["/usr/bin/git", "show", arg], shell=False)`,
        findings: 0,
      },
      { name: `${name}_numeric`, body: `${sink}(["/usr/bin/git", "show", "--", str(int(arg))])`, findings: 0 },
      { name: `${name}_raw_argv`, body: `${sink}(["/usr/bin/git", "show", "--", arg])`, findings: 1 },
      { name: `${name}_exe`, body: `${sink}([arg, "show"], shell=False)`, findings: 1 },
      { name: `${name}_shell`, body: `${sink}(arg, shell=True)`, findings: 1 },
      { name: `${name}_shell_quoted`, body: `${sink}("echo " + shlex.quote(arg), shell=True)`, findings: 0 },
      { name: `${name}_nested_shell`, body: `${sink}(["sh", "-c", arg], shell=False)`, findings: 1 },
      {
        name: `${name}_reassign`,
        body: `if arg not in {"info", "status"}:\n    return\narg = input()\n${sink}(["/usr/bin/git", "show", "--", arg])`,
        findings: 1,
      },
      {
        name: `${name}_leading_flag`,
        body: `if not re.fullmatch(r"[a-z-]+", arg):\n    return\n${sink}(["/usr/bin/git", "show", arg])`,
        findings: 1,
      },
      { name: `${name}_keyword`, body: `${sink}(shell=True, args=arg)`, findings: 1 },
    ]
  }),
  ...shellSinks.flatMap((sink) => [
    { name: `${sink.replace('.', '_')}_quoted`, body: `${sink}("echo " + shlex.quote(arg))`, findings: 0 },
    { name: `${sink.replace('.', '_')}_fstring`, body: `${sink}(f"echo {shlex.quote(arg)}")`, findings: 0 },
    { name: `${sink.replace('.', '_')}_partial`, body: `${sink}("echo " + shlex.quote(arg) + " " + arg)`, findings: 1 },
    { name: `${sink.replace('.', '_')}_blacklist`, body: `${sink}(arg.replace(";", ""))`, findings: 1 },
  ]),
  { name: 'safe_yaml_loader', body: 'yaml.load(arg, Loader=yaml.SafeLoader)', findings: 0 },
  { name: 'safe_yaml_cloader', body: 'yaml.load(arg, Loader=yaml.CSafeLoader)', findings: 0 },
  { name: 'unsafe_yaml_full', body: 'yaml.load(arg, Loader=yaml.FullLoader)', findings: 1 },
  { name: 'safe_yaml_alternative', body: 'yaml.safe_load(arg)', findings: 0 },
  { name: 'safe_json_alternative', body: 'json.loads(arg)', findings: 0 },
  { name: 'safe_ast_alternative', body: 'ast.literal_eval(arg)', findings: 0 },
  {
    name: 'late_guard',
    body: 'subprocess.run(["git", "show", "--", arg])\nif arg not in {"info"}:\n    return',
    findings: 1,
  },
  { name: 'import_alias', body: 'sp.run(arg, shell=True)', findings: 1 },
  {
    name: 'destructured_guard',
    body: 'if arg not in {"info", "status"}:\n    return\narg, other = input(), input()\nsubprocess.run(["git", "show", "--", arg])',
    findings: 1,
  },
  {
    name: 'loop_guard_binding',
    body: 'if arg not in {"info", "status"}:\n    return\nfor arg in [input()]:\n    subprocess.run(["git", "show", "--", arg])',
    findings: 1,
  },
  {
    name: 'safe_character_boundary',
    body: 'if not re.fullmatch(r"[A-Za-z0-9_./-]+", arg):\n    return\nsubprocess.run(["git", "show", "--", arg])',
    findings: 0,
  },
  {
    name: 'shell_allowlist',
    body: 'if arg not in {"info", "status"}:\n    return\nsubprocess.run("echo " + arg, shell=True)',
    findings: 0,
  },
  { name: 'shell_numeric', body: 'subprocess.run("echo " + str(int(arg)), shell=True)', findings: 0 },
  { name: 'ignored_quote', body: 'shlex.quote(arg)\nos.system(arg)', findings: 1 },
  { name: 'wrong_context_quote', body: 'pickle.loads(shlex.quote(arg))', findings: 1 },
  { name: 'wrong_context_numeric', body: 'eval(str(int(arg)))', findings: 1 },
  { name: 'unsafe_yaml_loader', body: 'yaml.load(arg, Loader=yaml.Loader)', findings: 1 },
  { name: 'unsafe_yaml_unsafe', body: 'yaml.load(arg, Loader=yaml.UnsafeLoader)', findings: 1 },
  { name: 'keyword_executable', body: 'subprocess.run(["git", "show"], executable=arg)', findings: 1 },
  { name: 'positional_executable', body: 'subprocess.Popen(["git", "show"], 0, arg)', findings: 1 },
  { name: 'argv_source', body: 'arg = sys.argv[1]\nos.system(arg)', findings: 1 },
  { name: 'environ_source', body: 'arg = os.environ.get("INPUT")\nos.system(arg)', findings: 1 },
  { name: 'stdin_source', body: 'arg = sys.stdin.read()\nos.system(arg)', findings: 1 },
  {
    name: 'alias_mutation',
    body: 'arguments = ["git", "show", "--", "info"]\nalias = arguments\nalias[0] = arg\nsubprocess.run(arguments)',
    findings: 1,
  },
]

// The portable suite above always runs. This explicit gate enables real, unmocked CLI scans.
if (process.env.YASA_PR37_RUN_CLI === '1') {
  for (const mode of ['fallback', 'example'])
    describe(`PythonAnalyzer real CLI/SARIF (${mode})`, function () {
      this.timeout(240000)
      let results: Array<{
        locations: Array<{ physicalLocation: { artifactLocation: { uri: string }; region: { startLine: number } } }>
        codeFlows: Array<{ threadFlows: Array<{ locations: unknown[] }> }>
      }>
      before(() => {
        const project = path.join(ARTIFACTS, 'cli-fixtures')
        fs.mkdirSync(project, { recursive: true })
        for (const test of cliCases) {
          fs.writeFileSync(
            path.join(project, `${test.name}.py`),
            `import os, subprocess, pickle, yaml, marshal, shlex, re, json, ast, sys\nimport subprocess as sp\ndef run():\n    arg = input()\n${test.body
              .split('\n')
              .map((line) => `    ${line}`)
              .join('\n')}\nrun()\n`
          )
        }
        const reportDir = path.join(ARTIFACTS, `cli-${mode}`)
        const args = [
          '-r',
          path.join(ROOT, 'node_modules/tsx/dist/cjs/index.cjs'),
          path.join(ROOT, 'src/main.ts'),
          project,
          '--analyzer',
          'PythonAnalyzer',
          '--checkerIds',
          CHECKER_ID,
          '--uastSDKPath',
          process.env.YASA_UAST_SDK_PATH || path.join(ROOT, 'deps'),
          '--report',
          reportDir,
          '--workerCount',
          '1',
        ]
        if (mode === 'example')
          args.push(
            '--ruleConfigFile',
            path.join(ROOT, 'resource/example-rule-config/rule_config_python_cmd_deser_guard.json')
          )
        const execution = spawnSync(process.execPath, args, {
          cwd: ROOT,
          encoding: 'utf8',
          timeout: 210000,
          maxBuffer: 32 * 1024 * 1024,
        })
        fs.writeFileSync(
          path.join(ARTIFACTS, `cli-${mode}.log`),
          `${execution.stdout || ''}\n${execution.stderr || ''}`
        )
        fs.writeFileSync(
          path.join(ARTIFACTS, `cli-${mode}-command.json`),
          JSON.stringify(
            { executable: process.execPath, args, status: execution.status, error: execution.error?.message },
            null,
            2
          )
        )
        assert.strictEqual(
          execution.status,
          0,
          `CLI failed: ${execution.error || execution.stderr}; see cli-${mode}.log`
        )
        const report = JSON.parse(fs.readFileSync(path.join(reportDir, 'report.sarif'), 'utf8'))
        assert.strictEqual(report.version, '2.1.0')
        results = report.runs.flatMap((run: { results: unknown[] }) => run.results || [])
        assert.strictEqual(
          results.length,
          cliCases.reduce((sum, test) => sum + test.findings, 0)
        )
      })
      for (const test of cliCases) {
        it(`${test.name}: ${test.findings} production SARIF finding(s)`, () => {
          const matches = results.filter((result) =>
            result.locations.some((location) =>
              location.physicalLocation.artifactLocation.uri.endsWith(`/${test.name}.py`)
            )
          )
          assert.strictEqual(matches.length, test.findings)
          for (const result of matches) {
            assert.ok(result.locations[0].physicalLocation.region.startLine >= 5)
            assert.ok(result.codeFlows[0].threadFlows[0].locations.length >= 2)
          }
        })
      }
    })
}
