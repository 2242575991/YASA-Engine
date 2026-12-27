import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { after, before, describe, it } from 'mocha'
import {
  goExecutableLiterals,
  goGuardContextAt,
  isGoGuardedExpression,
  isGoShellExecutable,
  isStrictGoArgumentRegex,
  type GoGuardNode,
} from '../../src/checker/taint/go/go-cmd-sql-guards'

const Checker = require('../../src/checker/taint/go/go-cmd-sql-guard-checker')
const CheckerManager = require('../../src/engine/analyzer/common/checker-manager')
const Config = require('../../src/config')
const BasicRuleHandler = require('../../src/checker/common/rules-basic-handler')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const { PrimitiveValue } = require('../../src/engine/analyzer/common/value/primitive')
const IntroduceTaint = require('../../src/checker/taint/common-kit/source-util')
const TaintOutputStrategy = require('../../src/checker/common/output/taint-output-strategy')

const ID = 'taint_flow_go_cmd_sql_guard'
const ARTIFACTS = path.resolve(__dirname, '../../logs/pr38-validation-artifacts')
const SOURCE = path.join(ARTIFACTS, 'main.go')
let serial = 0

function node(type: string, fields: Record<string, unknown> = {}): GoGuardNode {
  const line = ++serial
  return {
    type,
    loc: { sourcefile: SOURCE, start: { line, column: 1 }, end: { line, column: 20 } },
    _meta: { nodehash: `pr38-${line}` },
    ...fields,
  }
}

function id(name: string): GoGuardNode {
  return node('Identifier', { name })
}
function lit(value: string | number | boolean): GoGuardNode {
  return node('Literal', { value, literalType: typeof value })
}
function member(object: GoGuardNode, property: string | GoGuardNode, computed = false): GoGuardNode {
  return node('MemberAccess', { object, property: typeof property === 'string' ? id(property) : property, computed })
}
function call(callee: string | GoGuardNode, args: GoGuardNode[] = []): GoGuardNode {
  const parts = typeof callee === 'string' ? callee.split('.') : []
  const expression =
    typeof callee === 'string'
      ? parts.length === 1
        ? id(callee)
        : member(id(parts.slice(0, -1).join('.')), parts[parts.length - 1])
      : callee
  return node('CallExpression', { callee: expression, arguments: args })
}
function block(...body: GoGuardNode[]): GoGuardNode {
  return node('ScopedStatement', { body })
}
function ret(): GoGuardNode {
  return node('ReturnStatement')
}
function tuple(...elements: GoGuardNode[]): GoGuardNode {
  return node('TupleExpression', { elements })
}
function binary(operator: string, left: GoGuardNode, right: GoGuardNode): GoGuardNode {
  return node('BinaryExpression', { operator, left, right })
}
function negate(argument: GoGuardNode): GoGuardNode {
  return node('UnaryExpression', { operator: '!', argument })
}
function decl(target: string | GoGuardNode, init: GoGuardNode): GoGuardNode {
  return node('VariableDeclaration', { id: typeof target === 'string' ? id(target) : target, init })
}
function assign(target: string | GoGuardNode, right: GoGuardNode, operator = '='): GoGuardNode {
  return node('AssignmentExpression', { left: typeof target === 'string' ? id(target) : target, right, operator })
}
function reject(test: GoGuardNode, consequent = block(ret())): GoGuardNode {
  return node('IfStatement', { test, consequent })
}
function equalityGuard(variable = 'x', values = ['name', 'created_at']): GoGuardNode {
  return reject(values.map((value) => binary('!=', id(variable), lit(value))).reduce((a, b) => binary('&&', a, b)))
}
function switchGuard(variable = 'x', defaultBody: GoGuardNode | null = block(ret())): GoGuardNode {
  const cases = [node('CaseClause', { test: tuple(lit('name'), lit('created_at')), body: block() })]
  if (defaultBody) cases.push(node('CaseClause', { test: null, body: defaultBody }))
  return node('SwitchStatement', { discriminant: id(variable), cases })
}
function mapDecl(
  values: Array<[string, boolean]> = [
    ['name', true],
    ['created_at', true],
  ]
): GoGuardNode {
  return decl(
    'allowed',
    node('ObjectExpression', {
      properties: values.map(([key, value]) => node('ObjectProperty', { key: lit(key), value: lit(value) })),
    })
  )
}
function lookup(variable = 'x'): GoGuardNode {
  return member(id('allowed'), id(variable), true)
}
function mapGuard(existence = false): GoGuardNode[] {
  return existence
    ? [mapDecl(), decl(tuple(id('_'), id('ok')), lookup()), reject(negate(id('ok')))]
    : [mapDecl(), reject(negate(lookup()))]
}
function regexMatch(pattern = '^[0-9]+$', variable = 'x'): GoGuardNode {
  return call(member(call('regexp.MustCompile', [lit(pattern)]), 'MatchString'), [id(variable)])
}
function numericDecl(method = 'Atoi'): GoGuardNode {
  return decl(
    tuple(id('number'), id('err')),
    call(`strconv.${method}`, method === 'Atoi' ? [id('x')] : [id('x'), lit(10), lit(64)])
  )
}
function numericString(): GoGuardNode {
  return call('strconv.Itoa', [id('number')])
}

function attach(root: GoGuardNode): void {
  for (const [key, value] of Object.entries(root)) {
    if (['parent', 'loc', '_meta'].includes(key)) continue
    for (const child of Array.isArray(value) ? value : [value]) {
      if (child && typeof child === 'object' && typeof (child as GoGuardNode).type === 'string') {
        const ast = child as GoGuardNode
        ast.parent = root
        attach(ast)
      }
    }
  }
}

function fixture(prior: GoGuardNode[], sink: GoGuardNode, afterSink: GoGuardNode[] = []) {
  const fn = node('FunctionDefinition', {
    id: id('run'),
    parameters: [decl('x', node('Noop')), decl('y', node('Noop'))],
    body: block(...prior, sink, ...afterSink),
  })
  const root = node('CompileUnit', { body: [fn], language: 'golang' })
  attach(root)
  return { sink, fn, root }
}

function addImport(root: GoGuardNode, pkg: string, alias: string, declaration = false): void {
  const imported = node('ImportExpression', { from: lit(pkg), ...(declaration ? {} : { local: id(alias) }) })
  ;(root.body as GoGuardNode[]).unshift(declaration ? decl(alias, imported) : imported)
  attach(root)
}

function proven(
  prior: GoGuardNode[],
  expression = id('x'),
  kind: 'command' | 'sql' = 'command',
  afterSink: GoGuardNode[] = []
): boolean {
  const { sink } = fixture(prior, call('target', [expression]), afterSink)
  return isGoGuardedExpression(expression, goGuardContextAt(sink), kind)
}

const savedConfig: Record<string, unknown> = {}
let preprocessReady = false
before(() => {
  for (const key of ['entryPointMode', 'language', 'maindirPrefix', 'taintTraceOutputStrategy', 'ruleConfigFile'])
    savedConfig[key] = Config[key]
  preprocessReady = BasicRuleHandler.getPreprocessReady()
  Config.entryPointMode = 'BOTH'
  Config.language = 'golang'
  Config.maindirPrefix = path.dirname(SOURCE)
  Config.taintTraceOutputStrategy = 'callstack-only'
  BasicRuleHandler.setPreprocessReady(true)
  fs.mkdirSync(ARTIFACTS, { recursive: true })
  Config.ruleConfigFile = path.join(ARTIFACTS, 'empty-rules.json')
  fs.writeFileSync(Config.ruleConfigFile, '[]\n')
  fs.writeFileSync(SOURCE, 'package main\n// Synthetic UAST fixture; no commands or SQL are executed.\n')
})
after(() => {
  Object.assign(Config, savedConfig)
  BasicRuleHandler.setPreprocessReady(preprocessReady)
})

describe('strict Go argument regex grammar', () => {
  for (const pattern of [
    '^[0-9]+$',
    '^[a-z]+$',
    '^[A-Z]+$',
    '^[A-Za-z]+$',
    '^[a-zA-Z]+$',
    '^[A-Za-z0-9]+$',
    '^[a-zA-Z0-9_]+$',
    '^[0-9]{1,12}$',
    '^[0-9]{3}$',
  ]) {
    it(`accepts the anchored restricted alphabet ${pattern}`, () =>
      assert.strictEqual(isStrictGoArgumentRegex(pattern), true))
  }
  for (const pattern of [
    '[0-9]+',
    '^[0-9]+',
    '[0-9]+$',
    '^.*$',
    '^.+$',
    '^[^\n]+$',
    '^[0-9]*$',
    '^\\d+$',
    '^[a-z;]+$',
    '^[a-z-]+$',
    '^[a-z ]+$',
    '^[a-z\"\']+$',
    '^[0-9]+$|.*',
    '(?m)^[0-9]+$',
    '^([0-9]+)$',
    '^[0-9]{0,5}$',
    '^[0-9]{1,}$',
    '^$',
    '',
    '^safe$',
    '^\\w+$',
  ]) {
    it(`does not infer safety from ${JSON.stringify(pattern)}`, () =>
      assert.strictEqual(isStrictGoArgumentRegex(pattern), false))
  }
})

describe('shell executable identity', () => {
  for (const executable of [
    'sh',
    'bash',
    '/bin/sh',
    '/usr/bin/bash',
    'cmd',
    'CMD.EXE',
    'C:\\Windows\\System32\\cmd.exe',
    'powershell',
    'PowerShell.EXE',
    'pwsh',
    '/usr/bin/zsh',
    'dash',
    'ash',
    'fish',
    'ksh',
  ]) {
    it(`recognizes ${executable}`, () => assert.strictEqual(isGoShellExecutable(executable), true))
  }
  for (const executable of ['/usr/bin/git', 'git', 'show', 'mybash', '/bin/echo', 'bash-helper', 'ps', 'sqlite3']) {
    it(`keeps ${executable} outside the shell set`, () => assert.strictEqual(isGoShellExecutable(executable), false))
  }
})

describe('finite Go allowlists and dominance', () => {
  for (const kind of ['command', 'sql'] as const) {
    it(`${kind}: recognizes rejecting conjunctions of unequal literals`, () =>
      assert.strictEqual(proven([equalityGuard()], id('x'), kind), true))
    it(`${kind}: recognizes rejecting a single unequal literal`, () =>
      assert.strictEqual(proven([equalityGuard('x', ['name'])], id('x'), kind), true))
    it(`${kind}: recognizes negated positive disjunctions`, () => {
      const check = negate(binary('||', binary('==', id('x'), lit('name')), binary('==', id('x'), lit('created_at'))))
      assert.strictEqual(proven([reject(check)], id('x'), kind), true)
    })
    it(`${kind}: recognizes constant switch cases with a returning default`, () =>
      assert.strictEqual(proven([switchGuard()], id('x'), kind), true))
    it(`${kind}: recognizes boolean map rejection`, () => assert.strictEqual(proven(mapGuard(), id('x'), kind), true))
    it(`${kind}: recognizes comma-ok map membership`, () =>
      assert.strictEqual(proven(mapGuard(true), id('x'), kind), true))
    it(`${kind}: preserves validation in an immutable value copy`, () =>
      assert.strictEqual(proven([equalityGuard(), decl('copy', id('x'))], id('copy'), kind), true))
    it(`${kind}: preserves a snapshot when the original is reassigned`, () =>
      assert.strictEqual(
        proven([equalityGuard(), decl('copy', id('x')), assign('x', id('y'))], id('copy'), kind),
        true
      ))
    it(`${kind}: validates literal concatenation after an allowlist`, () =>
      assert.strictEqual(proven([equalityGuard()], binary('+', lit('ORDER BY '), id('x')), kind), true))
    it(`${kind}: preserves a constructed string in a query variable`, () =>
      assert.strictEqual(
        proven([equalityGuard(), decl('query', binary('+', lit('ORDER BY '), id('x')))], id('query'), kind),
        true
      ))
    it(`${kind}: accepts formatted constant choices`, () =>
      assert.strictEqual(proven([equalityGuard()], call('fmt.Sprintf', [lit('ORDER BY %s'), id('x')]), kind), true))
    it(`${kind}: preserves a formatted query variable`, () =>
      assert.strictEqual(
        proven([equalityGuard(), decl('query', call('fmt.Sprintf', [lit('ORDER BY %s'), id('x')]))], id('query'), kind),
        true
      ))
    it(`${kind}: permits literal strings`, () => assert.strictEqual(proven([], lit('SELECT 1'), kind), true))
    it(`${kind}: requires every concatenated variable to be validated`, () =>
      assert.strictEqual(proven([equalityGuard()], binary('+', id('x'), id('y')), kind), false))
  }
  it('a validated executable retains the exact finite choices', () => {
    const { sink } = fixture([equalityGuard('x', ['/usr/bin/git', '/bin/echo'])], call('target', [id('x')]))
    assert.deepStrictEqual(goExecutableLiterals((sink.arguments as GoGuardNode[])[0], goGuardContextAt(sink)), [
      '/usr/bin/git',
      '/bin/echo',
    ])
  })
  it('a sink in a positive branch sees that branch validation', () => {
    const sink = call('target', [id('x')])
    fixture([], node('IfStatement', { test: binary('==', id('x'), lit('name')), consequent: block(sink) }))
    assert.strictEqual(isGoGuardedExpression((sink.arguments as GoGuardNode[])[0], goGuardContextAt(sink), 'sql'), true)
  })
  it('a sink in a negative branch gets no positive validation', () => {
    const sink = call('target', [id('x')])
    fixture([], node('IfStatement', { test: binary('!=', id('x'), lit('name')), consequent: block(sink) }))
    assert.strictEqual(
      isGoGuardedExpression((sink.arguments as GoGuardNode[])[0], goGuardContextAt(sink), 'sql'),
      false
    )
  })
  it('a sink in a switch case sees only literal case choices', () => {
    const sink = call('target', [id('x')])
    fixture(
      [],
      node('SwitchStatement', {
        discriminant: id('x'),
        cases: [node('CaseClause', { test: lit('name'), body: block(sink) })],
      })
    )
    assert.strictEqual(isGoGuardedExpression((sink.arguments as GoGuardNode[])[0], goGuardContextAt(sink), 'sql'), true)
  })
  it('both surviving if branches may establish finite choices', () => {
    assert.strictEqual(
      proven([
        node('IfStatement', {
          test: id('choice'),
          consequent: block(assign('x', lit('name'))),
          alternative: block(assign('x', lit('created_at'))),
        }),
      ]),
      true
    )
  })
  it('a boolean predicate preserves the validated variable identity', () => {
    assert.strictEqual(
      proven([
        decl('valid', binary('||', binary('==', id('x'), lit('name')), binary('==', id('x'), lit('created_at')))),
        reject(negate(id('valid'))),
      ]),
      true
    )
  })
  it('an if initializer lowered into a Sequence preserves map membership', () => {
    const checks = mapGuard(true)
    assert.strictEqual(proven([checks[0], node('Sequence', { expressions: checks.slice(1) })]), true)
  })
  it('comma-ok accepts a constant false-valued map entry by key existence', () => {
    assert.strictEqual(
      proven([mapDecl([['name', false]]), decl(tuple(id('_'), id('ok')), lookup()), reject(negate(id('ok')))]),
      true
    )
  })
  it('a false-valued map entry alone is not a positive boolean lookup', () => {
    assert.strictEqual(proven([mapDecl([['name', false]]), reject(negate(lookup()))]), false)
  })
  it('one returning if arm leaves the other arm validation in force', () => {
    assert.strictEqual(
      proven([
        node('IfStatement', {
          test: binary('==', id('x'), lit('name')),
          consequent: block(),
          alternative: block(ret()),
        }),
      ]),
      true
    )
  })
  it('a parentless call can use its identity in the current function AST', () => {
    const { sink, fn } = fixture([equalityGuard()], call('target', [id('x')]))
    delete sink.parent
    assert.strictEqual(
      isGoGuardedExpression((sink.arguments as GoGuardNode[])[0], goGuardContextAt(sink, fn), 'sql'),
      true
    )
  })
  it('a nested function cannot inherit validation of a captured outer variable', () => {
    const sink = call('target', [id('x')])
    fixture([equalityGuard()], node('FunctionDefinition', { body: block(sink) }))
    assert.strictEqual(
      isGoGuardedExpression((sink.arguments as GoGuardNode[])[0], goGuardContextAt(sink), 'sql'),
      false
    )
  })
  it('an unknown sink argument call invalidates earlier validation', () => {
    const expression = id('x')
    const { sink } = fixture([equalityGuard()], call('target', [call('changeCapturedInput'), expression]))
    assert.strictEqual(isGoGuardedExpression(expression, goGuardContextAt(sink), 'command'), false)
  })
  it('parallel assignment cannot apply an old predicate to a new value', () => {
    assert.strictEqual(
      proven([
        assign(tuple(id('x'), id('valid')), tuple(id('y'), binary('==', id('x'), lit('name')))),
        reject(negate(id('valid'))),
      ]),
      false
    )
  })
  it('parallel assignment cannot apply old map membership to a new value', () => {
    assert.strictEqual(
      proven([mapDecl(), assign(tuple(id('x'), id('valid')), tuple(id('y'), lookup())), reject(negate(id('valid')))]),
      false
    )
  })
  for (const declaration of [false, true]) {
    it(`recognizes a strconv package alias carried by ${declaration ? 'a declaration' : 'an import'}`, () => {
      const expression = call('conv.Itoa', [id('number')])
      const converted = decl(tuple(id('number'), id('err')), call('conv.Atoi', [id('x')]))
      const { root, sink } = fixture([converted], call('target', [expression]))
      addImport(root, 'strconv', 'conv', declaration)
      assert.strictEqual(isGoGuardedExpression(expression, goGuardContextAt(sink), 'command'), true)
    })
  }
  it('an unrelated import called strconv cannot prove a numeric conversion', () => {
    const expression = numericString()
    const { root, sink } = fixture([numericDecl()], call('target', [expression]))
    addImport(root, 'example.test/conversions', 'strconv')
    assert.strictEqual(isGoGuardedExpression(expression, goGuardContextAt(sink), 'command'), false)
  })
  it('a package-level shadow of strconv cannot prove a numeric conversion', () => {
    const expression = numericString()
    const { root, sink } = fixture([numericDecl()], call('target', [expression]))
    ;(root.body as GoGuardNode[]).unshift(decl('strconv', id('custom')))
    attach(root)
    assert.strictEqual(isGoGuardedExpression(expression, goGuardContextAt(sink), 'command'), false)
  })
})

describe('strict regexp and converted numeric values', () => {
  it('a terminating inline numeric regexp validates a command argument', () =>
    assert.strictEqual(proven([reject(negate(regexMatch()))]), true))
  it('a named compiled regexp validates a command argument', () => {
    assert.strictEqual(
      proven([
        decl('rx', call('regexp.MustCompile', [lit('^[0-9]+$')])),
        reject(negate(call(member(id('rx'), 'MatchString'), [id('x')]))),
      ]),
      true
    )
  })
  it('a saved match predicate validates a command argument', () =>
    assert.strictEqual(proven([decl('valid', regexMatch()), reject(negate(id('valid')))]), true))
  it('an unchecked match result does not validate a command argument', () =>
    assert.strictEqual(proven([regexMatch()]), false))
  it('numeric regexes do not validate SQL identifiers', () =>
    assert.strictEqual(proven([reject(negate(regexMatch()))], id('x'), 'sql'), false))
  it('a loose regex does not validate a command argument', () =>
    assert.strictEqual(proven([reject(negate(regexMatch('.*')))]), false))
  it('regexp.MatchString validates only after its result is rejected on failure', () => {
    assert.strictEqual(proven([reject(negate(call('regexp.MatchString', [lit('^[0-9]+$'), id('x')])))]), true)
  })
  for (const method of ['Atoi', 'ParseInt', 'ParseUint']) {
    it(`${method}: the converted numeric result is bounded`, () =>
      assert.strictEqual(proven([numericDecl(method)], numericString()), true))
    it(`${method}: the original input stays untrusted`, () =>
      assert.strictEqual(proven([numericDecl(method)], id('x')), false))
    it(`${method}: error handling does not sanitize the original`, () =>
      assert.strictEqual(proven([numericDecl(method), reject(binary('!=', id('err'), id('nil')))], id('x')), false))
  }
  it('formatted integers retain their numeric proof', () =>
    assert.strictEqual(proven([numericDecl()], call('strconv.FormatInt', [id('number'), lit(10)])), true))
  it('unknown numeric format bases remain unproven', () =>
    assert.strictEqual(proven([numericDecl()], call('strconv.FormatInt', [id('number'), id('base')])), false))
  it('reassigning the numeric result invalidates the conversion', () =>
    assert.strictEqual(proven([numericDecl(), assign('number', id('y'))], numericString()), false))
  it('a tuple error result is not a converted number', () =>
    assert.strictEqual(proven([numericDecl()], id('err')), false))
  it('casting the original string does not inherit numeric conversion', () =>
    assert.strictEqual(proven([numericDecl()], node('CastExpression', { expression: id('x') })), false))
})

describe('guard rejection and stale evidence', () => {
  const cases: Array<[string, () => GoGuardNode[], () => GoGuardNode, (() => GoGuardNode[])?]> = [
    ['no validation', () => [], () => id('x')],
    ['non-terminating failure branch', () => [reject(binary('!=', id('x'), lit('name')), block())], () => id('x')],
    [
      'a logging-only rejection branch',
      () => [reject(binary('!=', id('x'), lit('name')), block(call('log.Print', [id('x')])))],
      () => id('x'),
    ],
    [
      'a conditional return that need not run',
      () => [reject(binary('!=', id('x'), lit('name')), block(reject(id('other'))))],
      () => id('x'),
    ],
    ['validation only after the sink', () => [], () => id('x'), () => [equalityGuard()]],
    ['reassignment after validation', () => [equalityGuard(), assign('x', id('y'))], () => id('x')],
    ['compound reassignment after validation', () => [equalityGuard(), assign('x', id('y'), '+=')], () => id('x')],
    ['short declaration after validation', () => [equalityGuard(), assign('x', id('y'), ':=')], () => id('x')],
    [
      'increment after validation',
      () => [equalityGuard(), node('UnaryExpression', { operator: '++', argument: id('x') })],
      () => id('x'),
    ],
    ['validation of another variable', () => [equalityGuard('y')], () => id('x')],
    [
      'weak quote removal',
      () => [decl('clean', call('strings.ReplaceAll', [id('x'), lit("'"), lit('')]))],
      () => id('clean'),
    ],
    [
      'weak double-quote removal',
      () => [decl('clean', call('strings.Replace', [id('x'), lit('"'), lit(''), lit(-1)]))],
      () => id('clean'),
    ],
    [
      'unvalidated Sprintf %s',
      () => [],
      () => call('fmt.Sprintf', [lit('SELECT * FROM users WHERE name = %s'), id('x')]),
    ],
    ['a dynamic format string', () => [equalityGuard('y')], () => call('fmt.Sprintf', [id('x'), id('y')])],
    [
      'strings.Builder content',
      () => [call(member(id('builder'), 'WriteString'), [id('x')])],
      () => call(member(id('builder'), 'String')),
    ],
    ['a switch with no default', () => [switchGuard('x', null)], () => id('x')],
    ['a switch with a non-terminating default', () => [switchGuard('x', block())], () => id('x')],
    ['a switch default that only breaks', () => [switchGuard('x', block(node('BreakStatement')))], () => id('x')],
    [
      'reassignment in an allowed switch case',
      () => [
        node('SwitchStatement', {
          discriminant: id('x'),
          cases: [
            node('CaseClause', { test: lit('name'), body: block(assign('x', id('y'))) }),
            node('CaseClause', { body: block(ret()) }),
          ],
        }),
      ],
      () => id('x'),
    ],
    [
      'switch fallthrough',
      () => [
        node('SwitchStatement', {
          discriminant: id('x'),
          cases: [
            node('CaseClause', { test: lit('name'), body: block(node('FallthroughStatement')) }),
            node('CaseClause', { body: block(ret()) }),
          ],
        }),
      ],
      () => id('x'),
    ],
    [
      'a dynamic map key',
      () => [
        decl(
          'allowed',
          node('ObjectExpression', { properties: [node('ObjectProperty', { key: id('y'), value: lit(true) })] })
        ),
        reject(negate(lookup())),
      ],
      () => id('x'),
    ],
    [
      'a dynamic map value',
      () => [
        decl(
          'allowed',
          node('ObjectExpression', { properties: [node('ObjectProperty', { key: lit('name'), value: id('y') })] })
        ),
        reject(negate(lookup())),
      ],
      () => id('x'),
    ],
    [
      'a map mutation before membership',
      () => [mapDecl(), assign(member(id('allowed'), lit('other'), true), lit(true)), reject(negate(lookup()))],
      () => id('x'),
    ],
    [
      'a map alias that can mutate the original',
      () => [mapDecl(), decl('alias', id('allowed')), reject(negate(lookup()))],
      () => id('x'),
    ],
    [
      'a stale comma-ok predicate',
      () => [mapDecl(), decl(tuple(id('_'), id('ok')), lookup()), assign('x', id('y')), reject(negate(id('ok')))],
      () => id('x'),
    ],
    [
      'a reassigned membership predicate',
      () => [...mapGuard(true).slice(0, 2), assign('ok', lit(true)), reject(negate(id('ok')))],
      () => id('x'),
    ],
    ['an optional validation branch', () => [reject(id('optional'), block(equalityGuard()))], () => id('x')],
    [
      'a guard in a nested function',
      () => [node('FunctionDefinition', { body: block(equalityGuard()) })],
      () => id('x'),
    ],
    ['an unknown call after validation', () => [equalityGuard(), call('mayChangeCapturedInput')], () => id('x')],
    [
      'a pointer escape after validation',
      () => [equalityGuard(), call('change', [node('ReferenceExpression', { argument: id('x') })])],
      () => id('x'),
    ],
    [
      'validation from a preceding loop iteration',
      () => [node('WhileStatement', { test: id('more'), body: block(equalityGuard()) })],
      () => id('x'),
    ],
    ['a shadowed inner block variable', () => [block(decl('x', lit('name')))], () => id('x')],
    ['a shadowed strconv package', () => [decl('strconv', id('custom')), numericDecl()], () => numericString()],
    ['a shadowed regexp package', () => [decl('regexp', id('custom')), reject(negate(regexMatch()))], () => id('x')],
    [
      'a reassigned compiled regexp',
      () => [
        decl('rx', call('regexp.MustCompile', [lit('^[0-9]+$')])),
        assign('rx', id('custom')),
        reject(negate(call(member(id('rx'), 'MatchString'), [id('x')]))),
      ],
      () => id('x'),
    ],
    [
      'a stale saved regex result',
      () => [decl('valid', regexMatch()), assign('x', id('y')), reject(negate(id('valid')))],
      () => id('x'),
    ],
    [
      'a query constructed before input validation',
      () => [decl('query', binary('+', lit('ORDER BY '), id('x'))), equalityGuard()],
      () => id('query'),
    ],
    [
      'one unconstrained arm of a positive disjunction',
      () => [reject(negate(binary('||', binary('==', id('x'), lit('name')), id('other'))))],
      () => id('x'),
    ],
  ]
  for (const [label, prior, expression, afterSink] of cases) {
    it(`does not suppress ${label}`, () =>
      assert.strictEqual(proven(prior(), expression(), 'command', afterSink?.() || []), false))
  }
  it('a return in an uncalled closure is not a rejecting branch', () => {
    assert.strictEqual(
      proven([reject(binary('!=', id('x'), lit('name')), block(node('FunctionDefinition', { body: block(ret()) })))]),
      false
    )
  })
  it('a branch-local reassignment invalidates validation after the join', () => {
    assert.strictEqual(proven([equalityGuard(), reject(id('other'), block(assign('x', id('y'))))]), false)
  })
  it('a safe guard in one function cannot leak to another', () => {
    assert.strictEqual(proven([equalityGuard()]), true)
    assert.strictEqual(proven([]), false)
  })
  it('missing parent/function evidence stays conservative', () =>
    assert.strictEqual(isGoGuardedExpression(id('x'), goGuardContextAt(call('target')), 'command'), false))
  it('a cyclic parent link cannot hang guard discovery', () => {
    const sink = call('target', [id('x')])
    sink.parent = sink
    assert.strictEqual(
      isGoGuardedExpression((sink.arguments as GoGuardNode[])[0], goGuardContextAt(sink), 'command'),
      false
    )
  })
})

interface RunOptions {
  callee: string
  args: GoGuardNode[]
  tainted: number[]
  prior?: GoGuardNode[]
  receiverType?: string
  manager?: boolean
  kind?: string
  importAlias?: { pkg: string; alias: string }
}

function runSink(options: RunOptions) {
  const resultManager = new ResultManager()
  const manager = options.manager ? new CheckerManager({}, [ID], undefined, [], [], resultManager) : undefined
  const checker = manager?.registered_checkers[ID] || new Checker(resultManager)
  const { sink, fn, root } = fixture(options.prior || [], call(options.callee, options.args))
  if (options.importAlias) addImport(root, options.importAlias.pkg, options.importAlias.alias, true)
  const values = options.args.map((_, index) => new PrimitiveValue('', `arg${index}`, 'input', 'string'))
  for (const index of options.tainted)
    IntroduceTaint.markTaintSource(values[index], { path: id('input'), kind: options.kind || 'GO_INPUT' })
  const fclos = {
    vtype: 'fclos',
    sid: options.callee.split('.').pop(),
    rtype: options.receiverType ? { definiteType: id(options.receiverType) } : {},
  }
  const callInfo = {
    callArgs: { args: values.map((value, index) => ({ index, value, node: options.args[index], kind: 'positional' })) },
  }
  const state = { callstack: [{ vtype: 'fclos', ast: { node: fn } }] }
  if (manager) manager.checkAtFunctionCallBefore(null, null, sink, state, { fclos, callInfo })
  else checker.triggerAtFunctionCallBefore(null, null, sink, state, { fclos, callInfo })
  return {
    checker,
    resultManager,
    sink,
    fn,
    state,
    callInfo,
    fclos,
    findings: resultManager.getFindings().taintflow || [],
  }
}

describe('real Go checker sink and bound-argument matrix', () => {
  const sqlSinks: Array<[string, string]> = [
    ...['*sql.DB', '*DB'].flatMap((type) =>
      ['Query', 'QueryRow', 'Exec', 'QueryContext', 'QueryRowContext', 'ExecContext'].map(
        (method): [string, string] => [type, method]
      )
    ),
    ...['*sql.Tx', '*Tx'].flatMap((type) =>
      ['Query', 'QueryRow', 'Exec'].map((method): [string, string] => [type, method])
    ),
    ...['Raw', 'Exec', 'Where'].map((method): [string, string] => ['*gorm.DB', method]),
  ]
  for (const [type, method] of sqlSinks) {
    const queryIndex = method.endsWith('Context') ? 1 : 0
    it(`${type}.${method}: reports tainted SQL concatenation`, () => {
      const args = [...(queryIndex ? [id('ctx')] : []), binary('+', lit('SELECT * FROM users ORDER BY '), id('x'))]
      const { findings } = runSink({ callee: `db.${method}`, receiverType: type, args, tainted: [queryIndex] })
      assert.strictEqual(findings.length, 1)
      assert.ok(findings[0].sinkAttribute.includes('CWE-89'))
    })
    it(`${type}.${method}: suppresses bound parameters`, () => {
      const args = [...(queryIndex ? [id('ctx')] : []), lit('SELECT * FROM users WHERE id = ?'), id('x')]
      assert.strictEqual(
        runSink({ callee: `db.${method}`, receiverType: type, args, tainted: [queryIndex + 1] }).findings.length,
        0
      )
    })
    it(`${type}.${method}: accepts a validated dynamic column`, () => {
      const args = [...(queryIndex ? [id('ctx')] : []), binary('+', lit('SELECT * FROM users ORDER BY '), id('x'))]
      assert.strictEqual(
        runSink({ callee: `db.${method}`, receiverType: type, args, tainted: [queryIndex], prior: [switchGuard()] })
          .findings.length,
        0
      )
    })
  }
  for (const callee of ['exec.Command', 'exec.CommandContext', 'syscall.Exec', 'syscall.ForkExec']) {
    const offset = callee.endsWith('Context') ? 1 : 0
    const args = (executable: GoGuardNode, argument: GoGuardNode) => [
      ...(offset ? [id('ctx')] : []),
      executable,
      argument,
    ]
    it(`${callee}: reports an unguarded command argument`, () =>
      assert.strictEqual(
        runSink({ callee, args: args(lit('/usr/bin/git'), id('x')), tainted: [offset + 1] }).findings.length,
        1
      ))
    it(`${callee}: reports an unguarded executable`, () =>
      assert.strictEqual(runSink({ callee, args: args(id('x'), lit('show')), tainted: [offset] }).findings.length, 1))
    it(`${callee}: accepts a validated argument for a fixed executable`, () =>
      assert.strictEqual(
        runSink({ callee, args: args(lit('/usr/bin/git'), id('x')), tainted: [offset + 1], prior: [equalityGuard()] })
          .findings.length,
        0
      ))
    it(`${callee}: accepts a finite executable allowlist`, () =>
      assert.strictEqual(
        runSink({
          callee,
          args: args(id('x'), lit('show')),
          tainted: [offset],
          prior: [equalityGuard('x', ['/usr/bin/git', '/bin/echo'])],
        }).findings.length,
        0
      ))
    it(`${callee}: excludes a tainted context argument`, () => {
      const output = runSink({ callee, args: args(lit('/usr/bin/git'), lit('show')), tainted: offset ? [0] : [] })
      assert.strictEqual(output.findings.length, 0)
    })
  }
  for (const executable of ['sh', 'bash', '/bin/sh', 'cmd', 'powershell', 'C:\\Windows\\System32\\cmd.exe']) {
    it(`${executable}: reports even a strictly validated shell argument`, () => {
      assert.strictEqual(
        runSink({
          callee: 'exec.Command',
          args: [lit(executable), lit('-c'), id('x')],
          tainted: [2],
          prior: [equalityGuard()],
        }).findings.length,
        1
      )
    })
  }
  for (const placeholder of ['?', '$1', '@p1']) {
    it(`treats ${placeholder} as a bound value position`, () =>
      assert.strictEqual(
        runSink({
          callee: 'db.Query',
          receiverType: '*sql.DB',
          args: [lit(`SELECT * FROM users WHERE id = ${placeholder}`), id('x')],
          tainted: [1],
        }).findings.length,
        0
      ))
  }
  it('reports one unsafe argument even if another is validated', () => {
    assert.strictEqual(
      runSink({
        callee: 'exec.Command',
        args: [lit('/usr/bin/git'), id('x'), id('y')],
        tainted: [1, 2],
        prior: [equalityGuard()],
      }).findings.length,
      1
    )
  })
  it('reports guarded arguments if the executable identity is unknown', () => {
    assert.strictEqual(
      runSink({ callee: 'exec.Command', args: [id('program'), id('x')], tainted: [1], prior: [equalityGuard()] })
        .findings.length,
      1
    )
  })
  it('reports allowlists that include a shell executable', () => {
    assert.strictEqual(
      runSink({
        callee: 'exec.Command',
        args: [id('x'), lit('-c'), id('y')],
        tainted: [0, 2],
        prior: [equalityGuard('x', ['sh', '/usr/bin/git']), equalityGuard('y')],
      }).findings.length,
      2
    )
  })
  it('does not use numeric regexes as executable allowlists', () => {
    assert.strictEqual(
      runSink({ callee: 'exec.Command', args: [id('x')], tainted: [0], prior: [reject(negate(regexMatch()))] }).findings
        .length,
      1
    )
  })
  it('reports unguarded flag arguments', () => {
    assert.strictEqual(
      runSink({ callee: 'exec.Command', args: [lit('/usr/bin/git'), id('x')], tainted: [1] }).findings.length,
      1
    )
  })
  it('does not treat the -- marker alone as a guard', () => {
    assert.strictEqual(
      runSink({ callee: 'exec.Command', args: [lit('/usr/bin/git'), lit('show'), lit('--'), id('x')], tainted: [3] })
        .findings.length,
      1
    )
  })
  it('suppresses a numeric converted value used by a fixed executable', () => {
    assert.strictEqual(
      runSink({
        callee: 'exec.Command',
        args: [lit('/usr/bin/git'), numericString()],
        tainted: [1],
        prior: [numericDecl()],
      }).findings.length,
      0
    )
  })
  it('reports a dynamic SQL format string with additional bound arguments', () => {
    assert.strictEqual(
      runSink({
        callee: 'db.QueryContext',
        receiverType: '*sql.DB',
        args: [id('ctx'), call('fmt.Sprintf', [lit('SELECT %s FROM users WHERE id = ?'), id('x')]), id('y')],
        tainted: [1, 2],
      }).findings.length,
      1
    )
  })
  it('reports strings.Builder SQL', () => {
    assert.strictEqual(
      runSink({
        callee: 'db.Query',
        receiverType: '*sql.DB',
        args: [call(member(id('builder'), 'String'))],
        tainted: [0],
        prior: [call(member(id('builder'), 'WriteString'), [id('x')])],
      }).findings.length,
      1
    )
  })
  it('does not flag an unrelated receiver method named Exec', () => {
    assert.strictEqual(
      runSink({ callee: 'logger.Exec', receiverType: '*Logger', args: [id('x')], tainted: [0] }).findings.length,
      0
    )
  })
  it('does not flag a clean dynamic query', () => {
    assert.strictEqual(
      runSink({ callee: 'db.Query', receiverType: '*sql.DB', args: [id('query')], tainted: [] }).findings.length,
      0
    )
  })
  it('does not consume a different checker taint tag', () => {
    assert.strictEqual(
      runSink({ callee: 'exec.Command', args: [lit('/usr/bin/git'), id('x')], tainted: [1], kind: 'OTHER_INPUT' })
        .findings.length,
      0
    )
  })
  it('matches an aliased os/exec import with no separately loaded rules', () => {
    assert.strictEqual(
      runSink({
        callee: 'run.Command',
        args: [lit('/usr/bin/git'), id('x')],
        tainted: [1],
        importAlias: { pkg: 'os/exec', alias: 'run' },
      }).findings.length,
      1
    )
  })
  it('suppresses a syscall argv tuple only if every element is validated', () => {
    assert.strictEqual(
      runSink({
        callee: 'syscall.Exec',
        args: [lit('/usr/bin/git'), tuple(lit('git'), lit('show'), lit('--'), id('x'))],
        tainted: [1],
        prior: [equalityGuard()],
      }).findings.length,
      0
    )
  })
  it('reports a syscall argv tuple containing an unvalidated element', () => {
    assert.strictEqual(
      runSink({
        callee: 'syscall.Exec',
        args: [lit('/usr/bin/git'), tuple(lit('git'), id('x'), id('y'))],
        tainted: [1],
        prior: [equalityGuard()],
      }).findings.length,
      1
    )
  })
  const failedGuards: Array<[string, () => GoGuardNode[], () => GoGuardNode]> = [
    ['quote replacement', () => [], () => call('strings.ReplaceAll', [id('x'), lit("'"), lit('')])],
    ['late reassignment', () => [equalityGuard(), assign('x', id('y'))], () => id('x')],
    ['non-terminating failure', () => [reject(binary('!=', id('x'), lit('name')), block())], () => id('x')],
    ['unchecked formatting', () => [], () => call('fmt.Sprintf', [lit('%s'), id('x')])],
  ]
  for (const [label, prior, expression] of failedGuards) {
    for (const family of ['command', 'sql']) {
      it(`${family}: reports ${label} through the real finding pipeline`, () => {
        const options: RunOptions =
          family === 'command'
            ? { callee: 'exec.Command', args: [lit('/usr/bin/git'), expression()], tainted: [1], prior: prior() }
            : {
                callee: 'db.Query',
                receiverType: '*sql.DB',
                args: [binary('+', lit('SELECT '), expression())],
                tainted: [0],
                prior: prior(),
              }
        assert.strictEqual(runSink(options).findings.length, 1)
      })
    }
  }
})

describe('checker registration, sources and SARIF 2.1.0 integration', () => {
  it('registers the opt-in checker immediately after callchain_java', () => {
    const config = JSON.parse(
      fs.readFileSync(path.resolve(__dirname, '../../resource/checker/checker-config.json'), 'utf8')
    )
    const index = config.findIndex((entry: { checkerId: string }) => entry.checkerId === ID)
    assert.strictEqual(config[index - 1].checkerId, 'callchain_java')
  })
  it('keeps the checker outside every default checker pack', () => {
    const packs = JSON.parse(
      fs.readFileSync(path.resolve(__dirname, '../../resource/checker/checker-pack-config.json'), 'utf8')
    )
    assert.ok(packs.every((pack: { checkerIds?: string[] }) => !pack.checkerIds?.includes(ID)))
  })
  it('keeps the example rule list equal to the independent builtin fallback', () => {
    const rules = JSON.parse(
      fs.readFileSync(
        path.resolve(__dirname, '../../resource/example-rule-config/rule_config_go_cmd_sql_guard.json'),
        'utf8'
      )
    )
    assert.deepStrictEqual(rules[0].sinks.FuncCallTaintSink, Checker.BUILTIN_GO_CMD_SQL_SINKS)
  })
  it('loads through the real CheckerManager with only its checker ID', () => {
    const output = runSink({
      callee: 'exec.Command',
      args: [lit('/usr/bin/git'), id('x')],
      tainted: [1],
      manager: true,
    })
    assert.strictEqual(output.checker.getCheckerId(), ID)
    assert.strictEqual(output.findings.length, 1)
  })
  it('retains call-site deduplication', () => {
    const output = runSink({ callee: 'exec.Command', args: [lit('/usr/bin/git'), id('x')], tainted: [1] })
    output.checker.triggerAtFunctionCallBefore(null, null, output.sink, output.state, {
      fclos: output.fclos,
      callInfo: output.callInfo,
    })
    assert.strictEqual(output.resultManager.getFindings().taintflow.length, 1)
  })
  it('uses fresh fallback arrays for each checker', () => {
    const first = new Checker(new ResultManager())
    const second = new Checker(new ResultManager())
    first.checkerRuleConfigContent.sinks.FuncCallTaintSink[0].args.push('99')
    assert.ok(!second.checkerRuleConfigContent.sinks.FuncCallTaintSink[0].args.includes('99'))
  })
  it('marks os.Args as a default source', () => {
    const checker = new Checker(new ResultManager())
    const value = new PrimitiveValue('', 'args', '', 'string')
    checker.triggerAtMemberAccess(null, null, member(id('os'), 'Args'), null, { res: value })
    assert.ok(value.taint.getTagTracesMap().has('GO_INPUT'))
  })
  it('marks HTTP FormValue returns using the existing Go source model', () => {
    const checker = new Checker(new ResultManager())
    const value = new PrimitiveValue('', 'form', '', 'string')
    checker.triggerAtFunctionCallAfter(null, null, call('request.FormValue', [lit('name')]), null, {
      fclos: { sid: 'FormValue', rtype: { definiteType: id('*http.Request') } },
      ret: value,
    })
    assert.ok(value.taint.getTagTracesMap().has('GO_INPUT'))
  })
  it('respects ONLY_CUSTOM for builtin CLI sources', () => {
    const mode = Config.entryPointMode
    try {
      Config.entryPointMode = 'ONLY_CUSTOM'
      const checker = new Checker(new ResultManager())
      const value = new PrimitiveValue('', 'args', '', 'string')
      checker.triggerAtMemberAccess(null, null, member(id('os'), 'Args'), null, { res: value })
      assert.ok(!value.taint?.getTagTracesMap().has('GO_INPUT'))
      assert.ok(!checker.checkerRuleConfigContent.sources?.FuncCallReturnValueTaintSource?.length)
    } finally {
      Config.entryPointMode = mode
    }
  })
  it('respects ONLY_CUSTOM for the HTTP chained-call fallback', () => {
    const mode = Config.entryPointMode
    try {
      Config.entryPointMode = 'ONLY_CUSTOM'
      const checker = new Checker(new ResultManager())
      const value = new PrimitiveValue('', 'form', '', 'string')
      checker.triggerAtFunctionCallAfter(null, null, call(member(call('request.Query'), 'Get'), [lit('name')]), null, {
        fclos: { rtype: { definiteType: id('*http.Request') } },
        ret: value,
      })
      assert.ok(!value.taint?.getTagTracesMap().has('GO_INPUT'))
    } finally {
      Config.entryPointMode = mode
    }
  })
  it('emits a genuine CLI-source-to-command trace', () => {
    const output = runSink({ callee: 'exec.Command', args: [lit('/usr/bin/git'), id('x')], tainted: [] })
    output.checker.triggerAtMemberAccess(null, null, member(id('os'), 'Args'), null, {
      res: output.callInfo.callArgs.args[1].value,
    })
    output.checker.triggerAtFunctionCallBefore(null, null, output.sink, output.state, {
      fclos: output.fclos,
      callInfo: output.callInfo,
    })
    const findings = output.resultManager.getFindings().taintflow
    assert.strictEqual(findings.length, 1)
    assert.ok(findings[0].trace[0].affectedNodeName.includes('os.Args'))
  })
  for (const kind of ['command', 'sql'] as const) {
    for (const check of [
      'version',
      'result count',
      'CWE attribute',
      'source/sink boundaries',
      'physical locations',
    ] as const) {
      it(`${kind}: preserves SARIF ${check}`, () => {
        const output =
          kind === 'command'
            ? runSink({ callee: 'exec.Command', args: [lit('/usr/bin/git'), id('x')], tainted: [1] })
            : runSink({
                callee: 'db.Query',
                receiverType: '*sql.DB',
                args: [binary('+', lit('SELECT '), id('x'))],
                tainted: [0],
              })
        const sarif = new TaintOutputStrategy().getTaintFlowAsSarif(output.findings, [])
        const result = sarif.runs[0].results[0]
        const locations = result?.codeFlows[0].threadFlows[0].locations || []
        if (check === 'version') assert.strictEqual(sarif.version, '2.1.0')
        if (check === 'result count') assert.strictEqual(sarif.runs[0].results.length, 1)
        if (check === 'CWE attribute')
          assert.ok(result.sinkInfo.sinkAttribute.includes(kind === 'command' ? 'CWE-78' : 'CWE-89'))
        if (check === 'source/sink boundaries') {
          assert.ok(locations[0].location.physicalLocation.region.snippet.text.includes('SOURCE'))
          assert.ok(locations[locations.length - 1].location.physicalLocation.region.snippet.text.includes('SINK'))
        }
        if (check === 'physical locations') {
          assert.ok(result.locations[0].physicalLocation.region.startLine > 0)
          assert.ok(
            locations.every(
              (location: { location: { physicalLocation: { nodeHash: string; artifactLocation: { uri: string } } } }) =>
                location.location.physicalLocation.nodeHash && location.location.physicalLocation.artifactLocation.uri
            )
          )
        }
      })
    }
  }
})
