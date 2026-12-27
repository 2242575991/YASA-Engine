import { after, beforeEach, describe, it } from 'mocha'
import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import {
  goPackageAliases,
  goQualifiedCall,
  isGoSinkGuarded,
  isStrictFilenameRegex,
  type GoGuardNode as Node,
} from '../../src/checker/taint/go/go-ssrf-path-guards'

const Checker = require('../../src/checker/taint/go/go-ssrf-path-guard-checker')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const CheckerManager = require('../../src/engine/analyzer/common/checker-manager')
const Config = require('../../src/config')
const Rules = require('../../src/checker/common/rules-basic-handler')
const Source = require('../../src/checker/taint/common-kit/source-util')
const { PrimitiveValue } = require('../../src/engine/analyzer/common/value/primitive')
const { ObjectValue } = require('../../src/engine/analyzer/common/value/object')
const TaintOutput = require('../../src/checker/common/output/taint-output-strategy')

const FILE = path.resolve('logs/pr40-validation-artifacts/guard-fixture.go')
const CHECKER_ID = 'taint_flow_go_ssrf_path_guard'
let line = 1
function n(type: string, fields: Record<string, any> = {}): Node {
  const current = line++
  return {
    type,
    ...fields,
    loc: { sourcefile: FILE, start: { line: current, column: 0 }, end: { line: current, column: 10 } },
    _meta: { nodehash: `pr40-${current}` },
  }
}
const ident = (name: string): Node => n('Identifier', { name })
const lit = (value: any): Node => n('Literal', { value })
const member = (object: Node, property: string | Node, computed = false): Node =>
  n('MemberAccess', { object, property: typeof property === 'string' ? ident(property) : property, computed })
function call(callee: string | Node, ...args: Node[]): Node {
  const target =
    typeof callee === 'string'
      ? callee
          .split('.')
          .map(ident)
          .reduce((object, property) => member(object, property))
      : callee
  return n('CallExpression', { callee: target, arguments: args })
}
const bin = (operator: string, left: Node, right: Node): Node => n('BinaryExpression', { operator, left, right })
const not = (argument: Node): Node => n('UnaryExpression', { operator: '!', argument })
const and = (...args: Node[]): Node => args.reduce((left, right) => bin('&&', left, right))
const or = (...args: Node[]): Node => args.reduce((left, right) => bin('||', left, right))
const eq = (left: Node, right: Node): Node => bin('==', left, right)
const decl = (name: string, init: Node): Node => n('VariableDeclaration', { id: ident(name), init })
const tupleDecl = (names: string[], init: Node): Node =>
  n('VariableDeclaration', { id: n('TupleExpression', { elements: names.map(ident) }), init })
const assign = (name: string | Node, right: Node): Node =>
  n('AssignmentExpression', { operator: '=', left: typeof name === 'string' ? ident(name) : name, right })
const block = (...body: Node[]): Node => n('ScopedStatement', { body })
const ret = (): Node => n('ReturnStatement', { argument: null })
const reject = (test: Node, body: Node = ret()): Node => n('IfStatement', { test, consequent: block(body) })
const accept = (test: Node): Node => reject(not(test))
const host = (): Node => call('u.Hostname')
const scheme = (): Node =>
  or(eq(member(ident('u'), 'Scheme'), lit('http')), eq(member(ident('u'), 'Scheme'), lit('https')))
const allowedHost = (): Node => eq(host(), lit('allowed.example'))
const parse = (): Node => tupleDecl(['u', 'parseErr'], call('url.Parse', ident('raw')))
const schemeGuard = (): Node => accept(scheme())
const hostGuard = (): Node => accept(allowedHost())
const list = (names: Array<[Node, Node]>): Node =>
  n('ObjectExpression', { properties: names.map(([key, value]) => n('ObjectProperty', { key, value })) })
const switchOn = (discriminant: Node, cases: Array<[Node | null, Node]>): Node =>
  n('SwitchStatement', { discriminant, cases: cases.map(([test, body]) => n('CaseClause', { test, body })) })
function attach(node: Node, parent?: Node): Node {
  if (parent) node.parent = parent
  for (const [key, value] of Object.entries(node)) {
    if (['parent', 'loc', '_meta'].includes(key)) continue
    for (const child of Array.isArray(value) ? value : [value]) {
      if (child && typeof child === 'object' && child.type) attach(child, node)
    }
  }
  return node
}
function fn(...body: Node[]): Node {
  return attach(n('FunctionDefinition', { id: ident('handler'), parameters: [], body: block(...body) }))
}
function checkGuard(
  body: Node[],
  argument = ident('raw'),
  kind: 'ssrf' | 'path' = 'ssrf',
  after: Node[] = []
): boolean {
  const sink = call(kind === 'ssrf' ? 'http.Get' : 'os.Open', argument)
  const root = fn(...body, sink, ...after)
  return isGoSinkGuarded(sink, 0, kind, root)
}
function pathSetup(): Node[] {
  return [
    decl('base', lit('/srv/files')),
    decl('clean', call('filepath.Clean', call('filepath.Join', ident('base'), ident('raw')))),
  ]
}
function pathBoundary(): Node {
  return accept(
    call(
      'strings.HasPrefix',
      ident('clean'),
      bin('+', ident('base'), call('string', member(ident('filepath'), 'Separator')))
    )
  )
}
function relSetup(): Node[] {
  return [
    ...pathSetup(),
    tupleDecl(['rel', 'relErr'], call('filepath.Rel', ident('base'), ident('clean'))),
    reject(bin('!=', ident('relErr'), ident('nil'))),
  ]
}
function relGuard(): Node {
  return accept(and(not(call('strings.HasPrefix', ident('rel'), lit('..'))), not(call('filepath.IsAbs', ident('rel')))))
}
function filenameSetup(): Node[] {
  return [decl('base', lit('/srv/files')), decl('name', call('filepath.Base', ident('raw')))]
}
const filename = (): Node => call('filepath.Join', ident('base'), ident('name'))
const regexGuard = (pattern = '^[A-Za-z0-9_-]+$'): Node =>
  accept(call(member(call('regexp.MustCompile', lit(pattern)), 'MatchString'), ident('name')))
function ipSetup(): Node[] {
  return [parse(), decl('ip', call('net.ParseIP', host()))]
}
const ipMethods = ['IsPrivate', 'IsLoopback', 'IsLinkLocalUnicast', 'IsUnspecified']
function ipGuard(methods = ipMethods, nil = true): Node {
  return reject(or(...(nil ? [eq(ident('ip'), ident('nil'))] : []), ...methods.map((method) => call(`ip.${method}`))))
}

const savedConfig = {
  entryPointMode: Config.entryPointMode,
  ruleConfigFile: Config.ruleConfigFile,
  reportDir: Config.reportDir,
  taintTraceOutputStrategy: Config.taintTraceOutputStrategy,
}
const savedReady = Rules.getPreprocessReady()
beforeEach(() => {
  line = 1
  Config.entryPointMode = 'BOTH'
  Config.ruleConfigFile = ''
  Config.taintTraceOutputStrategy = 'full'
  Rules.setPreprocessReady(true)
})
after(() => {
  Object.assign(Config, savedConfig)
  Rules.setPreprocessReady(savedReady)
})

describe('Go SSRF parsed-URL and control-flow guard matrix', () => {
  const cases: Array<[string, () => boolean, boolean]> = [
    ['raw URL', () => checkGuard([]), false],
    ['HTTP(S) and exact hostname', () => checkGuard([parse(), schemeGuard(), hostGuard()]), true],
    ['scheme only', () => checkGuard([parse(), schemeGuard()]), false],
    ['hostname only', () => checkGuard([parse(), hostGuard()]), false],
    [
      'negated disallowed scheme conjunction',
      () =>
        checkGuard([
          parse(),
          reject(
            and(
              bin('!=', member(ident('u'), 'Scheme'), lit('http')),
              bin('!=', member(ident('u'), 'Scheme'), lit('https'))
            )
          ),
          hostGuard(),
        ]),
      true,
    ],
    ['scheme OR hostname is insufficient', () => checkGuard([parse(), accept(or(scheme(), allowedHost()))]), false],
    [
      'non-HTTP scheme',
      () => checkGuard([parse(), accept(eq(member(ident('u'), 'Scheme'), lit('ftp'))), hostGuard()]),
      false,
    ],
    [
      'scheme compared in reverse',
      () => checkGuard([parse(), accept(eq(lit('https'), member(ident('u'), 'Scheme'))), hostGuard()]),
      true,
    ],
    [
      'exact Host field',
      () => checkGuard([parse(), schemeGuard(), accept(eq(member(ident('u'), 'Host'), lit('allowed.example')))]),
      true,
    ],
    ['wrong parsed URL', () => checkGuard([parse(), schemeGuard(), hostGuard()], ident('other')), false],
    [
      'raw string reassigned',
      () => checkGuard([parse(), schemeGuard(), hostGuard(), assign('raw', ident('other'))]),
      false,
    ],
    [
      'parsed object reassigned',
      () => checkGuard([parse(), schemeGuard(), hostGuard(), assign('u', call('url.Parse', ident('other')))]),
      false,
    ],
    [
      'URL host mutated',
      () => checkGuard([parse(), schemeGuard(), hostGuard(), assign(member(ident('u'), 'Host'), ident('other'))]),
      false,
    ],
    [
      'URL alias mutated',
      () =>
        checkGuard([
          parse(),
          decl('alias', ident('u')),
          schemeGuard(),
          hostGuard(),
          assign(member(ident('alias'), 'Host'), ident('other')),
        ]),
      false,
    ],
    [
      'unknown call after checks',
      () =>
        checkGuard([
          parse(),
          schemeGuard(),
          hostGuard(),
          call('mutate', n('ReferenceExpression', { argument: ident('u') })),
        ]),
      false,
    ],
    ['late checks', () => checkGuard([parse()], ident('raw'), 'ssrf', [schemeGuard(), hostGuard()]), false],
    [
      'non-terminating host check',
      () => checkGuard([parse(), schemeGuard(), reject(not(allowedHost()), call('log.Print', lit('rejected')))]),
      false,
    ],
    [
      'conditional return does not dominate',
      () => checkGuard([parse(), schemeGuard(), reject(not(allowedHost()), reject(ident('debug')))]),
      false,
    ],
    [
      'positive branch with rejecting alternative',
      () => {
        const sink = call('http.Get', ident('raw'))
        const root = fn(
          parse(),
          n('IfStatement', { test: and(scheme(), allowedHost()), consequent: block(sink), alternative: block(ret()) })
        )
        return isGoSinkGuarded(sink, 0, 'ssrf', root)
      },
      true,
    ],
    [
      'safe branch does not protect later sink',
      () =>
        checkGuard([
          parse(),
          n('IfStatement', { test: and(scheme(), allowedHost()), consequent: block(call('http.Get', ident('raw'))) }),
        ]),
      false,
    ],
    [
      'both branches validate host',
      () =>
        checkGuard([
          parse(),
          schemeGuard(),
          n('IfStatement', { test: ident('flag'), consequent: block(hostGuard()), alternative: block(hostGuard()) }),
        ]),
      true,
    ],
    [
      'only one branch validates host',
      () =>
        checkGuard([parse(), schemeGuard(), n('IfStatement', { test: ident('flag'), consequent: block(hostGuard()) })]),
      false,
    ],
    ['URL String destination', () => checkGuard([parse(), schemeGuard(), hostGuard()], call('u.String')), true],
    [
      'URL alias destination',
      () => checkGuard([parse(), decl('copy', ident('u')), schemeGuard(), hostGuard()], call('copy.String')),
      true,
    ],
    [
      'valid raw alias',
      () => checkGuard([decl('copy', ident('raw')), parse(), schemeGuard(), hostGuard()], ident('copy')),
      true,
    ],
    [
      'shadowed raw in checked block',
      () => checkGuard([parse(), schemeGuard(), hostGuard(), block(decl('raw', ident('other')))]),
      true,
    ],
    [
      'compound reassignment',
      () =>
        checkGuard([
          parse(),
          schemeGuard(),
          hostGuard(),
          n('AssignmentExpression', { operator: '+=', left: ident('raw'), right: ident('other') }),
        ]),
      false,
    ],
    ['proof from nested function is ignored', () => checkGuard([parse(), fn(schemeGuard(), hostGuard())]), false],
    [
      'goto retains finding',
      () => checkGuard([parse(), schemeGuard(), hostGuard(), n('GotoStatement', { label: ident('later') })]),
      false,
    ],
    [
      'loop retains finding',
      () =>
        checkGuard([
          parse(),
          schemeGuard(),
          hostGuard(),
          n('WhileStatement', { test: ident('flag'), body: block(assign('raw', ident('other'))) }),
        ]),
      false,
    ],
    [
      'deferred call retains finding',
      () => {
        const sink = call('http.Get', ident('raw'))
        const root = fn(parse(), schemeGuard(), hostGuard(), n('DeferStatement', { argument: sink }))
        return isGoSinkGuarded(sink, 0, 'ssrf', root)
      },
      false,
    ],
    [
      'goroutine call retains finding',
      () => {
        const sink = call('http.Get', ident('raw'))
        const root = fn(parse(), schemeGuard(), hostGuard(), n('GoStatement', { argument: sink }))
        return isGoSinkGuarded(sink, 0, 'ssrf', root)
      },
      false,
    ],
  ]
  for (const [label, run, expected] of cases) it(label, () => assert.strictEqual(run(), expected))
  for (const weak of ['HasPrefix', 'Contains']) {
    for (const input of [ident, (name: string) => call('url.QueryEscape', ident(name))]) {
      it(`${weak} on unparsed input never proves a host allowlist (${input === ident ? 'raw' : 'escaped'})`, () => {
        assert.strictEqual(
          checkGuard([accept(call(`strings.${weak}`, input('raw'), lit('https://allowed.example')))]),
          false
        )
      })
    }
  }
})

describe('Go allowlist maps and switches', () => {
  for (const mode of ['host', 'filename'] as const) {
    function prove(extra: Node[], expected: boolean, checks = true): void {
      const body = mode === 'host' ? [parse(), ...(checks ? [schemeGuard()] : [])] : filenameSetup()
      assert.strictEqual(
        checkGuard([...body, ...extra], mode === 'host' ? ident('raw') : filename(), mode === 'host' ? 'ssrf' : 'path'),
        expected
      )
    }
    const item = (): Node => (mode === 'host' ? host() : ident('name'))
    const text = mode === 'host' ? 'allowed.example' : 'report.txt'
    for (const form of ['switch', 'map'] as const) {
      it(`${mode}: ${form} constant allowlist`, () =>
        prove(
          form === 'switch'
            ? [
                switchOn(item(), [
                  [lit(text), block()],
                  [null, block(ret())],
                ]),
              ]
            : [decl('allowed', list([[lit(text), lit(true)]])), accept(member(ident('allowed'), item(), true))],
          true
        ))
      it(`${mode}: ${form} rejects dynamic allowlist`, () =>
        prove(
          form === 'switch'
            ? [
                switchOn(item(), [
                  [ident('userChoice'), block()],
                  [null, block(ret())],
                ]),
              ]
            : [
                decl('allowed', list([[ident('userChoice'), lit(true)]])),
                accept(member(ident('allowed'), item(), true)),
              ],
          false
        ))
      it(`${mode}: ${form} non-terminating rejection`, () =>
        prove(
          form === 'switch'
            ? [
                switchOn(item(), [
                  [lit(text), block()],
                  [null, block(call('log.Print', lit('no')))],
                ]),
              ]
            : [
                decl('allowed', list([[lit(text), lit(true)]])),
                reject(not(member(ident('allowed'), item(), true)), call('log.Print', lit('no'))),
              ],
          false
        ))
    }
    it(`${mode}: switch without default`, () => prove([switchOn(item(), [[lit(text), block()]])], false))
    it(`${mode}: switch multiple constants`, () =>
      prove(
        [
          switchOn(item(), [
            [
              n('TupleExpression', { elements: [lit(text), lit(mode === 'host' ? 'second.example' : 'data.csv')] }),
              block(),
            ],
            [null, block(ret())],
          ]),
        ],
        true
      ))
    it(`${mode}: switch fallthrough`, () =>
      prove(
        [
          switchOn(item(), [
            [lit(text), block(n('FallthroughStatement'))],
            [null, block(ret())],
          ]),
        ],
        false
      ))
    it(`${mode}: map contains no true entry`, () =>
      prove([decl('allowed', list([[lit(text), lit(false)]])), accept(member(ident('allowed'), item(), true))], false))
    it(`${mode}: map boolean comparison`, () =>
      prove(
        [
          decl('allowed', list([[lit(text), lit(true)]])),
          accept(eq(member(ident('allowed'), item(), true), lit(true))),
        ],
        true
      ))
    it(`${mode}: map mutated before guard`, () =>
      prove(
        [
          decl('allowed', list([[lit(text), lit(true)]])),
          assign(member(ident('allowed'), ident('other'), true), lit(true)),
          accept(member(ident('allowed'), item(), true)),
        ],
        false
      ))
    it(`${mode}: map mutated after guard`, () =>
      prove(
        [
          decl('allowed', list([[lit(text), lit(true)]])),
          accept(member(ident('allowed'), item(), true)),
          assign(member(ident('allowed'), ident('other'), true), lit(true)),
        ],
        false
      ))
    it(`${mode}: invalid constant key`, () =>
      prove(
        [
          decl('allowed', list([[lit(mode === 'host' ? '*.example' : '..'), lit(true)]])),
          accept(member(ident('allowed'), item(), true)),
        ],
        false
      ))
  }
})

describe('Go literal-IP filtering', () => {
  it('rejects nil and all four non-public IP classes', () =>
    assert.strictEqual(checkGuard([...ipSetup(), ipGuard()]), true))
  for (const omitted of ipMethods)
    it(`missing ${omitted} keeps the finding`, () =>
      assert.strictEqual(checkGuard([...ipSetup(), ipGuard(ipMethods.filter((method) => method !== omitted))]), false))
  it('nil IP must be rejected', () => assert.strictEqual(checkGuard([...ipSetup(), ipGuard(ipMethods, false)]), false))
  it('unrelated checked IP does not validate URL', () =>
    assert.strictEqual(checkGuard([parse(), decl('ip', call('net.ParseIP', ident('other'))), ipGuard()]), false))
  it('late IP check keeps the finding', () =>
    assert.strictEqual(checkGuard(ipSetup(), ident('raw'), 'ssrf', [ipGuard()]), false))
  it('IP reassignment invalidates proof', () =>
    assert.strictEqual(checkGuard([...ipSetup(), ipGuard(), assign('ip', call('net.ParseIP', ident('other')))]), false))
  it('DNS lookup is not a literal-IP proof', () =>
    assert.strictEqual(checkGuard([parse(), decl('ip', call('net.LookupIP', host())), ipGuard()]), false))
})

describe('Go fixed-origin escaped destinations', () => {
  const cases: Array<[string, () => Node, boolean]> = [
    [
      'path component',
      () => bin('+', lit('https://allowed.example/files/'), call('url.PathEscape', ident('raw'))),
      true,
    ],
    [
      'query component',
      () => bin('+', lit('https://allowed.example/?q='), call('url.QueryEscape', ident('raw'))),
      true,
    ],
    ['HTTP path component', () => bin('+', lit('http://allowed.example/'), call('url.PathEscape', ident('raw'))), true],
    ['escaped authority', () => bin('+', lit('https://'), call('url.PathEscape', ident('raw'))), false],
    [
      'missing path separator',
      () => bin('+', lit('https://allowed.example'), call('url.PathEscape', ident('raw'))),
      false,
    ],
    ['raw path suffix', () => bin('+', lit('https://allowed.example/'), ident('raw')), false],
    ['raw query suffix', () => bin('+', lit('https://allowed.example/?q='), ident('raw')), false],
    ['escaped whole URL', () => call('url.QueryEscape', ident('raw')), false],
    [
      'query escaping in path',
      () => bin('+', lit('https://allowed.example/'), call('url.QueryEscape', ident('raw'))),
      false,
    ],
    [
      'path escaping in query',
      () => bin('+', lit('https://allowed.example/?q='), call('url.PathEscape', ident('raw'))),
      false,
    ],
    [
      'fragment placement',
      () => bin('+', lit('https://allowed.example/#'), call('url.PathEscape', ident('raw'))),
      false,
    ],
    ['dynamic origin', () => bin('+', ident('origin'), call('url.PathEscape', ident('raw'))), false],
    ['non-HTTP origin', () => bin('+', lit('file:///etc/'), call('url.PathEscape', ident('raw'))), false],
    [
      'multiple escaped components',
      () =>
        bin(
          '+',
          bin('+', bin('+', lit('https://allowed.example/'), call('url.PathEscape', ident('raw'))), lit('?q=')),
          call('url.QueryEscape', ident('other'))
        ),
      true,
    ],
    [
      'one raw component',
      () => bin('+', bin('+', lit('https://allowed.example/'), call('url.PathEscape', ident('raw'))), ident('other')),
      false,
    ],
  ]
  for (const [label, argument, expected] of cases)
    it(label, () => assert.strictEqual(checkGuard([], argument()), expected))
  it('escaped binding reassigned to raw', () =>
    assert.strictEqual(
      checkGuard(
        [
          decl('target', bin('+', lit('https://allowed.example/'), call('url.PathEscape', ident('raw')))),
          assign('target', ident('other')),
        ],
        ident('target')
      ),
      false
    ))
})

describe('Go path confinement and filename guards', () => {
  const cases: Array<[string, () => boolean, boolean]> = [
    ['Clean with separator boundary', () => checkGuard([...pathSetup(), pathBoundary()], ident('clean'), 'path'), true],
    [
      'sibling-prefix comparison',
      () =>
        checkGuard(
          [...pathSetup(), accept(call('strings.HasPrefix', ident('clean'), ident('base')))],
          ident('clean'),
          'path'
        ),
      false,
    ],
    [
      'Join alone',
      () => checkGuard([decl('base', lit('/srv/files'))], call('filepath.Join', ident('base'), ident('raw')), 'path'),
      false,
    ],
    ['Clean alone', () => checkGuard(pathSetup(), ident('clean'), 'path'), false],
    [
      'ReplaceAll dots',
      () => checkGuard([], call('strings.ReplaceAll', ident('raw'), lit('..'), lit('')), 'path'),
      false,
    ],
    ['wrong target checked', () => checkGuard([...pathSetup(), pathBoundary()], ident('raw'), 'path'), false],
    ['late boundary check', () => checkGuard(pathSetup(), ident('clean'), 'path', [pathBoundary()]), false],
    [
      'non-terminating boundary check',
      () =>
        checkGuard(
          [
            ...pathSetup(),
            reject(
              not(call('strings.HasPrefix', ident('clean'), bin('+', ident('base'), lit('/')))),
              call('log.Print', lit('no'))
            ),
          ],
          ident('clean'),
          'path'
        ),
      false,
    ],
    [
      'clean target reassigned',
      () => checkGuard([...pathSetup(), pathBoundary(), assign('clean', ident('other'))], ident('clean'), 'path'),
      false,
    ],
    [
      'literal boundary',
      () =>
        checkGuard(
          [...pathSetup(), accept(call('strings.HasPrefix', ident('clean'), lit('/srv/files/')))],
          ident('clean'),
          'path'
        ),
      true,
    ],
    [
      'unnormalized target',
      () => checkGuard([accept(call('strings.HasPrefix', ident('raw'), lit('/srv/files/')))], ident('raw'), 'path'),
      false,
    ],
    [
      'Abs with checked error',
      () =>
        checkGuard(
          [
            decl('base', lit('/srv/files')),
            tupleDecl(['clean', 'absErr'], call('filepath.Abs', ident('raw'))),
            reject(bin('!=', ident('absErr'), ident('nil'))),
            pathBoundary(),
          ],
          ident('clean'),
          'path'
        ),
      true,
    ],
    [
      'Abs without checked error',
      () =>
        checkGuard(
          [
            decl('base', lit('/srv/files')),
            tupleDecl(['clean', 'absErr'], call('filepath.Abs', ident('raw'))),
            pathBoundary(),
          ],
          ident('clean'),
          'path'
        ),
      false,
    ],
    ['Rel with both checks', () => checkGuard([...relSetup(), relGuard()], ident('clean'), 'path'), true],
    [
      'Rel missing IsAbs check',
      () =>
        checkGuard(
          [...relSetup(), accept(not(call('strings.HasPrefix', ident('rel'), lit('..'))))],
          ident('clean'),
          'path'
        ),
      false,
    ],
    [
      'Rel missing parent check',
      () => checkGuard([...relSetup(), accept(not(call('filepath.IsAbs', ident('rel'))))], ident('clean'), 'path'),
      false,
    ],
    [
      'Rel OR instead of AND',
      () =>
        checkGuard(
          [
            ...relSetup(),
            accept(
              or(not(call('strings.HasPrefix', ident('rel'), lit('..'))), not(call('filepath.IsAbs', ident('rel'))))
            ),
          ],
          ident('clean'),
          'path'
        ),
      false,
    ],
    [
      'Rel error not rejected',
      () =>
        checkGuard(
          [...pathSetup(), tupleDecl(['rel', 'err'], call('filepath.Rel', ident('base'), ident('clean'))), relGuard()],
          ident('clean'),
          'path'
        ),
      false,
    ],
    ['Rel checked for another target', () => checkGuard([...relSetup(), relGuard()], ident('other'), 'path'), false],
    [
      'Rel result reassigned',
      () => checkGuard([...relSetup(), assign('rel', ident('other')), relGuard()], ident('clean'), 'path'),
      false,
    ],
    [
      'Rel error overwritten',
      () =>
        checkGuard(
          [
            ...pathSetup(),
            tupleDecl(['rel', 'relErr'], call('filepath.Rel', ident('base'), ident('clean'))),
            assign('relErr', ident('nil')),
            reject(bin('!=', ident('relErr'), ident('nil'))),
            relGuard(),
          ],
          ident('clean'),
          'path'
        ),
      false,
    ],
    ['Base with strict regex', () => checkGuard([...filenameSetup(), regexGuard()], filename(), 'path'), true],
    ['Base alone', () => checkGuard(filenameSetup(), filename(), 'path'), false],
    ['regex without Base', () => checkGuard([decl('name', ident('raw')), regexGuard()], ident('name'), 'path'), false],
    [
      'Base reassigned after regex',
      () => checkGuard([...filenameSetup(), regexGuard(), assign('name', ident('other'))], filename(), 'path'),
      false,
    ],
    [
      'match-result tuple',
      () =>
        checkGuard(
          [
            ...filenameSetup(),
            tupleDecl(['matched', 'matchErr'], call('regexp.MatchString', lit('^[a-z]+$'), ident('name'))),
            accept(ident('matched')),
          ],
          filename(),
          'path'
        ),
      true,
    ],
    [
      'Base exact filename',
      () => checkGuard([...filenameSetup(), accept(eq(ident('name'), lit('report.txt')))], filename(), 'path'),
      true,
    ],
    [
      'Base dot-dot equality',
      () => checkGuard([...filenameSetup(), accept(eq(ident('name'), lit('..')))], filename(), 'path'),
      false,
    ],
  ]
  for (const [label, run, expected] of cases) it(label, () => assert.strictEqual(run(), expected))
  for (const base of ['/srv/data', 'C:\\srv\\data']) {
    it(`separator boundary for ${base}`, () =>
      assert.strictEqual(
        checkGuard(
          [decl('base', lit(base)), decl('clean', call('filepath.Clean', ident('raw'))), pathBoundary()],
          ident('clean'),
          'path'
        ),
        true
      ))
    it(`sibling boundary for ${base}`, () =>
      assert.strictEqual(
        checkGuard(
          [
            decl('base', lit(base)),
            decl('clean', call('filepath.Clean', ident('raw'))),
            accept(call('strings.HasPrefix', ident('clean'), ident('base'))),
          ],
          ident('clean'),
          'path'
        ),
        false
      ))
  }
  for (const [pattern, expected] of [
    ['^[A-Za-z0-9_-]+$', true],
    ['^[a-z]+\\.txt$', true],
    ['^[A-Za-z0-9][A-Za-z0-9_.-]*$', true],
    ['[a-z]+', false],
    ['^.*$', false],
    ['^[./]+$', false],
    ['^[A-Za-z0-9_.-]+$', false],
    ['^[a-z]+$|.*', false],
    ['^[^/]+$', false],
    ['^[.-_]+$', false],
    ['^[a-z/]+$', false],
    ['^(?i)[a-z]+$', false],
  ] as Array<[string, boolean]>) {
    it(`filename regex ${pattern}`, () => assert.strictEqual(isStrictFilenameRegex(pattern), expected))
    it(`Base regex guard ${pattern}`, () =>
      assert.strictEqual(checkGuard([...filenameSetup(), regexGuard(pattern)], filename(), 'path'), expected))
  }
})

interface SinkSpec {
  fsig: string
  calleeType: string
  args: string[]
  attribute: string
}
const sinks: SinkSpec[] = Checker.DEFAULT_SINKS
function sinkFor(rule: SinkSpec, argument: Node): Node {
  const index = Number(rule.args[0])
  const arity = /WithContext|OpenFile|WriteFile|Post$/.test(rule.fsig)
    ? rule.fsig.endsWith('WithContext')
      ? 4
      : 3
    : /NewRequest$/.test(rule.fsig)
      ? 3
      : /PostForm$/.test(rule.fsig)
        ? 2
        : 1
  const args = Array.from({ length: arity }, () => lit('constant'))
  args[index] = argument
  return call(rule.calleeType ? `client.${rule.fsig}` : rule.fsig, ...args)
}
function fclosFor(rule: SinkSpec): any {
  return rule.calleeType
    ? {
        vtype: 'fclos',
        property: ident(rule.fsig),
        rtype: { definiteType: n('PointerType', { element: member(ident('http'), 'Client') }) },
      }
    : { vtype: 'fclos' }
}
function primitive(name = 'input'): any {
  return new PrimitiveValue('', name, name, 'string')
}
function trigger(rule: SinkSpec, mode: string): { checker: any; findings: any[]; sink: Node; root: Node } {
  const checker = new Checker(new ResultManager())
  const kind = rule.attribute === 'CWE-22' ? 'path' : 'ssrf'
  let before: Node[] = []
  let after: Node[] = []
  let arg = ident('raw')
  if (kind === 'ssrf') {
    if (['safe', 'late', 'nonterminating', 'reassigned', 'weak'].includes(mode)) before.push(parse())
    if (mode === 'weak') before.push(accept(call('strings.HasPrefix', ident('raw'), lit('https://allowed.example'))))
    else if (mode === 'nonterminating')
      before.push(schemeGuard(), reject(not(allowedHost()), call('log.Print', lit('no'))))
    else if (mode === 'late') after.push(schemeGuard(), hostGuard())
    else if (['safe', 'reassigned'].includes(mode)) before.push(schemeGuard(), hostGuard())
    if (mode === 'reassigned') before.push(assign('raw', ident('other')))
    if (rule.fsig === 'Do') {
      before.push(decl('request', call('http.NewRequest', lit('GET'), ident('raw'), ident('nil'))))
      arg = ident('request')
    }
  } else {
    before = pathSetup()
    arg = ident('clean')
    if (['safe', 'reassigned'].includes(mode)) before.push(pathBoundary())
    if (mode === 'late') after.push(pathBoundary())
    if (mode === 'weak') before.push(accept(call('strings.HasPrefix', ident('clean'), ident('base'))))
    if (mode === 'nonterminating')
      before.push(
        reject(not(call('strings.HasPrefix', ident('clean'), lit('/srv/files/'))), call('log.Print', lit('no')))
      )
    if (mode === 'reassigned') before.push(assign('clean', ident('other')))
  }
  const sink = sinkFor(rule, arg)
  const root = fn(...before, sink, ...after)
  const args = sink.arguments.map((_: Node, index: number) => ({
    index,
    value: primitive(`arg${index}`),
    kind: 'positional',
  }))
  const taintedIndex = mode === 'non-destination' ? (Number(rule.args[0]) + 1) % args.length : Number(rule.args[0])
  if (mode !== 'clean')
    Source.markTaintSource(args[taintedIndex].value, { path: call('r.FormValue', lit('input')), kind: 'GO_INPUT' })
  checker.triggerAtFunctionCallBefore(
    null,
    null,
    sink,
    { callstack: [{ vtype: 'fclos', ast: { node: root } }] },
    { fclos: fclosFor(rule), callInfo: { callArgs: { args } } }
  )
  return { checker, findings: checker.resultManager.getFindings().taintflow || [], sink, root }
}

describe('Actual checker triggers across every built-in destination', () => {
  for (const rule of sinks) {
    const label = `${rule.calleeType || 'package'} ${rule.fsig}`
    for (const mode of ['raw', 'safe', 'late', 'nonterminating', 'reassigned', 'weak', 'clean']) {
      it(`${label}: ${mode}`, () => {
        const { findings } = trigger(rule, mode)
        assert.strictEqual(findings.length, ['safe', 'clean'].includes(mode) ? 0 : 1)
        if (findings.length) {
          assert.strictEqual(findings[0].type, CHECKER_ID)
          assert.deepStrictEqual(findings[0].sinkInfo.sinkAttribute, [rule.attribute])
          assert.strictEqual(findings[0].trace[0].tag, 'SOURCE: ')
          assert.strictEqual(findings[0].trace.at(-1).tag, 'SINK: ')
        }
      })
    }
    if (/Post|NewRequest|OpenFile|WriteFile/.test(rule.fsig))
      it(`${label}: tainted non-destination argument`, () =>
        assert.strictEqual(trigger(rule, 'non-destination').findings.length, 0))
    it(`${label}: SARIF 2.1.0 real finding`, () => {
      const { findings } = trigger(rule, 'raw')
      const sarif = new TaintOutput().getTaintFlowAsSarif(findings, [])
      assert.strictEqual(sarif.version, '2.1.0')
      const result = sarif.runs[0].results[0]
      assert.deepStrictEqual(result.sinkInfo.sinkAttribute, [rule.attribute])
      assert.ok(result.locations[0].physicalLocation.region.startLine > 0)
      assert.ok(result.codeFlows[0].threadFlows[0].locations.length >= 2)
      assert.ok(result.message.text.includes('Go SSRF'))
    })
  }
})

describe('Opt-in loading, aliases, sources, and propagation', () => {
  for (const packageName of ['url', 'strings']) {
    it(`shadowed ${packageName} parameter cannot establish a guard`, () => {
      const sink = call('http.Get', ident('raw'))
      const root = fn(parse(), schemeGuard(), hostGuard(), sink)
      root.parameters = [n('VariableDeclaration', { id: ident(packageName) })]
      // The strings case uses a filename-style prefix predicate as its guard.
      if (packageName === 'strings') {
        root.body = block(...pathSetup(), pathBoundary(), sink)
        sink.arguments = [ident('clean')]
        attach(root)
      }
      assert.strictEqual(isGoSinkGuarded(sink, 0, packageName === 'url' ? 'ssrf' : 'path', root), false)
    })
  }
  it('unknown statement forms cannot preserve a stale proof', () => {
    assert.strictEqual(
      checkGuard([
        parse(),
        schemeGuard(),
        hostGuard(),
        n('UnmodeledControlFlow', { body: block(assign('raw', ident('other'))) }),
      ]),
      false
    )
  })
  it('mutated compiled regex cannot establish a filename whitelist', () => {
    assert.strictEqual(
      checkGuard(
        [
          ...filenameSetup(),
          decl('rx', call('regexp.MustCompile', lit('^[a-z]+$'))),
          call('rx.UnmarshalText', ident('other')),
          accept(call('rx.MatchString', ident('name'))),
        ],
        filename(),
        'path'
      ),
      false
    )
  })
  it('supports normalized multi-return indexing from the Go parser', () => {
    assert.strictEqual(
      checkGuard([
        decl('tmp', call('url.Parse', ident('raw'))),
        decl('u', member(ident('tmp'), lit(0), true)),
        schemeGuard(),
        hostGuard(),
      ]),
      true
    )
  })
  it('source r.URL field is tagged using its receiver type', () => {
    const checker = new Checker(new ResultManager())
    const input = primitive()
    checker.triggerAtMemberAccess(
      null,
      { rtype: { type: 'Identifier', name: '*http.Request' } },
      member(ident('r'), 'URL'),
      null,
      { res: input }
    )
    assert.ok(input.taint.getTrace('GO_INPUT'))
  })
  it('repeated source initialization is idempotent', () => {
    const checker = new Checker(new ResultManager())
    const input = primitive()
    const source = call('r.FormValue', lit('input'))
    const info = {
      fclos: { rtype: { definiteType: { type: 'Identifier', name: '*http.Request' } }, property: ident('FormValue') },
      ret: input,
    }
    checker.triggerAtFunctionCallAfter(null, null, source, null, info)
    const count = checker.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource.length
    checker.triggerAtFunctionCallAfter(null, null, source, null, info)
    assert.strictEqual(checker.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource.length, count)
  })
  it('uses supplied checker-specific sink configuration', () => {
    Config.ruleConfigFile = 'resource/example-rule-config/rule_config_go_ssrf_path_guard.json'
    const checker = new Checker(new ResultManager())
    assert.deepStrictEqual(checker.checkerRuleConfigContent.sinks.FuncCallTaintSink, sinks)
  })
  it('registers immediately after taint_flow_gin_input', () => {
    const config = JSON.parse(fs.readFileSync('resource/checker/checker-config.json', 'utf8'))
    const index = config.findIndex((entry: any) => entry.checkerId === 'taint_flow_gin_input')
    assert.strictEqual(config[index + 1].checkerId, CHECKER_ID)
    assert.strictEqual(config.filter((entry: any) => entry.checkerId === CHECKER_ID).length, 1)
  })
  it('does not join any checker pack', () =>
    assert.ok(!fs.readFileSync('resource/checker/checker-pack-config.json', 'utf8').includes(CHECKER_ID)))
  it('example config and built-in fallback have identical sinks', () => {
    const rules = JSON.parse(
      fs.readFileSync('resource/example-rule-config/rule_config_go_ssrf_path_guard.json', 'utf8')
    )
    assert.deepStrictEqual(rules[0].sinks.FuncCallTaintSink, sinks)
  })
  it('loads directly through CheckerManager checkerIds', () => {
    const manager = new CheckerManager({}, [CHECKER_ID], [], null, Rules, new ResultManager())
    assert.ok(manager.registered_checkers[CHECKER_ID])
    assert.ok(manager.checkpoints.check_at_function_call_before.length > 0)
  })
  it('resolves import aliases from a compile unit', () => {
    const sink = call('web.Get', ident('raw'))
    const root = fn(sink)
    attach(n('CompileUnit', { body: [n('ImportExpression', { from: lit('net/http'), local: ident('web') }), root] }))
    assert.strictEqual(goPackageAliases(sink).get('web'), 'net/http')
    assert.strictEqual(goQualifiedCall(sink), 'net/http.Get')
    const checker = new Checker(new ResultManager())
    const input = primitive()
    Source.markTaintSource(input, { path: ident('raw'), kind: 'GO_INPUT' })
    checker.triggerAtFunctionCallBefore(
      null,
      null,
      sink,
      { callstack: [{ ast: { node: root } }] },
      { fclos: { vtype: 'fclos' }, callInfo: { callArgs: { args: [{ index: 0, kind: 'positional', value: input }] } } }
    )
    assert.strictEqual(checker.resultManager.getFindings().taintflow.length, 1)
  })
  it('resolves aliases in guard functions', () => {
    const sink = call('http.Get', ident('raw'))
    const root = fn(tupleDecl(['u', 'err'], call('urls.Parse', ident('raw'))), schemeGuard(), hostGuard(), sink)
    attach(n('CompileUnit', { body: [n('ImportExpression', { from: lit('net/url'), local: ident('urls') }), root] }))
    assert.strictEqual(isGoSinkGuarded(sink, 0, 'ssrf'), true)
  })
  it('missing function context cannot invent a guard', () =>
    assert.strictEqual(isGoSinkGuarded(call('http.Get', ident('raw')), 0, 'ssrf'), false))
  it('missing AST argument cannot invent a guard', () =>
    assert.strictEqual(isGoSinkGuarded(call('http.Get'), 0, 'ssrf'), false))
  it('branch budget exhaustion retains finding', () => {
    assert.strictEqual(
      checkGuard([
        parse(),
        schemeGuard(),
        hostGuard(),
        ...Array.from({ length: 7 }, () =>
          n('IfStatement', { test: ident('flag'), consequent: block(), alternative: block() })
        ),
      ]),
      false
    )
  })
  for (const [type, method] of [
    ['*http.Request', 'FormValue'],
    ['*http.Request', 'PostFormValue'],
    ['url.Values', 'Get'],
    ['*gin.Context', 'Query'],
    ['*gin.Context', 'PostForm'],
    ['*gin.Context', 'Param'],
  ]) {
    it(`built-in source ${type}.${method}`, () => {
      const checker = new Checker(new ResultManager())
      const input = primitive()
      checker.triggerAtFunctionCallAfter(null, null, call(`r.${method}`, lit('input')), null, {
        fclos: { rtype: { definiteType: { type: 'Identifier', name: type } }, property: ident(method) },
        ret: input,
      })
      assert.ok(input.taint.getTrace('GO_INPUT'))
    })
  }
  it('built-in os.Args source', () => {
    const checker = new Checker(new ResultManager())
    const input = primitive()
    checker.triggerAtMemberAccess(null, null, member(ident('os'), 'Args'), null, { res: input })
    assert.ok(input.taint.getTrace('GO_INPUT'))
  })
  it('ONLY_CUSTOM does not inject implicit sources', () => {
    Config.entryPointMode = 'ONLY_CUSTOM'
    const checker = new Checker(new ResultManager())
    const input = primitive()
    checker.triggerAtFunctionCallAfter(null, null, call('r.FormValue', lit('input')), null, {
      fclos: { rtype: { definiteType: { type: 'Identifier', name: '*http.Request' } }, property: ident('FormValue') },
      ret: input,
    })
    assert.strictEqual(input.taint.getTrace('GO_INPUT'), null)
  })
  for (const transform of [
    'url.Parse',
    'url.PathEscape',
    'url.QueryEscape',
    'filepath.Clean',
    'filepath.Abs',
    'filepath.Join',
    'filepath.Base',
    'strings.ReplaceAll',
    'http.NewRequest',
    'http.NewRequestWithContext',
  ]) {
    it(`preserves source trace through ${transform}`, () => {
      const checker = new Checker(new ResultManager())
      const index = transform.endsWith('WithContext') ? 2 : transform.endsWith('NewRequest') ? 1 : 0
      const input = primitive()
      const output = primitive('result')
      Source.markTaintSource(input, { path: ident('raw'), kind: 'GO_INPUT' })
      const args = Array.from({ length: index + 1 }, (_, position) => ({
        index: position,
        kind: 'positional',
        value: position === index ? input : primitive('constant'),
      }))
      checker.triggerAtFunctionCallAfter(null, null, call(transform, ...args.map(() => ident('arg'))), null, {
        fclos: {},
        ret: output,
        callInfo: { callArgs: { args } },
      })
      assert.deepStrictEqual(output.taint.getTrace('GO_INPUT'), input.taint.getTrace('GO_INPUT'))
    })
  }
  it('Client.Do ignores taint confined to a modeled request Body', () => {
    const checker = new Checker(new ResultManager())
    const body = primitive('body')
    Source.markTaintSource(body, { path: ident('raw'), kind: 'GO_INPUT' })
    const request = new ObjectValue({
      sid: 'request',
      qid: 'request',
      field: { URL: primitive('constant URL'), Body: body },
    })
    const rule = sinks.find((entry) => entry.fsig === 'Do')!
    const sink = sinkFor(rule, ident('request'))
    const root = fn(sink)
    checker.triggerAtFunctionCallBefore(
      null,
      null,
      sink,
      { callstack: [{ ast: { node: root } }] },
      { fclos: fclosFor(rule), callInfo: { callArgs: { args: [{ index: 0, kind: 'positional', value: request }] } } }
    )
    assert.strictEqual((checker.resultManager.getFindings().taintflow || []).length, 0)
  })
  it('writes SARIF to the ignored validation-artifact directory', () => {
    const { checker } = trigger(sinks[0], 'raw')
    const directory = path.resolve('logs/pr40-validation-artifacts')
    fs.mkdirSync(directory, { recursive: true })
    Config.reportDir = directory
    new TaintOutput().outputFindings(checker.resultManager, 'checker-output.sarif', Config, null)
    const sarif = JSON.parse(fs.readFileSync(path.join(directory, 'checker-output.sarif'), 'utf8'))
    assert.strictEqual(sarif.version, '2.1.0')
    assert.strictEqual(sarif.runs[0].results.length, 1)
  })
})
