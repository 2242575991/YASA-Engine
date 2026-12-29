import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { after, before, describe, it } from 'mocha'

const PythonAnalyzer = require('../../src/engine/analyzer/python/common/python-analyzer')
const BaseAnalyzer = require('../../src/engine/analyzer/common/analyzer')
const ScopeClass = require('../../src/engine/analyzer/common/scope')
const registry = require('../../src/util/global-registry')
const {
  ValueUtil: { Scoped, PrimitiveValue, UndefinedValue, UnionValue },
} = require('../../src/engine/util/value-util')

type Action = (scope: any) => void
let serial = 0

function newScope(parent: any = null, vtype = 'scope', ast?: any): any {
  return new Scoped('<pr79>', { sid: `s${serial++}`, parent, vtype, decls: {}, ast })
}

function value(text: string): any {
  return new PrimitiveValue('<pr79>', `v${serial++}`, text, 'string')
}

function assign(name: string, binding: any): Action {
  return (scope) => {
    ScopeClass.getDefScope(scope, { type: 'Identifier', name }).value[name] = binding
  }
}

function leaves(binding: any): any[] {
  return binding?.vtype === 'union' ? binding.value.flatMap(leaves) : binding ? [binding] : []
}

function handler(body: Action, parameter: any = []): any {
  return { type: 'CatchClause', parameter, body }
}

function runTry(scope: any, body: Action, handlers: any[] = [], extra: any = {}): any {
  // Keep the real method and scope resolver; actions isolate its branch semantics
  // from parsing. The Linux suite below exercises the complete CLI and parser.
  const analyzer = Object.create(PythonAnalyzer.prototype)
  analyzer.processInstruction = (current: any, instruction: any) => {
    if (typeof instruction === 'function') return instruction(current)
    if (Array.isArray(instruction)) {
      for (const item of instruction) analyzer.processInstruction(current, item)
    } else if (instruction?.type === 'VariableDeclaration') {
      analyzer.processVariableDeclaration(current, instruction, state)
    }
    return new UndefinedValue()
  }
  const state = { pcond: [], callstack: [], brs: '', binfo: {}, einfo: {} }
  return analyzer.processTryStatement(scope, { type: 'TryStatement', body, handlers, ...extra }, state)
}

describe('Python try/except lexical bindings and branch unions', () => {
  let previousSymbols: any
  let previousAST: any
  before(() => {
    previousSymbols = registry.getGlobalSymbolTable()
    previousAST = registry.getGlobalASTManager()
    Object.create(PythonAnalyzer.prototype).initValTreeStruct()
  })
  after(() => {
    registry.setGlobalSymbolTable(previousSymbols)
    registry.setGlobalASTManager(previousAST)
  })
  it('promotes a binding first assigned in a bare handler', () => {
    const scope = newScope()
    const tainted = value('request')
    runTry(scope, () => {}, [handler(assign('cmd', tainted))])
    assert.deepStrictEqual(leaves(scope.value.cmd), [tainted])
  })

  for (const index of [0, 1, 2]) {
    it(`retains handler ${index + 1} when later alternatives assign clean values`, () => {
      const scope = newScope()
      const initial = value('initial')
      const tainted = value('request')
      const alternatives = [value('a'), value('b'), value('c')]
      alternatives[index] = tainted
      scope.value.cmd = initial
      runTry(
        scope,
        () => {},
        alternatives.map((item) => handler(assign('cmd', item)))
      )
      assert.deepStrictEqual(new Set(leaves(scope.value.cmd)), new Set([initial, ...alternatives]))
    })
  }

  it('does not expose a preceding handler assignment to the next handler', () => {
    const scope = newScope()
    const initial = value('safe')
    scope.value.cmd = initial
    let observed: any
    runTry(scope, () => {}, [
      handler(assign('cmd', value('request'))),
      handler((current) => {
        observed = ScopeClass.getDefScope(current, { type: 'Identifier', name: 'cmd' }).value.cmd
      }),
    ])
    assert.strictEqual(observed, initial)
  })

  it('does not expose a preceding handler new binding to the next handler', () => {
    const scope = newScope()
    let observed: any
    runTry(scope, () => {}, [
      handler(assign('fresh', value('request'))),
      handler((current) => {
        observed = ScopeClass.getDefScope(current, { type: 'Identifier', name: 'fresh' }).value.fresh
      }),
    ])
    assert.strictEqual(observed, undefined)
    assert.ok(scope.value.fresh)
  })

  for (const depth of [1, 3]) {
    it(`merges assignments to an ancestor ${depth} scope(s) above the try`, () => {
      const owner = newScope(null, 'fclos')
      const tainted = value('request')
      const clean = value('safe')
      owner.value.cmd = tainted
      let scope = owner
      for (let i = 0; i < depth; i++) scope = newScope(scope)
      runTry(scope, () => {}, [handler(assign('cmd', clean))])
      assert.deepStrictEqual(new Set(leaves(owner.value.cmd)), new Set([tainted, clean]))
      assert.strictEqual(scope.value.cmd, undefined)
    })
  }

  it('retains a tainted try assignment in an ancestor', () => {
    const owner = newScope(null, 'fclos')
    owner.value.cmd = value('before')
    const scope = newScope(owner)
    const tainted = value('request')
    const clean = value('fallback')
    runTry(scope, assign('cmd', tainted), [handler(assign('cmd', clean))])
    assert.deepStrictEqual(new Set(leaves(owner.value.cmd)), new Set([tainted, clean]))
  })

  for (const form of ['array', 'single', 'identifier', 'literal']) {
    it(`keeps a ${form} exception target local and promotes its other bindings`, () => {
      const scope = newScope()
      const outer = value('outer error')
      const tainted = value('request')
      scope.value.err = outer
      const id = form === 'literal' ? { type: 'Literal', value: 'err' } : { type: 'Identifier', name: 'err' }
      const declaration = { type: 'VariableDeclaration', id, init: null, varType: { type: 'Noop' } }
      const parameter = form === 'array' || form === 'literal' ? [declaration] : form === 'single' ? declaration : id
      runTry(scope, () => {}, [
        handler((current) => {
          assign('err', value('caught error'))(current)
          assign('cmd', tainted)(current)
        }, parameter),
      ])
      assert.strictEqual(scope.value.err, outer)
      assert.deepStrictEqual(leaves(scope.value.cmd), [tainted])
    })
  }

  it('does not promote a previously unbound exception target', () => {
    const scope = newScope()
    runTry(scope, () => {}, [handler(assign('err', value('error')), { type: 'Identifier', name: 'err' })])
    assert.strictEqual(scope.value.err, undefined)
  })

  it('ignores the unnamed exception placeholder emitted by uast4py', () => {
    const scope = newScope()
    const parameter = [{ type: 'VariableDeclaration', id: { type: 'Literal', value: null } }]
    runTry(scope, () => {}, [handler(assign('cmd', value('safe')), parameter)])
    assert.deepStrictEqual(Object.keys(scope.value), ['cmd'])
  })

  it('does not retain a catch scope between repeated executions', () => {
    const scope = newScope()
    const parameter = [
      { type: 'VariableDeclaration', id: { type: 'Identifier', name: 'err' }, varType: { type: 'Noop' } },
    ]
    runTry(scope, () => {}, [handler(assign('err', value('request')), parameter)])
    let target: any
    runTry(scope, () => {}, [
      handler((current) => {
        target = current.value.err
      }, parameter),
    ])
    assert.ok(target?.uninit)
    assert.strictEqual(scope.value.err, undefined)
  })

  for (const parameter of [undefined, null, [], [null]]) {
    it(`accepts empty parameter ${JSON.stringify(parameter)}`, () => {
      const scope = newScope()
      const clause = { type: 'CatchClause', parameter, body: assign('cmd', value('safe')) }
      assert.doesNotThrow(() => runTry(scope, () => {}, [null, clause]))
      assert.ok(scope.value.cmd)
    })
  }

  it('deduplicates identical branch references without creating a union', () => {
    const scope = newScope()
    const original = value('request')
    scope.value.cmd = original
    runTry(scope, () => {}, [handler(assign('cmd', original)), handler(assign('cmd', original))])
    assert.strictEqual(scope.value.cmd, original)
  })

  it('flattens overlapping unions without duplicating their references', () => {
    const scope = newScope()
    const a = value('a')
    const b = value('b')
    const c = value('c')
    scope.value.cmd = new UnionValue([a, b], undefined, '<pr79>.first')
    runTry(scope, () => {}, [handler(assign('cmd', new UnionValue([b, c], undefined, '<pr79>.second')))])
    assert.strictEqual(scope.value.cmd.value.length, 3)
    assert.deepStrictEqual(new Set(leaves(scope.value.cmd)), new Set([a, b, c]))
  })

  it('preserves tuples when merging alternative values', () => {
    const scope = newScope()
    const tuple = new UnionValue([value('a'), value('b')], undefined, '<pr79>.tuple')
    tuple.isTuple = true
    const alternative = value('c')
    scope.value.cmd = tuple
    runTry(scope, () => {}, [handler(assign('cmd', alternative))])
    assert.deepStrictEqual(scope.value.cmd.value.slice(), [tuple, alternative])
  })

  it('keeps new bindings from nested handlers in the enclosing lexical scope', () => {
    const scope = newScope()
    const tainted = value('request')
    runTry(scope, () => {}, [
      handler((current) => {
        runTry(current, () => {}, [handler(assign('cmd', tainted))])
      }),
    ])
    assert.deepStrictEqual(leaves(scope.value.cmd), [tainted])
    assert.deepStrictEqual(Object.keys(scope.value), ['cmd'])
  })

  it('runs else only on the successful path before merging handlers', () => {
    const scope = newScope()
    const tainted = value('try request')
    const clean = value('else sanitized')
    const fallback = value('except request')
    let observed: any
    runTry(
      scope,
      assign('cmd', tainted),
      [
        handler((current) => {
          observed = ScopeClass.getDefScope(current, { type: 'Identifier', name: 'cmd' }).value.cmd
          assign('cmd', fallback)(current)
        }),
      ],
      { orelse: assign('cmd', clean) }
    )
    assert.strictEqual(observed, tainted)
    assert.deepStrictEqual(new Set(leaves(scope.value.cmd)), new Set([clean, fallback]))
  })

  it('executes else without handlers and finally after all branch unions', () => {
    const scope = newScope()
    const events: string[] = []
    runTry(
      scope,
      () => {
        events.push('try')
      },
      [],
      {
        orelse: () => {
          events.push('else')
        },
        finalizer: () => {
          events.push('finally')
        },
      }
    )
    assert.deepStrictEqual(events, ['try', 'else', 'finally'])
  })

  it('dispatches a real UAST else block through the interpreter before joining handlers', () => {
    const analyzer = new BaseAnalyzer(null, {})
    Object.setPrototypeOf(analyzer, PythonAnalyzer.prototype)
    const scope = newScope()
    const assignment = (text: string) => ({
      type: 'AssignmentExpression',
      operator: '=',
      left: { type: 'Identifier', name: 'cmd' },
      right: { type: 'Literal', value: text, literalType: 'string' },
    })
    const block = (body: any[]) => ({ type: 'ScopedStatement', body, parent: { type: 'TryStatement' } })
    analyzer.processTryStatement(
      scope,
      {
        type: 'TryStatement',
        body: block([assignment('try')]),
        handlers: [{ type: 'CatchClause', parameter: [], body: block([assignment('handler')]) }],
        orelse: block([assignment('else')]),
      },
      analyzer.initState(scope)
    )
    assert.deepStrictEqual(
      new Set(leaves(scope.value.cmd).map((binding) => binding.raw_value)),
      new Set(['else', 'handler'])
    )
  })

  it('allows finally to intentionally replace a tainted union', () => {
    const scope = newScope()
    const clean = value('finally safe')
    runTry(scope, assign('cmd', value('request')), [handler(assign('cmd', value('fallback')))], {
      finalizer: assign('cmd', clean),
    })
    assert.strictEqual(scope.value.cmd, clean)
  })

  for (const boundary of ['function', 'module']) {
    it(`stops snapshotting at the ${boundary} boundary`, () => {
      const outer = newScope()
      const original = value('outside')
      const replacement = value('explicit outer mutation')
      outer.value.external = original
      const owner =
        boundary === 'function' ? newScope(outer, 'fclos') : newScope(outer, 'scope', { type: 'CompileUnit' })
      runTry(newScope(owner), () => {}, [
        handler(() => {
          outer.value.external = replacement
        }),
      ])
      assert.strictEqual(outer.value.external, replacement)
    })
  }
})

const root = path.resolve(__dirname, '../..')
const uast4py = process.env.YASA_UAST4PY || path.join(root, 'deps/uast4py/uast4py')
const cliSuite = process.platform === 'linux' && fs.existsSync(uast4py) ? describe : describe.skip

const cases: Array<{ name: string; body: string; count: number }> = [
  {
    name: 'new_bare_handler',
    body: 'try:\n    port = int(taint_src)\nexcept:\n    cmd = taint_src\nos.system(cmd)',
    count: 1,
  },
  {
    name: 'first_of_two',
    body: 'cmd = "safe"\ntry:\n    port = int(taint_src)\nexcept KeyError:\n    cmd = taint_src\nexcept ValueError:\n    cmd = "safe"\nos.system(cmd)',
    count: 1,
  },
  {
    name: 'middle_of_three',
    body: 'cmd = "safe"\ntry:\n    port = int(taint_src)\nexcept KeyError:\n    cmd = "safe"\nexcept ValueError:\n    cmd = taint_src\nexcept TypeError:\n    cmd = "safe"\nos.system(cmd)',
    count: 1,
  },
  {
    name: 'new_named_handler',
    body: 'try:\n    port = int(taint_src)\nexcept ValueError as err:\n    cmd = taint_src\nos.system(cmd)',
    count: 1,
  },
  {
    name: 'ancestor_parameter',
    body: 'if taint_src:\n    try:\n        port = int("0")\n    except ValueError:\n        taint_src = "safe"\nos.system(taint_src)',
    count: 1,
  },
  {
    name: 'ancestor_for',
    body: 'cmd = taint_src\nfor item in [1]:\n    try:\n        port = int("0")\n    except ValueError:\n        cmd = "safe"\nos.system(cmd)',
    count: 1,
  },
  {
    name: 'ancestor_try_assignment',
    body: 'cmd = "safe"\nfor item in [1]:\n    try:\n        cmd = taint_src\n    except ValueError:\n        cmd = "safe"\nos.system(cmd)',
    count: 1,
  },
  {
    name: 'try_taint',
    body: 'try:\n    cmd = taint_src\nexcept ValueError:\n    cmd = "safe"\nos.system(cmd)',
    count: 1,
  },
  {
    name: 'mixed_sanitized_handler',
    body: 'cmd = "safe"\ntry:\n    port = int("0")\nexcept KeyError:\n    cmd = taint_src\nexcept ValueError:\n    cmd = shlex.quote(taint_src)\nos.system(cmd)',
    count: 1,
  },
  {
    name: 'finally_taint',
    body: 'try:\n    cmd = "safe"\nexcept ValueError:\n    cmd = "safe"\nfinally:\n    cmd = taint_src\nos.system(cmd)',
    count: 1,
  },
  {
    name: 'all_constants',
    body: 'try:\n    cmd = "try safe"\nexcept KeyError:\n    cmd = "first safe"\nexcept ValueError:\n    cmd = "second safe"\nos.system(cmd)',
    count: 0,
  },
  {
    name: 'all_sanitized',
    body: 'try:\n    cmd = shlex.quote(taint_src)\nexcept KeyError:\n    cmd = shlex.quote(taint_src)\nexcept ValueError:\n    cmd = shlex.quote(taint_src)\nos.system(cmd)',
    count: 0,
  },
  {
    name: 'finally_clean',
    body: 'try:\n    cmd = taint_src\nexcept ValueError:\n    cmd = taint_src\nfinally:\n    cmd = "safe"\nos.system(cmd)',
    count: 0,
  },
  {
    name: 'finally_sanitized',
    body: 'try:\n    cmd = taint_src\nexcept ValueError:\n    cmd = taint_src\nfinally:\n    cmd = shlex.quote(taint_src)\nos.system(cmd)',
    count: 0,
  },
  {
    name: 'target_shadow',
    body: 'err = "outer safe"\ntry:\n    port = int("0")\nexcept ValueError as err:\n    err = taint_src\nos.system(err)',
    count: 0,
  },
  {
    name: 'handler_isolation',
    body: 'cmd = "safe"\ntry:\n    port = int("0")\nexcept KeyError:\n    cmd = taint_src\nexcept ValueError:\n    os.system(cmd)',
    count: 0,
  },
  {
    name: 'try_callable',
    body: 'def forward(arg):\n    os.system(arg)\ntry:\n    sink = forward\nexcept ImportError:\n    sink = None\nsink(taint_src)',
    count: 1,
  },
]

cliSuite('Python try/except real uast4py CLI', function () {
  this.timeout(180000)
  let results: any[]
  const sources = new Map<string, string>()

  before(() => {
    const artifacts = path.join(root, 'logs/pr79-validation')
    fs.mkdirSync(artifacts, { recursive: true })
    const directory = fs.mkdtempSync(path.join(artifacts, 'cli-'))
    const fixtures = path.join(directory, 'fixtures')
    fs.mkdirSync(fixtures)
    for (const item of cases) {
      const source = `import os\nimport shlex\n\ndef run(taint_src):\n${item.body
        .split('\n')
        .map((line) => `    ${line}`)
        .join('\n')}\n`
      sources.set(item.name, source)
      fs.writeFileSync(path.join(fixtures, `${item.name}.py`), source)
    }
    const rules = path.join(directory, 'rules.json')
    fs.writeFileSync(
      rules,
      JSON.stringify([
        {
          checkerIds: ['taint_flow_test'],
          sources: { TaintSource: [{ path: 'taint_src' }] },
          sinks: { FuncCallTaintSink: [{ fsig: 'os.system', args: [0], sanitizerIds: ['pr79.shlex.quote'] }] },
          sanitizers: {
            FunctionCallSanitizer: [
              {
                id: 'pr79.shlex.quote',
                sanitizerType: 'FunctionCallSanitizer',
                sanitizerScenario: 'SANITIZER.FILTER_BY_FUNCTIONCALL',
                fsig: 'shlex.quote',
                argNum: 1,
                args: ['0'],
              },
            ],
          },
        },
      ])
    )
    const report = path.join(directory, 'report')
    const scan = spawnSync(
      process.execPath,
      [
        '--require',
        'tsx/cjs',
        path.join(root, 'src/main.ts'),
        fixtures,
        '--analyzer',
        'PythonAnalyzer',
        '--checkerIds',
        'taint_flow_test,sanitizer',
        '--ruleConfigFile',
        rules,
        '--uastSDKPath',
        uast4py,
        '--report',
        report,
        '--workerCount',
        '1',
      ],
      { cwd: root, encoding: 'utf8', timeout: 150000, maxBuffer: 16 * 1024 * 1024 }
    )
    fs.writeFileSync(path.join(directory, 'cli.stdout.log'), scan.stdout || '')
    fs.writeFileSync(path.join(directory, 'cli.stderr.log'), scan.stderr || '')
    assert.ifError(scan.error)
    assert.strictEqual(scan.status, 0, `CLI failed: ${scan.stderr}\n${scan.stdout}`)
    const sarifFile = fs
      .readdirSync(report, { recursive: true })
      .map(String)
      .find((file) => file.endsWith('.sarif'))
    assert.ok(sarifFile, `missing SARIF in ${report}`)
    const sarif = JSON.parse(fs.readFileSync(path.join(report, sarifFile), 'utf8'))
    assert.strictEqual(sarif.version, '2.1.0')
    results = sarif.runs.flatMap((run: any) => run.results || [])
    const counts = Object.fromEntries(
      cases.map((item) => [
        item.name,
        results.filter((result) =>
          result.locations.some((location: any) =>
            decodeURIComponent(location.physicalLocation.artifactLocation.uri).endsWith(`/${item.name}.py`)
          )
        ).length,
      ])
    )
    fs.writeFileSync(
      path.join(root, 'logs/pr79-validation/cli-counts.json'),
      JSON.stringify({ directory, counts, total: results.length }, null, 2)
    )
  })

  for (const item of cases) {
    it(`${item.name}: ${item.count} finding(s) at the exact sink with a source trace`, () => {
      const matches = results.filter((result) =>
        result.locations.some((location: any) =>
          decodeURIComponent(location.physicalLocation.artifactLocation.uri).endsWith(`/${item.name}.py`)
        )
      )
      assert.strictEqual(matches.length, item.count, item.name)
      for (const result of matches) {
        const lines = sources.get(item.name)!.split('\n')
        const expectedLine = lines.findIndex((line) => line.includes('os.system(')) + 1
        assert.strictEqual(result.locations[0].physicalLocation.region.startLine, expectedLine)
        const flow = result.codeFlows?.flatMap((code: any) =>
          code.threadFlows.flatMap((thread: any) => thread.locations)
        )
        assert.ok(flow?.length > 1, 'expected a source-to-sink trace')
        assert.ok(JSON.stringify(flow).includes('taint_src'), 'trace must include the source')
      }
    })
  }
})
