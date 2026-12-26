import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { afterEach, beforeEach, describe, it } from 'mocha'
import { commandCalleeName } from '../../src/checker/taint/js/js-cmd-injection-guards'

const Checker = require('../../src/checker/taint/js/js-cmd-injection-guard-checker')
const Config = require('../../src/config')
const Rules = require('../../src/checker/common/rules-basic-handler')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const SourceLine = require('../../src/engine/analyzer/common/source-line')
const EntryPoint = require('../../src/engine/analyzer/common/entrypoint/current-entrypoint')
const AstUtil = require('../../src/util/ast-util')
const Builder = require('../../src/engine/parser/javascript/js-ast-builder')
const { PrimitiveValue } = require('../../src/engine/analyzer/common/value/primitive')
const { markTaintSource } = require('../../src/checker/taint/common-kit/source-util')

const ID = 'taint_flow_js_cmd_injection_guard'
const PACK = 'taint-flow-js-cmd-injection-guard'
const SIGNATURES = [
  'child_process.exec',
  'child_process.execSync',
  'child_process.spawn',
  'child_process.spawnSync',
  'child_process.execFile',
  'child_process.execFileSync',
  'exec',
  'execSync',
  'spawn',
  'spawnSync',
  'execFile',
  'execFileSync',
  'execa',
  'execaCommand',
  'execaSync',
  'shelljs.exec',
]
let fixture = 0

function parse(code: string): any {
  const sourcefile = path.join(process.cwd(), 'report', `pr21-fixture-${++fixture}.ts`)
  SourceLine.storeCode(sourcefile, code)
  const root = Builder.parseSingleFile(code, { sourcefile })
  AstUtil.annotateAST(root, { sourcefile })
  return root
}

function nodes(root: any): any[] {
  const result: any[] = []
  const pending = [root]
  const visited = new Set()
  while (pending.length) {
    const node = pending.pop()
    if (!node || visited.has(node)) continue
    visited.add(node)
    if (typeof node.type === 'string') result.push(node)
    for (const [key, value] of Object.entries(node)) {
      if (['parent', 'loc', '_meta'].includes(key)) continue
      if (Array.isArray(value)) pending.push(...[...value].reverse())
      else if (value && typeof value === 'object') pending.push(value)
    }
  }
  return result
}

type Options = {
  prefix?: string
  callee?: string
  taintedIndexes?: number[]
  evidence?: string
  sid?: string
  checker?: any
  spread?: boolean
}

/** Real parser + real JS_INPUT tags + real trace/finding output; no process execution. */
function scan(body: string, options: Options = {}): { findings: any[]; checker: any; sink: any; values: any[] } {
  const root = parse(`${options.prefix ?? ''}\nfunction run(cmd: string, other: string) {\n${body}\n}`)
  const sink = nodes(root).find(
    (node) =>
      node.type === 'CallExpression' &&
      (options.callee
        ? commandCalleeName(node.callee) === options.callee
        : SIGNATURES.includes(commandCalleeName(node.callee)))
  )
  assert.ok(sink, 'fixture must contain a process execution call')
  const checker = options.checker ?? new Checker(new ResultManager())
  const source = {
    type: 'MemberAccess',
    computed: false,
    loc: { ...sink.loc, start: { line: 1, column: 1 }, end: { line: 1, column: 14 } },
    object: {
      type: 'MemberAccess',
      object: { type: 'Identifier', name: 'req' },
      property: { type: 'Identifier', name: 'query' },
    },
    property: { type: 'Identifier', name: 'cmd' },
  }
  const values = sink.arguments.map((argument: any, index: number) => {
    const value = new PrimitiveValue('', `argument${index}`, `input${index}`, 'string')
    if ((options.taintedIndexes ?? [0]).includes(index)) markTaintSource(value, { path: source, kind: 'JS_INPUT' })
    return value
  })
  const frame = { vtype: 'fclos', ast: { node: root.body.find((node: any) => node.type === 'FunctionDefinition') } }
  checker.triggerAtFunctionCallBefore(
    null,
    null,
    sink,
    { callstack: [frame] },
    {
      fclos: { vtype: 'fclos', qid: options.evidence ?? commandCalleeName(sink.callee), sid: options.sid },
      callInfo: {
        callArgs: {
          args: values.map((value: any, index: number) => ({
            index,
            value,
            node: sink.arguments[index],
            kind: options.spread ? 'spread' : 'positional',
          })),
        },
      },
    }
  )
  return { findings: checker.resultManager.getFindings().taintflow ?? [], checker, sink, values }
}

describe('JavaScript command injection guard checker', () => {
  let savedConfig: Record<string, unknown>
  let savedReady: boolean
  let savedAnalyzer: unknown
  let savedEntryPoint: unknown

  beforeEach(() => {
    savedConfig = { ...Config }
    savedReady = Rules.getPreprocessReady()
    savedAnalyzer = SourceLine.getGlobalAnalyzer()
    savedEntryPoint = EntryPoint.getCurrentEntryPoint()
    SourceLine.setGlobalAnalyzer(null)
    Object.assign(Config, {
      analyzer: 'JavaScriptAnalyzer',
      language: 'javascript',
      ruleConfigFile: '',
      entryPointMode: 'BOTH',
      taintTraceOutputStrategy: 'full',
      makeAllCG: false,
      saveContextEnvironment: false,
      miniSaveContextEnvironment: false,
    })
    Rules.setPreprocessReady(true)
  })

  afterEach(() => {
    Object.assign(Config, savedConfig)
    Rules.setPreprocessReady(savedReady)
    SourceLine.setGlobalAnalyzer(savedAnalyzer)
    EntryPoint.setCurrentEntryPoint(savedEntryPoint)
  })

  describe('opt-in registration and fallback', () => {
    const registry = JSON.parse(
      fs.readFileSync(path.join(__dirname, '../../resource/checker/checker-config.json'), 'utf8')
    )
    const packs = JSON.parse(
      fs.readFileSync(path.join(__dirname, '../../resource/checker/checker-pack-config.json'), 'utf8')
    )

    it('uses the exact checker anchor and a loadable path', () => {
      const index = registry.findIndex((checker: any) => checker.checkerId === ID)
      assert.strictEqual(registry[index - 1].checkerId, 'gorilla-mux-entrypoint-collect-checker')
      assert.ok(fs.existsSync(path.join(__dirname, '../../src', registry[index].checkerPath)))
    })

    it('uses the exact pack anchor and only explicitly enables this checker', () => {
      const index = packs.findIndex((pack: any) => pack.checkerPackId === PACK)
      assert.strictEqual(packs[index - 1].checkerPackId, 'taint-flow-javascript-inner')
      assert.deepStrictEqual(packs[index].checkerIds, [ID, 'callgraph', 'sanitizer'])
      assert.deepStrictEqual(
        packs.filter((pack: any) => pack.checkerIds.includes(ID)).map((pack: any) => pack.checkerPackId),
        [PACK]
      )
    })

    it('keeps both existing JavaScript default and inner packs unchanged', () => {
      assert.deepStrictEqual(
        packs.find((pack: any) => pack.checkerPackId === 'taint-flow-javascript-default').checkerIds,
        ['taint_flow_js_input', 'taint_flow_egg_input', 'callgraph', 'sanitizer']
      )
      assert.deepStrictEqual(
        packs.find((pack: any) => pack.checkerPackId === 'taint-flow-javascript-inner').checkerIds,
        ['taint_flow_egg_input', 'taint_flow_express_input', 'callgraph', 'sanitizer']
      )
    })

    it('has all 16 fallback signatures and the same selectors as the example rules', () => {
      const example = JSON.parse(
        fs.readFileSync(
          path.join(__dirname, '../../resource/example-rule-config/rule_config_js_cmd_injection_guard.json'),
          'utf8'
        )
      )[0]
      const checker = new Checker(new ResultManager())
      assert.strictEqual(checker.getCheckerId(), ID)
      assert.deepStrictEqual(checker.checkerRuleConfigContent.sinks.FuncCallTaintSink, example.sinks.FuncCallTaintSink)
      assert.deepStrictEqual(
        checker.checkerRuleConfigContent.sinks.FuncCallTaintSink.map((rule: any) => rule.fsig).sort(),
        [...SIGNATURES].sort()
      )
      assert.ok(checker.sourceScope.value.some((source: any) => source.path === 'process.argv'))
    })

    it('does not share mutable fallback rules between checker instances', () => {
      const first = new Checker(new ResultManager())
      first.checkerRuleConfigContent.sinks.FuncCallTaintSink[0].args.push('9')
      assert.deepStrictEqual(
        new Checker(new ResultManager()).checkerRuleConfigContent.sinks.FuncCallTaintSink[0].args,
        ['0']
      )
    })

    it('respects custom sink selectors instead of silently broadening them', () => {
      const checker = new Checker(new ResultManager())
      checker.checkerRuleConfigContent.sinks.FuncCallTaintSink = [{ fsig: 'exec', args: ['1'] }]
      assert.strictEqual(scan('exec(cmd)', { checker }).findings.length, 0)
    })

    it('does not assume a custom spawn wrapper has child_process shell defaults', () => {
      const checker = new Checker(new ResultManager())
      checker.checkerRuleConfigContent.sinks.FuncCallTaintSink = [{ fsig: 'wrapper.spawn', args: ['1'] }]
      assert.strictEqual(
        scan("wrapper.spawn('git', [cmd])", { checker, callee: 'wrapper.spawn', taintedIndexes: [1] }).findings.length,
        1
      )
    })
  })

  describe('sink coverage and trace output', () => {
    for (const signature of SIGNATURES) {
      it(`reports tainted command/executable in ${signature}`, () => {
        const { findings } = scan(`${signature}(cmd, ['--version'])`)
        assert.strictEqual(findings.length, 1)
        assert.strictEqual(findings[0].type, ID)
        assert.ok(findings[0].ruleName.includes(signature))
        assert.deepStrictEqual(findings[0].sinkAttribute, ['CWE-78'])
        assert.strictEqual(findings[0].trace[0].tag, 'SOURCE: ')
        assert.strictEqual(findings[0].trace[findings[0].trace.length - 1].tag, 'SINK: ')
      })
    }

    for (const signature of [
      'spawn',
      'spawnSync',
      'execFile',
      'execFileSync',
      'child_process.spawn',
      'child_process.spawnSync',
      'child_process.execFile',
      'child_process.execFileSync',
      'execa',
      'execaSync',
    ]) {
      it(`reports argv taint in ${signature} when shell safety is unproven`, () => {
        assert.strictEqual(scan(`${signature}('unknown-tool', [cmd])`, { taintedIndexes: [1] }).findings.length, 1)
      })
    }

    it('reports shell command concatenation', () => assert.strictEqual(scan("exec('ls ' + cmd)").findings.length, 1))
    it('does not report untainted calls', () =>
      assert.strictEqual(scan('exec(cmd)', { taintedIndexes: [] }).findings.length, 0))
    it('matches qualified resolution for an import alias', () =>
      assert.strictEqual(
        scan('cp.exec(cmd)', { callee: 'cp.exec', evidence: 'node:child_process.exec' }).findings.length,
        1
      ))
    it('ignores unrelated objects with an exec method', () =>
      assert.strictEqual(scan('worker.exec(cmd)', { callee: 'worker.exec' }).findings.length, 0))
    it('normalizes the analyzer require(child_process) identity for aliases', () => {
      const { findings } = scan('cp.exec(cmd)', {
        callee: 'cp.exec',
        evidence: '<global>.file.require(child_process).exec',
        sid: 'exec',
      })
      assert.strictEqual(findings.length, 1)
      assert.strictEqual(findings[0].sinkRule, 'child_process.exec')
    })
    it('does not treat a member sid alone as resolved process-module evidence', () =>
      assert.strictEqual(
        scan('worker.exec(cmd)', { callee: 'worker.exec', evidence: 'worker.exec', sid: 'exec' }).findings.length,
        0
      ))
    it('does not run under another analyzer', () => {
      Config.analyzer = 'JavaAnalyzer'
      assert.strictEqual(scan('exec(cmd)').findings.length, 0)
    })
    it('does not report during preprocessing', () => {
      Rules.setPreprocessReady(false)
      assert.strictEqual(scan('exec(cmd)').findings.length, 0)
    })
    it('tolerates a missing CallInfo', () => {
      const checker = new Checker(new ResultManager())
      const sink = nodes(parse('exec(cmd)')).find((node) => node.type === 'CallExpression')
      assert.doesNotThrow(() => checker.triggerAtFunctionCallBefore(null, null, sink, undefined, {}))
      assert.deepStrictEqual(checker.resultManager.getFindings(), {})
    })
    it('deduplicates repeated reporting of a single source/sink', () => {
      const { checker, sink, values } = scan('exec(cmd)')
      checker.checkSinkAtFunctionCall(
        sink,
        {},
        { callArgs: { args: [{ index: 0, value: values[0], kind: 'positional' }] } }
      )
      assert.strictEqual(checker.resultManager.getFindings().taintflow.length, 1)
    })
  })

  describe('shell-free argv proofs', () => {
    for (const signature of [
      'spawn',
      'spawnSync',
      'execFile',
      'execFileSync',
      'child_process.spawn',
      'child_process.spawnSync',
      'child_process.execFile',
      'child_process.execFileSync',
    ]) {
      for (const options of ['', ', { shell: false }']) {
        it(`suppresses ${signature} argv with ${options ? 'shell:false' : 'omitted options'}`, () => {
          const result = scan(`${signature}('git', ['status', cmd]${options})`, { taintedIndexes: [1] })
          assert.strictEqual(result.findings.length, 0)
          assert.ok(result.values[1].taint.isTaintedRec, 'suppression must preserve shared taint')
        })
      }
    }

    it('suppresses the requested convert example', () =>
      assert.strictEqual(scan("spawn('convert', [cmd], { shell: false })", { taintedIndexes: [1] }).findings.length, 0))
    it('allows a literal options object without shell', () =>
      assert.strictEqual(scan("spawn('git', [cmd], { cwd: '/tmp' })", { taintedIndexes: [1] }).findings.length, 0))

    const unsafe: Array<[string, string]> = [
      ['POSIX sh interpreter', "spawn('sh', ['-c', cmd])"],
      ['bash interpreter', "spawn('bash', ['-c', cmd], { shell: false })"],
      ['absolute shell path', "spawn('/bin/sh', ['-c', cmd])"],
      ['Windows cmd interpreter', "spawn('cmd.exe', ['/c', cmd])"],
      ['Windows cmd bare name', "spawn('cmd', ['/c', cmd])"],
      ['PowerShell interpreter', "spawn('powershell', ['-Command', cmd])"],
      ['PowerShell executable', "spawn('pwsh.exe', ['-Command', cmd])"],
      ['explicit shell:true', "spawn('git', [cmd], { shell: true })"],
      ['custom shell', "execFile('git', [cmd], { shell: '/bin/sh' })"],
      ['string false', "spawn('git', [cmd], { shell: 'false' })"],
      ['dynamic shell', "spawn('git', [cmd], { shell: other })"],
      ['unknown options', "spawn('git', [cmd], options)"],
      ['options spread', "spawn('git', [cmd], { shell: false, ...options })"],
      ['computed shell key', "spawn('git', [cmd], { ['shell']: false })"],
      ['dynamic computed shell key', "spawn('git', [cmd], { [other]: true })"],
      ['inherited shell', "spawn('git', [cmd], { __proto__: options })"],
      ['duplicate shell', "spawn('git', [cmd], { shell: true, shell: false })"],
      ['shell getter', "spawn('git', [cmd], { get shell() { return false } })"],
      ['argv variable', "spawn('git', cmd, { shell: false })"],
      ['plain object argv', "spawn('git', {0: cmd}, { shell: false })"],
      ['argv spread', "spawn('git', [...cmd], { shell: false })"],
      ['argument spread', "spawn('git', ...cmd)"],
      ['unlisted binary path', "spawn('/untrusted/git', [cmd])"],
      ['execa argv', "execa('git', [cmd])"],
      ['execaSync argv', "execaSync('git', [cmd])"],
    ]
    for (const [name, body] of unsafe) {
      it(`retains argv findings for ${name}`, () =>
        assert.strictEqual(scan(body, { taintedIndexes: [1] }).findings.length, 1))
    }
    it('retains executable taint with static argv', () =>
      assert.strictEqual(scan("execFile(cmd, ['--version'])").findings.length, 1))
    it('retains both executable and argv taint', () =>
      assert.ok(scan('spawn(cmd, [other])', { taintedIndexes: [0, 1] }).findings.length >= 1))
    it('retains a tainted spread command', () =>
      assert.strictEqual(scan('exec(...cmd)', { spread: true }).findings.length, 1))
  })

  describe('terminating validation guards', () => {
    const guarded: Array<[string, string, string?]> = [
      [
        'array includes and throw',
        "const ALLOWED_CMDS = ['date', 'whoami']; if (!ALLOWED_CMDS.includes(cmd)) throw Error('bad'); exec(cmd)",
      ],
      [
        'array includes and return',
        "const ALLOWED_CMDS = ['date']; if (!ALLOWED_CMDS.includes(cmd)) return; exec(cmd)",
      ],
      ['Set has', "const ALLOWED_CMDS = new Set(['date']); if (!ALLOWED_CMDS.has(cmd)) return; exec(cmd)"],
      ['inline array', "if (!['date'].includes(cmd)) return; exec(cmd)"],
      ['inline Set', "if (!new Set(['date']).has(cmd)) throw Error('bad'); exec(cmd)"],
      ['safe-token regex', 'if (!/^[a-zA-Z0-9._-]+$/.test(cmd)) return; exec(cmd)'],
      ['safe-token regex with i', "if (!/^[A-Za-z0-9._-]+$/i.test(cmd)) throw Error('bad'); exec(cmd)"],
      ['alphabetic regex', 'if (!/^[a-z]+$/.test(cmd)) return; exec(cmd)'],
      ['rejection block', "if (!/^[a-z]+$/.test(cmd)) { console.log('bad'); return; } exec(cmd)"],
      ['if else termination', 'if (/^[a-z]+$/.test(cmd)) {} else { return; } exec(cmd)'],
      ['concatenation', "if (!/^[a-z]+$/.test(cmd)) return; exec('ls ' + cmd)"],
      ['validated executable', "if (!['date'].includes(cmd)) return; execFile(cmd, ['--version'])"],
      ['all array components', "if (!/^[a-z]+$/.test(cmd)) return; spawn('sh', ['-c', cmd])"],
      ['module constant', 'if (!ALLOWED_CMDS.includes(cmd)) return; exec(cmd)', "const ALLOWED_CMDS = ['date'];"],
      [
        'throw with both rejection branches terminating',
        "if (!/^[a-z]+$/.test(cmd)) { if (other) return; else throw Error('bad'); } exec(cmd)",
      ],
    ]
    for (const [name, body, prefix] of guarded) {
      it(`suppresses a valid ${name} guard`, () => {
        const { findings, values } = scan(body, { prefix, taintedIndexes: name === 'all array components' ? [1] : [0] })
        assert.strictEqual(findings.length, 0)
        assert.ok(values.some((value) => value.taint.isTaintedRec))
      })
    }
  })

  describe('ineffective and invalidated guards', () => {
    const ineffective: Array<[string, string, string?]> = [
      ['substring replacement', "cmd = cmd.replace(';', ''); exec(cmd)"],
      ['path traversal check', "if (cmd.includes('..')) return; exec(cmd)"],
      ['non-terminating rejection', "if (!/^[a-z]+$/.test(cmd)) console.log('bad'); exec(cmd)"],
      ['late regex', 'exec(cmd); if (!/^[a-z]+$/.test(cmd)) return;'],
      ['reassignment', 'if (!/^[a-z]+$/.test(cmd)) return; cmd = req.query.cmd; exec(cmd)'],
      ['compound assignment', 'if (!/^[a-z]+$/.test(cmd)) return; cmd += other; exec(cmd)'],
      ['increment', 'if (!/^[a-z]+$/.test(cmd)) return; cmd++; exec(cmd)'],
      ['other variable', 'if (!/^[a-z]+$/.test(other)) return; exec(cmd)'],
      ['unanchored regex', 'if (!/[a-z]+/.test(cmd)) return; exec(cmd)'],
      ['prefix-only regex', 'if (!/^[a-z]+/.test(cmd)) return; exec(cmd)'],
      ['suffix-only regex', 'if (!/[a-z]+$/.test(cmd)) return; exec(cmd)'],
      ['broad regex', 'if (!/^.+$/.test(cmd)) return; exec(cmd)'],
      ['multiline regex', 'if (!/^[a-z]+$/m.test(cmd)) return; exec(cmd)'],
      ['global regex', 'if (!/^[a-z]+$/g.test(cmd)) return; exec(cmd)'],
      ['unsafe class range', 'if (!/^[A-z]+$/.test(cmd)) return; exec(cmd)'],
      ['negated class', 'if (!/^[^;]+$/.test(cmd)) return; exec(cmd)'],
      ['empty-matching regex', 'if (!/^[a-z]*$/.test(cmd)) return; exec(cmd)'],
      ['plain string test', "if (!'^[a-z]+$'.test(cmd)) return; exec(cmd)"],
      ['assumed allowlist by name', 'if (!ALLOWED_CMDS.includes(cmd)) return; exec(cmd)'],
      [
        'shadowed Set constructor',
        "const Set = other; const ALLOWED_CMDS = new Set(['date']); if (!ALLOWED_CMDS.has(cmd)) return; exec(cmd)",
      ],
      [
        'user-controlled list',
        'const ALLOWED_CMDS = req.query.allowed; if (!ALLOWED_CMDS.includes(cmd)) return; exec(cmd)',
      ],
      [
        'dynamic list element',
        "const ALLOWED_CMDS = ['date', other]; if (!ALLOWED_CMDS.includes(cmd)) return; exec(cmd)",
      ],
      [
        'mutated array',
        "const ALLOWED_CMDS = ['date']; ALLOWED_CMDS.push(other); if (!ALLOWED_CMDS.includes(cmd)) return; exec(cmd)",
      ],
      [
        'mutated Set',
        "const ALLOWED_CMDS = new Set(['date']); ALLOWED_CMDS.add(other); if (!ALLOWED_CMDS.has(cmd)) return; exec(cmd)",
      ],
      [
        'aliased array',
        "const ALLOWED_CMDS = ['date']; const alias = ALLOWED_CMDS; if (!ALLOWED_CMDS.includes(cmd)) return; exec(cmd)",
      ],
      [
        'escaped array',
        "const ALLOWED_CMDS = ['date']; mutate(ALLOWED_CMDS); if (!ALLOWED_CMDS.includes(cmd)) return; exec(cmd)",
      ],
      ['non-terminating nested return', 'if (!/^[a-z]+$/.test(cmd)) { if (other) return; } exec(cmd)'],
      ['sibling conditional guard', 'if (other) { if (!/^[a-z]+$/.test(cmd)) return; } exec(cmd)'],
      ['other function guard', 'function validate() { if (!/^[a-z]+$/.test(cmd)) return; } exec(cmd)'],
      ['outer function guard', 'if (!/^[a-z]+$/.test(cmd)) return; function nested() { exec(cmd) }'],
      ['captured variable mutation', 'if (!/^[a-z]+$/.test(cmd)) return; mutate(); exec(cmd)'],
      ['loop-carried mutation', 'if (!/^[a-z]+$/.test(cmd)) return; while (other) { exec(cmd); cmd = req.query.cmd; }'],
      ['side effect in outer condition', 'if (!/^[a-z]+$/.test(cmd)) return; if ((cmd = other)) exec(cmd)'],
      ['side effect in sink argument', 'if (!/^[a-z]+$/.test(cmd)) return; exec((cmd = other) + cmd)'],
      ['guard only one component', 'if (!/^[a-z]+$/.test(cmd)) return; exec(cmd + other)'],
      ['reassigned accepted branch', 'if (/^[a-z]+$/.test(cmd)) { cmd = other; } else return; exec(cmd)'],
      [
        'shadowed module list',
        'const ALLOWED_CMDS = other; if (!ALLOWED_CMDS.includes(cmd)) return; exec(cmd)',
        "const ALLOWED_CMDS = ['date'];",
      ],
      ['caught rejection', "try { if (!/^[a-z]+$/.test(cmd)) throw Error('bad'); } catch (error) {} exec(cmd)"],
    ]
    for (const [name, body, prefix] of ineffective) {
      it(`retains a finding for ${name}`, () => assert.strictEqual(scan(body, { prefix }).findings.length, 1))
    }

    it('does not let one validated argv component hide another', () =>
      assert.strictEqual(
        scan("if (!/^[a-z]+$/.test(cmd)) return; spawn('sh', ['-c', cmd + other])", { taintedIndexes: [1] }).findings
          .length,
        1
      ))
  })

  it('runs the actual JavaScript analyzer with the opt-in pack and built-in sources', async function () {
    this.timeout(60000)
    const Analyzer = require('../../src/engine/analyzer/javascript/common/js-analyzer')
    Config.checkerIds = []
    Config.checkerPackIds = [PACK]
    Config.maindir = process.cwd()
    Config.maindirPrefix = process.cwd()
    const analyzer = new Analyzer({ ...Config, checkerIds: [], checkerPackIds: [PACK], language: 'javascript' })
    const sourcefile = path.join(process.cwd(), 'report', 'pr21-analyzer.ts')
    const source = [
      "const child_process = require('child_process')",
      'const cmd = process.argv[2]',
      'child_process.exec(cmd)',
      "child_process.spawn('git', [cmd], {shell:false})",
      "child_process.spawn('sh', ['-c', cmd])",
      'let token = process.argv[3]',
      "if (!/^[a-zA-Z0-9._-]+$/.test(token)) throw new Error('invalid')",
      'child_process.exec(token)',
      'token = process.argv[4]',
      'child_process.exec(token)',
      "const ALLOWED_CMDS = ['date', 'whoami']",
      'const allowed = process.argv[5]',
      "if (!ALLOWED_CMDS.includes(allowed)) throw new Error('invalid')",
      'child_process.exec(allowed)',
    ].join('\n')
    const result = await analyzer.analyzeSingleFile(source, sourcefile)
    assert.ok(result && typeof result === 'object', 'analysis must complete successfully')
    const findings = analyzer.getCheckerManager().getResultManager().getFindings().taintflow ?? []
    assert.ok(
      findings.some((finding: any) => finding.type === ID && finding.sinkRule === 'child_process.exec'),
      'built-in process.argv source must reach exec'
    )
    assert.ok(
      findings.some((finding: any) => finding.type === ID && finding.sinkRule === 'child_process.spawn'),
      'shell interpreter argv must be reported'
    )
    assert.strictEqual(findings.length, 3, 'safe argv and validated commands must be suppressed')
    assert.deepStrictEqual(
      findings
        .map((finding: any) => finding.trace[finding.trace.length - 1].line)
        .sort((a: number, b: number) => a - b),
      [3, 5, 10]
    )
  })
})
