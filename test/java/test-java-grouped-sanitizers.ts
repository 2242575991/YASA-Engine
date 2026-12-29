import * as assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import * as fs from 'node:fs'
import * as path from 'node:path'
import { after, before, describe, it } from 'mocha'

const JavaAnalyzer = require('../../src/engine/analyzer/java/common/java-analyzer')
const SpringAnalyzer = require('../../src/engine/analyzer/java/spring/spring-analyzer')
const Rules = require('../../src/checker/common/rules-basic-handler')

const BASE = 'eb812a9abfc8faf6fdb41627f3519aa7ce126201'
const ROOT = path.resolve(__dirname, '../..')
const ANALYZER_PATH = 'src/engine/analyzer/java/common/java-analyzer.ts'
const FUNCTION_TYPE = 'FunctionCallSanitizer'
const BINARY_TYPE = 'BinaryOperationSanitizer'
const CALLSTACK_SCENARIO = 'SANITIZER.CALLSTACK_HAS_FUNCTIONCALL'

type Sanitizer = Record<string, any>
type Partition = [Sanitizer[], Sanitizer[]]

function load(rules: unknown[], analyzer = JavaAnalyzer): Partition {
  const originalGetRules = Rules.getRules
  Rules.getRules = () => rules
  try {
    return analyzer.prototype.loadAllSanitizer.call(Object.create(analyzer.prototype))
  } finally {
    Rules.getRules = originalGetRules
  }
}

function deepFreeze<T>(value: T): T {
  if (value && typeof value === 'object') {
    Object.values(value).forEach(deepFreeze)
    Object.freeze(value)
  }
  return value
}

for (const [name, analyzer] of [
  ['JavaAnalyzer', JavaAnalyzer],
  ['SpringAnalyzer', SpringAnalyzer],
] as const) {
  describe(`${name} sanitizer rule loading`, function () {
    for (const [label, sanitizers] of [
      ['missing', undefined],
      ['null', null],
      ['empty array', []],
      ['empty groups', {}],
      ['string', 'invalid'],
      ['number', 42],
      ['boolean', true],
    ]) {
      it(`handles ${label} sanitizer sections`, function () {
        assert.deepEqual(load([{ sanitizers }], analyzer), [[], []])
      })
    }

    it('preserves legacy flat records, identities, and partition order', function () {
      const first = { id: 'first', sanitizerType: FUNCTION_TYPE, fsig: 'Cleaner.first' }
      const binary = { id: 'binary', sanitizerType: BINARY_TYPE, operator: '==' }
      const second = { id: 'second', sanitizerType: FUNCTION_TYPE, fsig: 'Cleaner.second' }
      const other = { id: 'future', sanitizerType: 'FutureSanitizer' }
      const result = load([{ sanitizers: [first, binary, second, other] }], analyzer)
      assert.deepEqual(result, [
        [first, second],
        [binary, other],
      ])
      assert.equal(result[0][0], first)
      assert.equal(result[1][0], binary)
    })

    it('infers canonical function types from group keys without changing records', function () {
      const item = deepFreeze({ id: 'clean', fsig: 'Cleaner.clean', args: ['0'], to: ['R'] })
      const rules = deepFreeze([{ sanitizers: { FunctionCallSanitizer: [item] } }])
      const result = load(rules, analyzer)
      assert.deepEqual(result, [[{ ...item, sanitizerType: FUNCTION_TYPE }], []])
      assert.notEqual(result[0][0], item)
      assert.equal(Object.hasOwn(item, 'sanitizerType'), false)
    })

    it('uses the group type over a conflicting per-record type', function () {
      const item = deepFreeze({ id: 'clean', sanitizerType: BINARY_TYPE, fsig: 'Cleaner.clean' })
      assert.deepEqual(load([{ sanitizers: { FunctionCallSanitizer: [item] } }], analyzer), [
        [{ ...item, sanitizerType: FUNCTION_TYPE }],
        [],
      ])
      assert.equal(item.sanitizerType, BINARY_TYPE)
    })

    it('classifies FuncCallSanitizer groups as function calls for pruning', function () {
      const item = deepFreeze({ id: 'alias', fsig: 'Cleaner.clean', sanitizerScenario: CALLSTACK_SCENARIO })
      assert.deepEqual(load([{ sanitizers: { FuncCallSanitizer: [item] } }], analyzer), [
        [{ ...item, sanitizerType: FUNCTION_TYPE }],
        [],
      ])
    })

    it('normalizes a flat function alias on a copy', function () {
      const item = deepFreeze({ id: 'alias', sanitizerType: 'FuncCallSanitizer', fsig: 'Cleaner.clean' })
      const result = load([{ sanitizers: [item] }], analyzer)
      assert.deepEqual(result, [[{ ...item, sanitizerType: FUNCTION_TYPE }], []])
      assert.notEqual(result[0][0], item)
      assert.equal(item.sanitizerType, 'FuncCallSanitizer')
    })

    it('retains binary and future groups in the non-function partition', function () {
      const binary = { id: 'binary', operator: '==', targetValue: 'allowed' }
      const future = { id: 'future', custom: { enabled: true } }
      const result = load([{ sanitizers: { BinaryOperationSanitizer: [binary], FutureSanitizer: [future] } }], analyzer)
      assert.deepEqual(result, [
        [],
        [
          { ...binary, sanitizerType: BINARY_TYPE },
          { ...future, sanitizerType: 'FutureSanitizer' },
        ],
      ])
    })

    it('merges mixed formats across rules without deduplicating IDs', function () {
      const flat = { id: 'same', fsig: 'Cleaner.flat', sanitizerType: FUNCTION_TYPE }
      const grouped = { id: 'same', fsig: 'Cleaner.grouped' }
      const alias = { id: 'alias', fsig: 'Cleaner.alias' }
      const binary = { id: 'binary', operator: '==' }
      const rules = deepFreeze([
        {},
        { sanitizers: [flat] },
        { sanitizers: { FunctionCallSanitizer: [grouped], BinaryOperationSanitizer: [binary] } },
        { sanitizers: { FuncCallSanitizer: [alias] } },
      ])
      const snapshot = JSON.stringify(rules)
      assert.deepEqual(load(rules, analyzer), [
        [flat, { ...grouped, sanitizerType: FUNCTION_TYPE }, { ...alias, sanitizerType: FUNCTION_TYPE }],
        [{ ...binary, sanitizerType: BINARY_TYPE }],
      ])
      assert.equal(JSON.stringify(rules), snapshot)
    })

    it('ignores non-array groups and invalid members while keeping valid siblings', function () {
      const item = { id: 'valid', fsig: 'Cleaner.clean' }
      const grouped = {
        FunctionCallSanitizer: [null, undefined, false, 1, 'invalid', [], item],
        BinaryOperationSanitizer: null,
        NotAnArray: { id: 'ignored' },
        Empty: [],
      }
      assert.deepEqual(load([{ sanitizers: grouped }], analyzer), [[{ ...item, sanitizerType: FUNCTION_TYPE }], []])
      assert.deepEqual(load([{ sanitizers: [null, undefined, false, 1, 'invalid', [], item] }], analyzer), [[], [item]])
    })

    it('does not read inherited sanitizer groups', function () {
      const sanitizers = Object.create({ FunctionCallSanitizer: [{ id: 'inherited' }] })
      sanitizers.BinaryOperationSanitizer = [{ id: 'own', operator: '==' }]
      assert.deepEqual(load([{ sanitizers }], analyzer), [
        [],
        [{ id: 'own', operator: '==', sanitizerType: BINARY_TYPE }],
      ])
    })

    it('returns independent arrays and observes successive rule sets', function () {
      const rules = [{ sanitizers: { FunctionCallSanitizer: [{ id: 'first', fsig: 'Cleaner.first' }] } }]
      const first = load(rules, analyzer)
      first[0].push({ id: 'local-only' })
      assert.equal(load(rules, analyzer)[0].length, 1)
      assert.deepEqual(load([{ sanitizers: { BinaryOperationSanitizer: [{ id: 'second' }] } }], analyzer), [
        [],
        [{ id: 'second', sanitizerType: BINARY_TYPE }],
      ])
    })

    it('produces identical partitions for equivalent flat and grouped records', function () {
      const func = { id: 'func', fsig: 'Cleaner.clean', sanitizerScenario: CALLSTACK_SCENARIO }
      const binary = { id: 'binary', operator: '==', targetValue: 'allowed' }
      const flat = [
        { ...func, sanitizerType: FUNCTION_TYPE },
        { ...binary, sanitizerType: BINARY_TYPE },
      ]
      const grouped = { FunctionCallSanitizer: [func], BinaryOperationSanitizer: [binary] }
      assert.deepEqual(load([{ sanitizers: flat }], analyzer), load([{ sanitizers: grouped }], analyzer))
    })
  })
}

const JAVA_FIXTURE = `package grouped;
import org.springframework.web.bind.annotation.GetMapping;
public class GroupedController {
  @GetMapping("/grouped")
  public void scan(String input) {
    Sink.consume(input);
    Sink.consume(Cleaner.clean(input));
  }
}
class Sink { public static void consume(String value) {} }
`

const FUNCTION_RULE = {
  id: 'CLEAN',
  fsig: 'Cleaner.clean',
  sanitizerScenario: CALLSTACK_SCENARIO,
}
const BINARY_RULE = {
  id: 'COMPARE',
  operator: '==',
  targetValue: 'allowed',
  sanitizerScenario: 'SANITIZER.VALIDATE_BY_BINARYOPERATION',
}
const FLAT = [
  { ...FUNCTION_RULE, sanitizerType: FUNCTION_TYPE },
  { ...BINARY_RULE, sanitizerType: BINARY_TYPE },
]
const GROUPED = { FunctionCallSanitizer: [FUNCTION_RULE], BinaryOperationSanitizer: [BINARY_RULE] }

describe('Java grouped sanitizers: original base and real CLI regression', function () {
  this.timeout(180_000)
  let temporaryRoot: string
  let baselineRoot: string
  let sourceDir: string
  let nextScan = 0
  const flatScanCache = new Map<string, any[]>()

  before(function () {
    const reportRoot = path.join(ROOT, 'report')
    fs.mkdirSync(reportRoot, { recursive: true })
    temporaryRoot = fs.mkdtempSync(path.join(reportRoot, 'java-grouped-'))
    baselineRoot = path.join(temporaryRoot, 'base')
    sourceDir = path.join(temporaryRoot, 'source')
    fs.mkdirSync(baselineRoot)
    fs.mkdirSync(sourceDir)
    fs.writeFileSync(path.join(sourceDir, 'GroupedController.java'), JAVA_FIXTURE)

    // Archive the exact original source inside this worktree; never alter another worktree.
    const archive = path.join(temporaryRoot, 'base.tar')
    execFileSync(
      'git',
      ['archive', '--format=tar', '-o', archive, BASE, 'src', 'resource', 'package.json', 'tsconfig.json'],
      {
        cwd: ROOT,
        timeout: 30_000,
      }
    )
    execFileSync('tar', ['-xf', archive, '-C', baselineRoot], { cwd: ROOT, timeout: 30_000 })
    fs.unlinkSync(archive)
    const originalSource = execFileSync('git', ['show', `${BASE}:${ANALYZER_PATH}`], { cwd: ROOT })
    assert.deepEqual(fs.readFileSync(path.join(baselineRoot, ANALYZER_PATH)), originalSource)
    fs.symlinkSync(
      fs.realpathSync(path.join(ROOT, 'node_modules')),
      path.join(baselineRoot, 'node_modules'),
      process.platform === 'win32' ? 'junction' : 'dir'
    )
  })

  after(function () {
    if (!temporaryRoot) return
    const dependencyLink = path.join(baselineRoot, 'node_modules')
    if (fs.existsSync(dependencyLink)) {
      assert.ok(fs.lstatSync(dependencyLink).isSymbolicLink(), 'only remove the temporary dependency link')
      if (process.platform === 'win32') fs.rmdirSync(dependencyLink)
      else fs.unlinkSync(dependencyLink)
    }
    assert.ok(temporaryRoot.startsWith(`${path.join(ROOT, 'report')}${path.sep}`))
    fs.rmSync(temporaryRoot, { recursive: true, force: true })
  })

  function scan(root: string, analyzer: string, sanitizers: unknown) {
    const scanRoot = path.join(temporaryRoot, `scan-${++nextScan}`)
    fs.mkdirSync(scanRoot)
    const ruleFile = path.join(scanRoot, 'rules.json')
    fs.writeFileSync(
      ruleFile,
      JSON.stringify([
        {
          checkerIds: ['taint_flow_java_input', 'taint_flow_java_input_inner'],
          sources: {},
          sinks: {
            FuncCallTaintSink: [
              {
                fsig: 'Sink.consume',
                args: ['0'],
                attribute: 'GroupedSanitizerTest',
                sanitizerIds: ['CLEAN', 'COMPARE'],
              },
            ],
          },
          sanitizers,
        },
      ])
    )
    const result = spawnSync(
      process.execPath,
      [
        '--require',
        'tsx/cjs',
        path.join(root, 'src/main.ts'),
        sourceDir,
        '--language',
        'java',
        '--analyzer',
        analyzer,
        '--checkerPackIds',
        analyzer === 'SpringAnalyzer' ? 'taint-flow-java-inner' : 'taint-flow-java-default',
        '--ruleConfigFile',
        ruleFile,
        '--report',
        path.join(scanRoot, 'output'),
        '--workerCount',
        '1',
      ],
      { cwd: scanRoot, encoding: 'utf8', timeout: 120_000, maxBuffer: 8 * 1024 * 1024, windowsHide: true }
    )
    assert.ifError(result.error)
    const output = `${result.stdout}\n${result.stderr}`
    fs.writeFileSync(path.join(scanRoot, 'cli.log'), output)
    const logsDir = path.join(scanRoot, 'logs')
    const errorLog = fs.existsSync(logsDir)
      ? fs
          .readdirSync(logsDir)
          .filter((name) => /^yasa-error.*\.log$/.test(name))
          .map((name) => fs.readFileSync(path.join(logsDir, name), 'utf8'))
          .join('\n')
      : ''
    return { ...result, output, errorLog, sarifPath: path.join(scanRoot, 'output/report.sarif') }
  }

  function findings(result: ReturnType<typeof scan>) {
    assert.equal(result.status, 0, result.output)
    assert.doesNotMatch(result.output, /TypeError|Error occured in:|ERROR occurred|symbolInterpret failed/)
    assert.doesNotMatch(result.errorLog, /TypeError|Error occured in:|ERROR occurred|symbolInterpret failed/)
    assert.ok(fs.existsSync(result.sarifPath), `missing SARIF report\n${result.output}`)
    const report = JSON.parse(fs.readFileSync(result.sarifPath, 'utf8'))
    const results = report.runs.flatMap((run: any) => run.results || [])
    const normalized = results
      .map((item: any) => ({
        line: item.locations[0].physicalLocation.region.startLine,
        sink: item.sinkInfo,
        entrypoint: item.entrypoint.functionName,
        tags: JSON.parse(item.matchedSanitizerTags || '[]').map((tag: any) => ({
          id: tag.id,
          type: tag.sanitizerType,
          scenario: tag.sanitizerScenario,
          line: tag.beginLine,
          code: tag.codeSnippet,
        })),
        trace: item.codeFlows.flatMap((flow: any) =>
          flow.threadFlows.flatMap((thread: any) =>
            thread.locations.map((location: any) => ({
              line: location.location.physicalLocation.region.startLine,
              name: location.location.physicalLocation.region.snippet.affectedNodeName,
            }))
          )
        ),
      }))
      .sort((left: any, right: any) => left.line - right.line)
    assert.deepEqual(
      normalized.map((item: any) => item.line),
      [6, 7],
      'both tainted sink calls must be reported'
    )
    return normalized
  }

  function flatFindings(root: string, analyzer: string) {
    const key = `${root}:${analyzer}`
    if (!flatScanCache.has(key)) flatScanCache.set(key, findings(scan(root, analyzer, FLAT)))
    return flatScanCache.get(key)!
  }

  it('reproduces the exact TypeError using the untouched base unit harness', function () {
    const script = `
      const assert = require('node:assert/strict');
      const Rules = require('./src/checker/common/rules-basic-handler');
      const Java = require('./src/engine/analyzer/java/common/java-analyzer');
      const Spring = require('./src/engine/analyzer/java/spring/spring-analyzer');
      Rules.getRules = () => [{sanitizers: {FunctionCallSanitizer: [{id: 'clean'}]}}];
      for (const Analyzer of [Java, Spring]) {
        assert.throws(() => Analyzer.prototype.loadAllSanitizer.call({}), {
          name: 'TypeError', message: 'ruleConfig.sanitizers is not iterable'
        });
      }
      console.log('original base: Java and Spring grouped sanitizer TypeError reproduced');
    `
    const output = execFileSync(process.execPath, ['--require', 'tsx/cjs', '-e', script], {
      cwd: baselineRoot,
      encoding: 'utf8',
      timeout: 60_000,
      windowsHide: true,
    })
    assert.match(output, /Java and Spring grouped sanitizer TypeError reproduced/)
  })

  for (const analyzer of ['JavaAnalyzer', 'SpringAnalyzer']) {
    it(`${analyzer}: original flat rules scan successfully with an active sanitizer`, function () {
      const result = flatFindings(baselineRoot, analyzer)
      assert.deepEqual(result[0].tags, [])
      assert.deepEqual(
        result[1].tags.map((tag: any) => tag.id),
        ['CLEAN']
      )
    })

    it(`${analyzer}: original grouped rules crash in the real src/main.ts CLI`, function () {
      const result = scan(baselineRoot, analyzer, GROUPED)
      assert.equal(result.status, 20, result.output)
      // Spring wraps the scheduling error; its isolated error log retains the cause.
      const diagnostics = `${result.output}\n${result.errorLog}`
      assert.match(diagnostics, /TypeError: ruleConfig\.sanitizers is not iterable/)
      assert.match(diagnostics, /loadAllSanitizer/)
      assert.match(result.output, /Executing symbolInterpret/)
    })

    it(`${analyzer}: fixed flat and grouped scans preserve findings, tags, and traces`, function () {
      const flat = flatFindings(ROOT, analyzer)
      const grouped = findings(scan(ROOT, analyzer, GROUPED))
      assert.deepEqual(flat, flatFindings(baselineRoot, analyzer))
      assert.deepEqual(grouped, flat)
      assert.deepEqual(grouped[0].tags, [])
      assert.deepEqual(
        grouped[1].tags.map((tag: any) => tag.id),
        ['CLEAN']
      )
    })

    it(`${analyzer}: accepts canonical, alias, and binary groups together`, function () {
      const mixed = { ...GROUPED, FuncCallSanitizer: [{ id: 'UNUSED_ALIAS', fsig: 'Unused.clean' }] }
      assert.deepEqual(findings(scan(ROOT, analyzer, mixed)), flatFindings(ROOT, analyzer))
    })

    it(`${analyzer}: accepts alias-only and empty groups without dropping sink findings`, function () {
      // Shared alias tag matching belongs to the independent sanitizer-checker alias fix.
      const alias = findings(scan(ROOT, analyzer, { FuncCallSanitizer: [FUNCTION_RULE], BinaryOperationSanitizer: [] }))
      const empty = findings(scan(ROOT, analyzer, {}))
      assert.deepEqual(
        alias.map((item: any) => item.line),
        empty.map((item: any) => item.line)
      )
      assert.deepEqual(alias[0].tags, [])
      assert.deepEqual(
        empty.map((item: any) => item.tags),
        [[], []]
      )
    })
  }
})
