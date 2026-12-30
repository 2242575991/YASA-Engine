import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { after, afterEach, before, beforeEach, describe, it } from 'mocha'
import type { TaintFinding } from '../../src/engine/analyzer/common/common-types'

const Config = require('../../src/config')
const Constant = require('../../src/util/constant')
const AstUtil = require('../../src/util/ast-util')
const SourceLine = require('../../src/engine/analyzer/common/source-line')
const EntryPoint = require('../../src/engine/analyzer/common/entrypoint/entrypoint')
const {
  outputCheckerResultToConsole,
  formatTaintFinding,
} = require('../../src/checker/taint/common-kit/taint-finding-util')
const root = path.resolve(__dirname, '../..')

function capture(finding: TaintFinding): any[][] {
  const calls: any[][] = []
  outputCheckerResultToConsole([finding], (...args: any[]) => calls.push(args))
  return calls
}

function entrypointOutput(entrypoint: any): any | undefined {
  return capture({ format: { line: 'Line 1: sink(input)' }, entrypoint }).find(
    (args) => args[0] && typeof args[0] === 'object'
  )?.[0]
}

describe('taint finding console and format guards', () => {
  let prefix: any
  let prettyPrint: any
  let analyzer: any

  beforeEach(() => {
    prefix = Config.maindirPrefix
    prettyPrint = AstUtil.prettyPrint
    analyzer = SourceLine.getGlobalAnalyzer()
    Config.maindirPrefix = '/project/'
    SourceLine.setGlobalAnalyzer({ sourceCodeCache: new Map() })
  })

  afterEach(() => {
    Config.maindirPrefix = prefix
    AstUtil.prettyPrint = prettyPrint
    SourceLine.setGlobalAnalyzer(analyzer)
  })

  it('suppresses a standard synthetic EntryPoint using camelCase filePath', () => {
    const entrypoint = new EntryPoint()
    entrypoint.filePath = Constant.YASA_DEFAULT
    const calls = capture({ format: {}, entrypoint })
    assert.ok(!calls.some((args) => args[0] === 'entrypoint: '))
    assert.strictEqual(entrypointOutput(entrypoint), undefined)
  })

  for (const [name, entrypoint] of [
    ['absent', undefined],
    ['null', null],
    ['missing path', {}],
    ['undefined path', { filePath: undefined }],
    ['null path', { filePath: null }],
    ['numeric path', { filePath: 17 }],
    ['object path', { filePath: {} }],
    ['empty path', { filePath: '' }],
    ['legacy-only path', { filepath: '/project/legacy.js' }],
  ] as Array<[string, any]>) {
    it(`skips ${name} entrypoint metadata and still completes console output`, () => {
      const calls = capture({ format: { line: 'Line 1: sink(input)' }, entrypoint })
      assert.ok(!calls.some((args) => args[0] === 'entrypoint: '))
      assert.ok(calls.some((args) => args[0] === 'Line 1: sink(input)'))
      assert.ok(calls.some((args) => args[1] === 'Total-findings' && args[3] === 1))
    })
  }

  it('shortens valid paths without changing the entrypoint or its metadata', () => {
    const entrypoint = {
      filePath: '/project/handler.js',
      functionName: 'handle',
      attribute: 'HTTP',
      type: 'function',
      packageName: 'example',
      funcReceiverType: 'Controller',
    }
    assert.deepStrictEqual(entrypointOutput(entrypoint), { ...entrypoint, filePath: 'handler.js' })
    assert.strictEqual(entrypoint.filePath, '/project/handler.js')
  })

  it('uses filePath even when the legacy spelling contains the sentinel', () => {
    assert.strictEqual(
      entrypointOutput({ filePath: '/project/handler.js', filepath: Constant.YASA_DEFAULT }).filePath,
      'handler.js'
    )
  })

  for (const filePath of ['/other/handler.js', 'relative.js']) {
    it(`preserves an unmatched path: ${filePath}`, () => {
      assert.strictEqual(entrypointOutput({ filePath }).filePath, filePath)
    })
  }

  for (const [name, value, filePath] of [
    ['undefined', undefined, 'undefined_handler.js'],
    ['null', null, 'null_handler.js'],
    ['number', 42, '42_handler.js'],
    ['boolean', true, 'true_handler.js'],
    ['object', { toString: () => 'object', length: 6 }, 'object_handler.js'],
    ['empty string', '', 'handler.js'],
  ] as Array<[string, any, string]>) {
    it(`preserves paths with ${name} maindirPrefix without coercion`, () => {
      Config.maindirPrefix = value
      assert.strictEqual(entrypointOutput({ filePath }).filePath, filePath)
    })
  }

  it('does not invoke object prefix coercion', () => {
    Config.maindirPrefix = { toString: () => assert.fail('prefix must not be coerced') }
    assert.strictEqual(entrypointOutput({ filePath: 'handler.js' }).filePath, 'handler.js')
  })

  for (const [name, loc, expected] of [
    ['missing', undefined, 'unknown'],
    ['null', null, 'unknown'],
    ['empty', {}, 'unknown'],
    ['single line', { start: { line: 3 }, end: { line: 3 } }, 3],
    ['range', { start: { line: 3 }, end: { line: 7 } }, '[3, 7]'],
    ['start only', { start: { line: 3 } }, '[3, unknown]'],
    ['end only', { end: { line: 7 } }, '[unknown, 7]'],
  ] as Array<[string, any, any]>) {
    it(`formats ${name} locations without inventing line numbers`, () => {
      const node = { type: 'Identifier', name: 'input', loc }
      assert.strictEqual(formatTaintFinding({ node }).line, `Line ${expected}: input`)
      assert.deepStrictEqual(node, { type: 'Identifier', name: 'input', loc })
    })
  }

  it('retains cached text and does not call the printer when text is available', () => {
    AstUtil.prettyPrint = () => assert.fail('cached text should be used')
    assert.strictEqual(formatTaintFinding({ node: { _prettyPrint: 'cached' } }).line, 'Line unknown: cached')
    assert.strictEqual(formatTaintFinding({ node: { _prettyPrint: '' } }).line, 'Line unknown: ')
  })

  for (const value of [undefined, null, 42, false, {}, []]) {
    it(`handles a non-string printer result: ${JSON.stringify(value)}`, () => {
      AstUtil.prettyPrint = () => value
      assert.strictEqual(formatTaintFinding({ node: { loc: {} } }).line, 'Line unknown: ')
    })
  }

  for (const value of [42, false, {}, []]) {
    it(`ignores a non-string cached value: ${JSON.stringify(value)}`, () => {
      assert.strictEqual(
        formatTaintFinding({ node: { type: 'Identifier', name: 'input', _prettyPrint: value } }).line,
        'Line unknown: input'
      )
    })
  }

  it('handles the real Identifier printer returning undefined for a synthetic node', () => {
    assert.strictEqual(formatTaintFinding({ node: { type: 'Identifier', loc: {} } }).line, 'Line unknown: ')
  })

  it('keeps the source-cache fallback for raw AST JSON with a known location', () => {
    SourceLine.storeCode('/project/handler.js', 'first\nsink(input)')
    const result = formatTaintFinding({
      sourcefile: '/project/handler.js',
      node: { loc: { start: { line: 2 }, end: { line: 2 } }, _prettyPrint: '{\n "type": "Synthetic"}' },
    })
    assert.strictEqual(result.sourcefile, 'handler.js')
    assert.strictEqual(result.line, 'Line 2:  /project/handler.js\n  2:   sink(input)')
  })

  it('keeps raw AST text when the source-cache fallback has no file or line', () => {
    const text = '{\n "type": "Synthetic"}'
    assert.strictEqual(formatTaintFinding({ node: { _prettyPrint: text } }).line, `Line unknown: ${text}`)
    assert.strictEqual(
      formatTaintFinding({ sourcefile: '/project/handler.js', node: { _prettyPrint: text } }).line,
      `Line unknown: ${text}`
    )
  })

  it('preserves finding metadata, traces, advice, and attack traces for a synthetic node', () => {
    const result = formatTaintFinding({
      type: 'test',
      subtype: 'subtype',
      best_practice: true,
      id: 'id',
      desc: 'description',
      node: { _prettyPrint: 'synthetic' },
      trace: [{ str: 'source -> sink', line: 1 }],
      attackTrace: [{ str: 'example', line: 1 }],
      advice: 'check input',
    })
    assert.deepStrictEqual(result, {
      type: 'test',
      subtype: 'subtype',
      best_practice: true,
      id: 'id',
      desc: 'description',
      line: 'Line unknown: synthetic',
      trace: '  1:   source -> sink',
      attackTrace: '  1:   example',
      advice: 'check input',
    })
  })

  it('preserves no-node and no-findings behavior', () => {
    assert.strictEqual(formatTaintFinding({ desc: 'description' }).line, undefined)
    const calls: any[][] = []
    outputCheckerResultToConsole([], (...args: any[]) => calls.push(args))
    assert.ok(calls.some((args) => args[0] === 'No findings!'))
  })
})

describe('taint finding guards through src/main.ts CLI', function () {
  this.timeout(120000)
  let temp: string

  before(() => {
    temp = fs.mkdtempSync(path.join(root, '.pr88-console-'))
    fs.writeFileSync(
      path.join(temp, 'handler.js'),
      'function readInput() { return "input"; }\nfunction auditSink(value) {}\nconst input = readInput();\nauditSink(input);\n'
    )
    fs.writeFileSync(path.join(temp, 'clean.js'), 'var value = "clean";\n')
    fs.writeFileSync(
      path.join(temp, 'rules.json'),
      JSON.stringify([
        {
          checkerIds: ['taint_flow_js_input'],
          sources: { FuncCallReturnValueTaintSource: [{ fsig: 'readInput' }] },
          sinks: { FuncCallTaintSink: [{ fsig: 'auditSink', args: ['*'] }] },
        },
      ])
    )
    // Exercise real parsing, analysis, console output, and SARIF generation.
    // Only the special runtime finding shapes are injected at the console boundary.
    fs.writeFileSync(
      path.join(temp, 'preload.cjs'),
      `const path = require('path')
const util = require(path.join(process.cwd(), 'src/checker/taint/common-kit/taint-finding-util.ts'))
const Config = require(path.join(process.cwd(), 'src/config.ts'))
const Constant = require(path.join(process.cwd(), 'src/util/constant.ts'))
const original = util.outputCheckerResultToConsole
util.outputCheckerResultToConsole = function (findings, printf) {
  console.log('PR88_CONSOLE_FINDINGS=' + findings.length)
  for (const finding of findings) {
    const scenario = process.env.PR88_CONSOLE_SCENARIO
    if (scenario === 'default') finding.entrypoint = { filePath: Constant.YASA_DEFAULT }
    if (scenario === 'missing') finding.entrypoint = {}
    if (scenario === 'null') finding.entrypoint = { filePath: null }
    if (scenario === 'legacy') finding.entrypoint = { filepath: 'legacy.js' }
    if (scenario === 'undefined-prefix') {
      finding.entrypoint = { filePath: 'undefined_handler.js' }
      Config.maindirPrefix = undefined
    }
    if (scenario === 'object-prefix') {
      finding.entrypoint = { filePath: 'object_handler.js' }
      Config.maindirPrefix = { toString: () => 'object', length: 6 }
    }
    if (scenario === 'locationless') finding.node = { type: 'Identifier', name: 'synthetic' }
    if (scenario === 'printer-undefined') finding.node = { type: 'Identifier', loc: {} }
    if (scenario === 'cache-number') finding.node = { type: 'Identifier', name: 'input', loc: {}, _prettyPrint: 42 }
    delete finding.format
  }
  return original(findings, printf)
}
`
    )
  })

  after(() => {
    if (temp) fs.rmSync(temp, { recursive: true, force: true })
  })

  for (const scenario of [
    'ordinary',
    'clean',
    'default',
    'missing',
    'null',
    'legacy',
    'undefined-prefix',
    'object-prefix',
    'locationless',
    'printer-undefined',
    'cache-number',
  ]) {
    it(`completes console output and writes SARIF: ${scenario}`, () => {
      const report = path.join(temp, `report-${scenario}`)
      const child = spawnSync(
        process.execPath,
        [
          '--require',
          'tsx/cjs',
          '--require',
          path.join(temp, 'preload.cjs'),
          path.join(root, 'src/main.ts'),
          '--sourcePath',
          path.join(temp, scenario === 'clean' ? 'clean.js' : 'handler.js'),
          '--language',
          'javascript',
          '--checkerIds',
          'taint_flow_js_input',
          '--ruleConfigFile',
          path.join(temp, 'rules.json'),
          '--report',
          report,
          '--workerCount',
          '1',
          '--taintTraceOutputStrategy',
          'full',
        ],
        {
          cwd: root,
          env: { ...process.env, PR88_CONSOLE_SCENARIO: scenario },
          encoding: 'utf8',
          timeout: 90000,
          maxBuffer: 8 * 1024 * 1024,
        }
      )
      const output = child.stdout + child.stderr
      assert.ifError(child.error)
      assert.strictEqual(child.status, 0, output)
      assert.ok(!output.includes('TypeError'), output)
      if (scenario === 'clean') {
        const summary = JSON.parse(fs.readFileSync(path.join(report, 'scan_summary.json'), 'utf8'))
        assert.strictEqual(summary.findingCount, 0)
        return
      }
      assert.ok(output.includes('PR88_CONSOLE_FINDINGS=1'), output)
      assert.ok(output.includes('Total-findings : 1'), output)
      const sarif = JSON.parse(fs.readFileSync(path.join(report, 'report.sarif'), 'utf8'))
      assert.strictEqual(sarif.runs[0].results.length, 1)
      if (['default', 'missing', 'null', 'legacy'].includes(scenario)) {
        assert.ok(!output.includes('entrypoint: '), output)
      }
      if (scenario === 'undefined-prefix') assert.ok(output.includes('undefined_handler.js'), output)
      if (scenario === 'object-prefix') assert.ok(output.includes('object_handler.js'), output)
      if (scenario === 'locationless') assert.ok(output.includes('Line unknown: synthetic'), output)
      if (scenario === 'printer-undefined') assert.ok(output.includes('Line unknown: '), output)
      if (scenario === 'cache-number') assert.ok(output.includes('Line unknown: input'), output)
    })
  }
})
