import * as assert from 'assert'
import * as crypto from 'crypto'
import * as fs from 'fs'
import * as path from 'path'
import { spawnSync } from 'child_process'
import { describe, it, afterEach, beforeEach } from 'mocha'
import {
  CHECKER_ID,
  DEFAULT_RULE,
  scanPythonLdapRedirect,
  type PythonNode,
} from '../../src/checker/taint/python/python-ldap-redirect-guards'

const Config = require('../../src/config')
const Checker = require('../../src/checker/taint/python/python-ldap-redirect-guard-checker')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const Output = require('../../src/checker/common/output/taint-output-strategy')
const CheckerManager = require('../../src/engine/analyzer/common/checker-manager')

const root = path.resolve(__dirname, '../..')
const fixtureDir = path.join(__dirname, 'python-ldap-redirect-guard-cases')
const fixtureFile = path.join(fixtureDir, 'cases.py')
const ruleFile = path.join(root, 'resource/example-rule-config/rule_config_python_ldap_redirect_guard.json')
const artifacts = path.join(root, 'logs/pr58-validation-artifacts')
const snapshot = JSON.parse(fs.readFileSync(path.join(fixtureDir, 'cases.uast.json'), 'utf8'))

/** Only locations and parser default metadata were compacted in this real UAST. */
function restore(value: any, file: string, counter = { value: 0 }): any {
  if (Array.isArray(value)) return value.map((item) => restore(item, file, counter))
  if (!value || typeof value !== 'object') return value
  const result: Record<string, any> = {}
  for (const [key, child] of Object.entries(value)) {
    if (key === 'loc') {
      const [line, column, endLine, endColumn] = child as number[]
      result.loc = { sourcefile: file, start: { line, column }, end: { line: endLine, column: endColumn } }
    } else result[key] = restore(child, file, counter)
  }
  if (result.type) result._meta = { nodehash: `pr58-${++counter.value}` }
  return result
}

function ast(): PythonNode {
  return restore(snapshot.ast, fixtureFile)
}

function run(ruleConfigFile = '', tree = ast()): any {
  Config.analyzer = 'PythonAnalyzer'
  Config.ruleConfigFile = ruleConfigFile
  Config.maindir = fixtureDir
  Config.maindirPrefix = fixtureDir
  const results = new ResultManager()
  const checker = new Checker(results)
  checker.triggerAtStartOfAnalyze({ fileManager: { [fixtureFile]: { astNode: tree } } })
  return new Output().getTaintFlowAsSarif(results.getFindings().taintflow ?? [], [])
}

describe('Python LDAP, XPath and redirect guard checker (portable UAST)', function () {
  let saved: Record<string, unknown>
  beforeEach(function () {
    saved = Object.fromEntries(
      ['analyzer', 'ruleConfigFile', 'maindir', 'maindirPrefix', 'taintTraceOutputStrategy'].map((key) => [
        key,
        Config[key],
      ])
    )
    Config.taintTraceOutputStrategy = 'full'
    fs.mkdirSync(artifacts, { recursive: true })
  })
  afterEach(function () {
    Object.assign(Config, saved)
  })

  it('pins the snapshot to the Python source and uast4py release', function () {
    assert.strictEqual(snapshot.parser, 'uast4py v0.2.22')
    assert.strictEqual(
      snapshot.sourceSha256,
      crypto.createHash('sha256').update(fs.readFileSync(fixtureFile, 'utf8').replace(/\r\n/g, '\n')).digest('hex')
    )
  })

  it('keeps the built-in rules exactly identical to the example configuration', function () {
    assert.deepStrictEqual(JSON.parse(fs.readFileSync(ruleFile, 'utf8')), [DEFAULT_RULE])
  })

  it('registers at the required anchor and stays out of all default packs', function () {
    const checkers = JSON.parse(fs.readFileSync(path.join(root, 'resource/checker/checker-config.json'), 'utf8'))
    const index = checkers.findIndex((checker: any) => checker.checkerId === CHECKER_ID)
    assert.ok(index > 0)
    assert.strictEqual(checkers[index - 1].checkerId, 'taint_flow_python_skill_script_input')
    assert.strictEqual(
      CheckerManager.prototype.loadCheckerConfigAsMap().get(CHECKER_ID).checkerPath,
      'checker/taint/python/python-ldap-redirect-guard-checker.ts'
    )
    assert.ok(
      !fs.readFileSync(path.join(root, 'resource/checker/checker-pack-config.json'), 'utf8').includes(CHECKER_ID)
    )
  })

  for (const fn of ast().body.filter((node: PythonNode) => node.type === 'FunctionDefinition')) {
    it(`${fn.id.name}: ${fn.id.name.startsWith('bad_') ? 1 : 0} finding(s)`, function () {
      const found = scanPythonLdapRedirect(ast()).filter(
        (finding) => finding.node.loc.start.line >= fn.loc.start.line && finding.node.loc.end.line <= fn.loc.end.line
      )
      assert.strictEqual(found.length, Number(fn.id.name.startsWith('bad_')))
      for (const finding of found) assert.ok(finding.source.loc.start.line <= finding.node.loc.start.line)
    })
  }

  it('produces exactly equal fallback and explicit-rule SARIF 2.1.0, including traces', function () {
    const fallback = run()
    const explicit = run(ruleFile)
    assert.deepStrictEqual(explicit, fallback)
    // Repeated fallback after explicit loading must not inherit cached rules.
    assert.deepStrictEqual(run(), fallback)
    assert.strictEqual(fallback.version, '2.1.0')
    assert.strictEqual(fallback.runs[0].results.length, 51)
    const cwes = new Set<string>()
    for (const result of fallback.runs[0].results) {
      cwes.add(result.sinkInfo.sinkAttribute[0])
      const trace = result.codeFlows[0].threadFlows[0].locations
      assert.strictEqual(trace.length, 2)
      assert.ok(trace[0].location.physicalLocation.region.snippet.text.includes('SOURCE:'))
      assert.ok(trace[1].location.physicalLocation.region.snippet.text.includes('SINK:'))
      for (const step of trace) assert.ok(step.location.physicalLocation.region.startLine > 0)
    }
    assert.deepStrictEqual([...cwes].sort(), ['CWE-601', 'CWE-643', 'CWE-90'])
    fs.writeFileSync(path.join(artifacts, 'portable-fallback.sarif'), JSON.stringify(fallback, null, 2))
    fs.writeFileSync(path.join(artifacts, 'portable-explicit.sarif'), JSON.stringify(explicit, null, 2))
  })

  it('honors an explicit empty sink configuration and then restores built-in behavior', function () {
    const emptyRules = path.join(artifacts, 'empty-rules.json')
    fs.writeFileSync(emptyRules, JSON.stringify([{ checkerIds: [CHECKER_ID], sinks: { FuncCallTaintSink: [] } }]))
    assert.deepStrictEqual(run(emptyRules).runs[0].results, [])
    assert.strictEqual(run().runs[0].results.length, 51)
  })

  it('does not cap findings at ten or another small per-function quota', function () {
    const tree = ast()
    const fn = tree.body.find((node: PythonNode) => node.id?.name === 'bad_flask')
    fn.body.body = Array.from({ length: 160 }, (_, index) => {
      const statement = JSON.parse(JSON.stringify(fn.body.body[0]))
      statement.type = 'ExpressionStatement'
      statement.expression = statement.argument
      delete statement.argument
      statement.expression.loc.start.line = 1000 + index
      statement.expression.loc.end.line = 1000 + index
      return statement
    })
    tree.body = tree.body.filter((node: PythonNode) => node.type !== 'FunctionDefinition' || node === fn)
    assert.strictEqual(scanPythonLdapRedirect(tree).length, 160)
  })

  it('stays inactive for a different analyzer', function () {
    Config.ruleConfigFile = ''
    Config.analyzer = 'JavaAnalyzer'
    const results = new ResultManager()
    new Checker(results).triggerAtStartOfAnalyze({ fileManager: { [fixtureFile]: { astNode: ast() } } })
    assert.deepStrictEqual(results.getFindings(), {})
  })

  it('revisits a guarded loop sink when reassignment invalidates its proof on a back edge', function () {
    const tree = ast()
    const fn = tree.body.find((node: PythonNode) => node.id?.name === 'bad_guard_reassigned')
    const branch = fn.body.body[0]
    const [assignment, returned] = branch.consequent.body
    branch.consequent.body = [
      {
        type: 'WhileStatement',
        test: { type: 'Identifier', name: 'flag' },
        body: {
          type: 'ScopedStatement',
          body: [{ type: 'ExpressionStatement', expression: returned.argument }, assignment],
        },
      },
    ]
    tree.body = tree.body.filter((node: PythonNode) => node.type !== 'FunctionDefinition' || node === fn)
    assert.strictEqual(scanPythonLdapRedirect(tree).length, 1)
  })

  it('matches both live uast4py CLI modes and the portable findings exactly', function () {
    if (process.env.YASA_LDAP_REDIRECT_LIVE !== '1') this.skip()
    this.timeout(540000)
    assert.ok(process.env.YASA_UAST_SDK, 'YASA_UAST_SDK must point to the live uast4py binary or SDK directory')
    assert.ok(process.execArgv.length, 'launch Node with --require tsx/cjs (or its absolute loader path)')
    const reports: any[] = []
    for (const mode of ['fallback', 'explicit']) {
      const reportDir = path.join(artifacts, `live-${mode}`)
      const args = [
        ...process.execArgv,
        path.join(root, 'src/main.ts'),
        fixtureDir,
        '--language',
        'python',
        '--analyzer',
        'PythonAnalyzer',
        '--checkerIds',
        CHECKER_ID,
        '--uastSDKPath',
        process.env.YASA_UAST_SDK!,
        '--report',
        reportDir,
        '--intermediate-dir',
        path.join(reportDir, 'intermediate'),
        ...(mode === 'explicit' ? ['--ruleConfigFile', ruleFile] : []),
      ]
      const child = spawnSync(process.execPath, args, {
        cwd: root,
        encoding: 'utf8',
        timeout: 240000,
        maxBuffer: 16 * 1024 * 1024,
      })
      fs.writeFileSync(path.join(artifacts, `live-${mode}.log`), `${child.stdout ?? ''}\n${child.stderr ?? ''}`)
      assert.ifError(child.error)
      assert.strictEqual(child.status, 0, `live ${mode} failed; see logs/pr58-validation-artifacts/live-${mode}.log`)
      reports.push(JSON.parse(fs.readFileSync(path.join(reportDir, 'report.sarif'), 'utf8')))
    }
    assert.strictEqual(reports[0].version, '2.1.0')
    assert.deepStrictEqual(reports[1], reports[0], 'full live SARIF must be identical between rule-loading modes')
    const signatures = (report: any): string[] =>
      report.runs[0].results
        .map((result: any) =>
          JSON.stringify({
            sink: result.sinkInfo,
            line: result.locations[0].physicalLocation.region.startLine,
            source: result.codeFlows[0].threadFlows[0].locations[0].location.physicalLocation.region.startLine,
          })
        )
        .sort()
    assert.deepStrictEqual(
      signatures(reports[0]),
      signatures(run()),
      'live and portable cases must have the same source/sink/CWE/domain signatures'
    )
    assert.strictEqual(reports[0].runs[0].results.length, 51)
  })
})
