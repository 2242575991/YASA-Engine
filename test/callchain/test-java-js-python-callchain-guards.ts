import * as assert from 'assert'
import { afterEach, beforeEach, describe, it } from 'mocha'

const Config = require('../../src/config')
const Constant = require('../../src/util/constant')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const SourceLine = require('../../src/engine/analyzer/common/source-line')
const JavaCallchainChecker = require('../../src/checker/callchain/java/java-callchain-checker')
const JsCallchainChecker = require('../../src/checker/callchain/js/js-callchain-checker')
const PythonCallchainChecker = require('../../src/checker/callchain/python/python-callchain-checker')

describe('Java, JS, and Python callchain checkers defensive & cycle guards', () => {
  let prevEntryPointMode: unknown
  let prevMaindir: unknown

  beforeEach(() => {
    prevEntryPointMode = Config.entryPointMode
    prevMaindir = Config.maindir
  })

  afterEach(() => {
    Config.entryPointMode = prevEntryPointMode
    Config.maindir = prevMaindir
  })

  it('instantiates Scoped with new and normalizes slash-delimited packageName in JavaCallchainChecker', () => {
    Config.entryPointMode = 'ONLY_CUSTOM'
    const fclos: any = {
      vtype: 'fclos',
      sid: 'runReport',
      ast: {
        node: {
          type: 'FunctionDefinition',
          id: { name: 'runReport' },
          loc: { sourcefile: 'C:\\java\\src\\com\\example\\ReportService.java', start: { line: 10 } },
        },
      },
    }
    const cls: any = {
      vtype: 'class',
      sid: 'ReportService',
      members: new Map([['runReport', fclos]]),
      value: { runReport: fclos },
    }
    fclos.parent = cls
    const examplePkg = { vtype: 'package', members: new Map([['ReportService', cls]]) }
    const comPkg = { vtype: 'package', members: new Map([['example', examplePkg]]) }
    const rootPackages = { vtype: 'package', members: new Map([['com', comPkg]]) }

    const checker = new JavaCallchainChecker(new ResultManager())
    checker.checkerRuleConfigContent = {
      entrypoints: [{ packageName: 'com/example/ReportService', functionName: 'runReport', attribute: 'RPC' }],
    }
    const analyzer: any = {
      topScope: { context: { packages: rootPackages } },
      getCheckerManager: () => ({ Rules: { getRules: () => [] } }),
    }

    assert.doesNotThrow(() => {
      checker.triggerAtStartOfAnalyze(analyzer, null, null, null, null)
    })
    assert.strictEqual(checker.entryPoints.length, 1)
    assert.strictEqual(checker.entryPoints[0].functionName, 'runReport')
    assert.strictEqual(checker.entryPoints[0].scopeVal?.vtype, 'scope')
  })

  it('prevents cyclic _this stack overflow and unmatched fileBegin crash in JsCallchainChecker', () => {
    Config.entryPointMode = 'ONLY_CUSTOM'
    const checker = new JsCallchainChecker(new ResultManager())
    const f1: any = { sid: 'fnA' }
    const f2: any = { sid: 'fnB' }
    f1._this = f2
    f2._this = f1

    assert.doesNotThrow(() => {
      const resolved = checker.getObj(f1)
      assert.strictEqual(resolved, 'fnB')
    })

    checker.checkerRuleConfigContent = {
      entrypoints: [{ filePath: 'nonexistent/script.js', attribute: 'CLI' }],
    }
    const analyzer: any = {
      topScope: { members: new Map(), context: { modules: { members: new Map() } } },
      entryPoints: [],
      getCheckerManager: () => ({ Rules: { getRules: () => [] } }),
    }
    assert.doesNotThrow(() => {
      checker.triggerAtStartOfAnalyze(analyzer, null, null, null, null)
    })
    assert.strictEqual(checker.entryPoints.length, 0)

    checker.entryPoints = [{ filePath: 'src/jobs/sync.js', functionName: 'start', attribute: 'JOB' }]
    checker.resultManager.findings = {
      callchain: [
        {
          entrypoint: { filePath: Constant.YASA_DEFAULT },
          callstackInfo: [{ type: 0, file: 'src\\jobs\\sync.js', function: 'start' }],
        },
      ],
    }
    checker.backfillEntrypoints(Constant)
    assert.strictEqual(checker.resultManager.findings.callchain[0].entrypoint.filePath, 'src/jobs/sync.js')
  })

  it('revives fregex-only sink rules and prevents cyclic _this overflow in PythonCallchainChecker', () => {
    const rm = new ResultManager()
    const checker = new PythonCallchainChecker(rm)

    const p1: any = { sid: 'pyA' }
    const p2: any = { sid: 'pyB' }
    p1._this = p2
    p2._this = p1
    assert.strictEqual(checker.getObj(p1), 'pyB')

    checker.checkerRuleConfigContent = {
      sinks: {
        FuncCallTaintSink: [{ fregex: '^subprocess\\.(Popen|run)$', attribute: 'CMD' }],
      },
    }
    const fakeAnalyzer = {
      sourceCodeCache: new Map([['C:/py/task.py', ['import subprocess', 'def go():', '    subprocess.Popen(cmd)']]]),
    }
    SourceLine.setGlobalAnalyzer(fakeAnalyzer)

    const callerFclos = {
      vtype: 'fclos',
      sid: 'go',
      qid: 'task.go',
      ast: { node: { id: { name: 'go' }, loc: { sourcefile: 'C:/py/task.py', start: { line: 2, column: 0 } } } },
    }
    const sinkFclos = {
      vtype: 'fclos',
      sid: 'Popen',
      qid: 'subprocess.Popen',
    }
    const callNode = {
      type: 'CallExpression',
      callee: { type: 'MemberAccess', object: { name: 'subprocess' }, property: { name: 'Popen' } },
      loc: { sourcefile: 'C:/py/task.py', start: { line: 3, column: 4 }, end: { line: 3, column: 25 } },
    }
    const state = {
      callstack: [callerFclos],
      callsites: [
        {
          code: 'go()',
          nodeHash: 'py-nh-1',
          loc: { sourcefile: 'C:/py/task.py', start: { line: 2, column: 0 } },
        },
      ],
    }

    checker.checkByFieldMatch(callNode, sinkFclos, { args: [] } as any, state)
    const findings = rm.getFindings()?.callchain || []
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(findings[0].sinkRule, '^subprocess\\.(Popen|run)$')
  })

  it('resolves PythonCallchainChecker fileBegin entrypoints with path.join and { uuid } fileManager entries', () => {
    Config.entryPointMode = 'ONLY_CUSTOM'
    Config.maindir = 'C:\\pyrepo'

    const compileUnitSym = {
      ast: {
        node: {
          type: 'CompileUnit',
          loc: { sourcefile: 'C:\\pyrepo\\tools\\migrate.py' },
        },
      },
    }
    const symbolTable = new Map<string, unknown>([['cu-uuid-7', compileUnitSym]])
    const fileManager = { 'c:/pyrepo/tools/migrate.py': { uuid: 'cu-uuid-7' } }

    const checker = new PythonCallchainChecker(new ResultManager())
    checker.checkerRuleConfigContent = {
      entrypoints: [{ filePath: 'tools/migrate.py', attribute: 'CLI' }],
    }
    checker.prepareEntryPoints({ symbolTable }, 'C:\\pyrepo', {}, fileManager)
    assert.strictEqual(checker.entryPoints.length, 1)
    assert.strictEqual(checker.entryPoints[0].filePath, 'C:\\pyrepo\\tools\\migrate.py')
  })
})
