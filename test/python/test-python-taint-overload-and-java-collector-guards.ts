import * as assert from 'assert'
import { describe, it, beforeEach, afterEach } from 'mocha'

const Config = require('../../src/config')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const PythonTaintChecker = require('../../src/checker/taint/python/python-taint-checker')
const { getJavaLogicalEntrypointKey } = require('../../src/checker/taint/java/java-entrypoint-finding-collector')

describe('PythonTaintChecker overload ast wrapper / fileBegin paths & Java logical entrypoint key guards', function () {
  let prevEntryPointMode: unknown
  let prevMaindir: unknown

  beforeEach(function () {
    prevEntryPointMode = Config.entryPointMode
    prevMaindir = Config.maindir
  })

  afterEach(function () {
    Config.entryPointMode = prevEntryPointMode
    Config.maindir = prevMaindir
  })

  it('preserves { node, fdef } AstRef wrapper when cloning line-matched overloaded Python entrypoints', function () {
    Config.entryPointMode = 'ONLY_CUSTOM'
    Config.maindir = 'C:\\repo'

    const primaryDef = {
      type: 'FunctionDefinition',
      id: { name: 'dispatch' },
      loc: { sourcefile: 'C:\\repo\\app\\routes.py', start: { line: 10 }, end: { line: 18 } },
    }
    const overloadDef = {
      type: 'FunctionDefinition',
      id: { name: 'dispatch' },
      loc: { sourcefile: 'C:\\repo\\app\\routes.py', start: { line: 24 }, end: { line: 34 } },
    }
    const fclos = {
      vtype: 'fclos',
      sid: 'dispatch',
      ast: { node: primaryDef, fdef: primaryDef },
      overloaded: [overloadDef],
    }
    const moduleManager = {
      _field: {
        routesMod: {
          vtype: 'scope',
          _field: { dispatch: fclos },
        },
      },
    }

    const checker = new PythonTaintChecker(new ResultManager())
    checker.checkerRuleConfigContent = {
      entrypoints: [
        {
          filePath: 'app/routes.py',
          functionName: 'dispatch',
          funcLocStart: 24,
          funcLocEnd: 34,
          attribute: 'overload-route',
        },
      ],
    }

    checker.prepareEntryPoints({ symbolTable: new Map() }, 'C:\\repo', moduleManager, {})
    assert.strictEqual(checker.entryPoints.length, 1)
    const epSym = checker.entryPoints[0].entryPointSymVal
    assert.ok(epSym.ast.node, 'expected cloned.ast.node to remain defined on overloaded entrypoint')
    assert.ok(epSym.ast.fdef, 'expected cloned.ast.fdef to remain defined on overloaded entrypoint')
    assert.strictEqual(epSym.ast.node.loc.start.line, 24)
    assert.strictEqual(epSym.ast.fdef.loc.start.line, 24)
  })

  it('resolves fileBegin custom entrypoints when maindir lacks trailing separator and fileManager uses { uuid } entries', function () {
    Config.entryPointMode = 'ONLY_CUSTOM'
    Config.maindir = 'C:\\repo' // no trailing slash!

    const compileUnitSym = {
      ast: {
        node: {
          type: 'CompileUnit',
          loc: { sourcefile: 'C:\\repo\\scripts\\job.py' },
        },
      },
    }
    const symbolTable = new Map<string, unknown>([['file-uuid-9', compileUnitSym]])
    const fileManager = {
      'c:/repo/scripts/job.py': { uuid: 'file-uuid-9' },
    }

    const checker = new PythonTaintChecker(new ResultManager())
    checker.checkerRuleConfigContent = {
      entrypoints: [{ filePath: 'scripts/job.py', attribute: 'custom-script' }],
    }

    checker.prepareEntryPoints({ symbolTable }, 'C:\\repo', {}, fileManager)
    assert.strictEqual(checker.entryPoints.length, 1)
    assert.strictEqual(checker.entryPoints[0].filePath, 'C:\\repo\\scripts\\job.py')
  })

  it('normalizes Windows paths and falls back to ast.fdef.loc in getJavaLogicalEntrypointKey', function () {
    const winEp = {
      functionName: 'queryOrder',
      type: 'funCall',
      attribute: 'Spring',
      entryPointSymVal: {
        ast: {
          fdef: {
            loc: {
              sourcefile: 'c:\\workspace\\mall\\OrderController.java',
              start: { line: 42 },
              end: { line: 68 },
            },
          },
        },
      },
    }
    const posixEp = {
      filePath: 'C:/workspace/mall/OrderController.java',
      functionName: 'queryOrder',
      type: 'funCall',
      funcLocStart: 42,
      funcLocEnd: 68,
      attribute: 'Spring',
    }

    assert.strictEqual(getJavaLogicalEntrypointKey(winEp), getJavaLogicalEntrypointKey(posixEp))
  })

  it('tolerates nullish analyzer/topScope in PythonTaintChecker without throwing', function () {
    const checker = new PythonTaintChecker(new ResultManager())
    assert.doesNotThrow(() => {
      checker.triggerAtStartOfAnalyze(null, null, null, null, null)
      checker.triggerAtStartOfAnalyze({ topScope: {} }, null, null, null, null)
    })
  })
})
