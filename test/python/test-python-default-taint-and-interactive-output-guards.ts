import * as assert from 'assert'
import { afterEach, beforeEach, describe, it } from 'mocha'

const Config = require('../../src/config')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const PythonDefaultTaintChecker = require('../../src/checker/taint/python/python-default-taint-checker')
const InteractiveOutputStrategy = require('../../src/checker/common/output/interactive-output-strategy')

describe('PythonDefaultTaintChecker and InteractiveOutputStrategy defensive guards', () => {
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

  it('filters null-AST closures, matches cross-platform fclos paths, and resets entryPoints across calls', () => {
    Config.entryPointMode = 'ONLY_CUSTOM'
    Config.maindir = 'C:\\repo'

    const validDef = {
      type: 'FunctionDefinition',
      id: { name: 'runJob' },
      loc: { sourcefile: 'C:\\repo\\app\\worker.py', start: { line: 8 }, end: { line: 16 } },
    }
    const validFclos = {
      vtype: 'fclos',
      sid: 'runJob',
      ast: { node: validDef, fdef: validDef },
    }
    const brokenFclos = {
      vtype: 'fclos',
      sid: 'brokenJob',
      ast: { node: null, fdef: null },
    }
    const moduleManager = {
      _field: {
        workerMod: {
          vtype: 'scope',
          _field: {
            runJob: validFclos,
            brokenJob: brokenFclos,
          },
        },
      },
    }

    const checker = new PythonDefaultTaintChecker(new ResultManager())
    checker.checkerRuleConfigContent = {
      entrypoints: [
        { filePath: 'app/worker.py', functionName: 'runJob', attribute: 'custom' },
        { filePath: 'app/worker.py', functionName: 'brokenJob', attribute: 'custom' },
      ],
    }

    checker.prepareEntryPoints({ symbolTable: new Map() }, 'C:\\repo', moduleManager, {})
    assert.strictEqual(checker.entryPoints.length, 1)
    assert.strictEqual(checker.entryPoints[0].functionName, 'runJob')

    checker.prepareEntryPoints({ symbolTable: new Map() }, 'C:\\repo', moduleManager, {})
    assert.strictEqual(checker.entryPoints.length, 1)
  })

  it('resolves fileBegin entrypoints when Config.maindir lacks trailing slash and fileManager stores { uuid } wrappers', () => {
    Config.entryPointMode = 'ONLY_CUSTOM'
    Config.maindir = 'C:\\repo'

    const compileUnitSym = {
      ast: {
        node: {
          type: 'CompileUnit',
          loc: { sourcefile: 'C:\\repo\\jobs\\daily.py' },
        },
      },
    }
    const symbolTable = new Map<string, unknown>([['py-file-uuid-1', compileUnitSym]])
    const fileManager = {
      'c:/repo/jobs/daily.py': { uuid: 'py-file-uuid-1' },
    }

    const checker = new PythonDefaultTaintChecker(new ResultManager())
    checker.checkerRuleConfigContent = {
      entrypoints: [{ filePath: 'jobs/daily.py', attribute: 'batch-script' }],
    }

    checker.prepareEntryPoints({ symbolTable }, 'C:\\repo', {}, fileManager)
    assert.strictEqual(checker.entryPoints.length, 1)
    assert.strictEqual(checker.entryPoints[0].filePath, 'C:\\repo\\jobs\\daily.py')
  })

  it('guards InteractiveOutputStrategy against nullish resultManager and non-iterable finding buckets', () => {
    const strategy = new InteractiveOutputStrategy()
    assert.deepStrictEqual(strategy.outputFindings(null as any, '', {}, null), { body: '' })
    assert.deepStrictEqual(
      strategy.outputFindings({ getFindings: () => ({ interactive: 123 as any }) } as any, '', {}, null),
      { body: '' }
    )
    assert.deepStrictEqual(
      strategy.outputFindings(
        {
          getFindings: () => ({
            interactive: [
              { output: 'nodeA->nodeB' },
              { output: '' },
              null,
              { output: 'nodeA->nodeB' },
              { output: 'nodeB->nodeC' },
            ],
          }),
        } as any,
        '',
        {},
        null
      ),
      { body: 'nodeA->nodeB,nodeB->nodeC' }
    )
  })
})
