import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'

const Constant = require('../../src/util/constant')
const { Graph } = require('../../src/util/graph')
const SourceLine = require('../../src/engine/analyzer/common/source-line')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const EntrypointUtil = require('../../src/checker/antql/util/entrypoint-util')
const AntqlGetBaseClass = require('../../src/checker/antql/rules/antql-getbaseclass')
const AntqlGetSubClass = require('../../src/checker/antql/rules/antql-getsubclass')
const AntQLGetDefinition = require('../../src/checker/antql/rules/antql-getdefinition')
const AntQLHasFlow = require('../../src/checker/antql/rules/antql-hasflow')
const AntQLHasFunctionCall = require('../../src/checker/antql/rules/antql-hasfunctioncall')
const AntQLHasProperty = require('../../src/checker/antql/rules/antql-hasproperty')

describe('AntQL entrypoint-util and rule checkers wildcard, collision, and null guards', function () {
  it('preserves multiple fileBegin entrypoints without collapsing them into empty key ""', function () {
    const epA = {
      type: Constant.ENGIN_START_FILE_BEGIN,
      filePath: '/repo/a.py',
      attribute: 'FileEntryPointByLoc',
      entryPointSymVal: {},
    }
    const epB = {
      type: Constant.ENGIN_START_FILE_BEGIN,
      filePath: '/repo/b.py',
      attribute: 'FileEntryPointByLoc',
      entryPointSymVal: {},
    }
    const epFn = {
      type: Constant.ENGIN_START_FUNCALL,
      filePath: '/repo/c.py',
      functionName: 'run',
      entryPointSymVal: {
        ast: {
          fdef: {
            loc: { sourcefile: '/repo/c.py', start: { line: 10, column: 0 }, end: { line: 20, column: 0 } },
          },
        },
      },
    }

    const merged = EntrypointUtil.mergeEntryPoints([epA, epB], [epFn])
    assert.strictEqual(merged.size, 3)
  })

  it('extracts rightmost non-wildcard keyword in AntQLHasFunctionCall and AntQLHasProperty', function () {
    const fileA = '/virtual/db_a.js'
    const fileB = '/virtual/db_b.js'
    const prevGlobalAnalyzer = SourceLine.getGlobalAnalyzer()
    try {
      const symbolTable = new Map<string, unknown>([
        ['uuid-a', { ast: { node: { type: 'CompileUnit', loc: { sourcefile: fileA } } } }],
        ['uuid-b', { ast: { node: { type: 'CompileUnit', loc: { sourcefile: fileB } } } }],
      ])
      const analyzer: Record<string, any> = {
        entryPoints: [],
        ainfo: { callgraph: new Graph() },
        fileManager: { [fileA]: 'uuid-a', [fileB]: 'uuid-b' },
        symbolTable,
        sourceCodeCache: new Map<string, string[]>([
          [fileA, ['const conn = mysql.createConnection(cfg); conn.query(sql);']],
          [fileB, ['const conn = mysql.createConnection(cfg2); conn.execute(sql);']],
        ]),
      }
      SourceLine.setGlobalAnalyzer(analyzer)

      const fnChecker = new AntQLHasFunctionCall(new ResultManager())
      fnChecker.handleInput(['mysql.createConnection.*'])
      fnChecker.triggerAtStartOfAnalyze(analyzer, null, null, null, null)
      // Both fileBegin entrypoints containing `createConnection` must be collected (not 0 from searching `*`, and not 1 from key `""` collision!)
      assert.strictEqual(analyzer.entryPoints.length, 2)

      const propChecker = new AntQLHasProperty(new ResultManager())
      propChecker.handleInput(['mysql.createConnection.**'])
      propChecker.triggerAtStartOfAnalyze(analyzer, null, null, null, null)
      assert.strictEqual(analyzer.entryPoints.length, 2)
    } finally {
      SourceLine.setGlobalAnalyzer(prevGlobalAnalyzer)
    }
  })

  it('tolerates undefined mng, uninitialized input, nullish callstack, and unresolved class QIDs across all 6 AntQL checkers', function () {
    assert.doesNotThrow(() => {
      const c1 = new AntqlGetBaseClass(undefined)
      c1.handleInput(null as any)
      c1.triggerAtEndOfNode(null, null, { type: 'ClassDefinition' }, null, { val: { super: { vtype: 'class' } } })
      c1.handleOutput()
      assert.strictEqual(c1.classToBaseMap.size, 0)

      const c2 = new AntqlGetSubClass(undefined)
      c2.handleInput(null as any)
      c2.triggerAtEndOfNode(null, null, { type: 'ClassDefinition' }, null, { val: { super: {} } })
      c2.handleOutput()
      assert.strictEqual(c2.baseToSubClassMap.size, 0)

      const c3 = new AntQLGetDefinition(undefined)
      c3.handleInput(null as any)
      c3.triggerAtStartOfAnalyze(null, null, null, null, null)
      c3.handleOutput()

      const c4 = new AntQLHasFunctionCall(undefined)
      c4.handleOutput()
      c4.triggerAtFunctionCallBefore(null, null, null, null, undefined)

      const c5 = new AntQLHasProperty(undefined)
      c5.handleOutput()
      c5.triggerAtEndOfNode(null, null, { type: 'Identifier' }, null, undefined)

      const c6 = new AntQLHasFlow(undefined)
      c6.handleInput(['/repo/a.js:1:0:1:5', '/repo/a.js:2:0:2:8'])
      c6.sourceSymbol['/repo/a.js:1:0:1:5'] = { value: {} } // symbol without `.taint`
      c6.checkIsSink(
        {
          type: 'Identifier',
          loc: { sourcefile: '/repo/a.js', start: { line: 2, column: 0 }, end: { line: 2, column: 9 } },
        },
        {},
        null,
        undefined // missing state / callstack
      )
      c6.handleOutput()
    })
  })

  it('records valid class hierarchy relationships in AntqlGetSubClass without undefined pollution', function () {
    const rm = new ResultManager()
    const subChecker = new AntqlGetSubClass(rm)
    subChecker.triggerAtEndOfNode(
      null,
      null,
      {
        type: 'ClassDefinition',
        loc: { sourcefile: 'views.py', start: { line: 1, column: 0 }, end: { line: 5, column: 0 } },
      },
      null,
      {
        val: {
          qid: 'app/views/AdminView',
          super: { qid: 'flask/views/View' },
        },
      }
    )
    subChecker.handleInput(['flask.views.View', 'true'])
    subChecker.handleOutput()
    const findings = rm.getFindings().interactive || []
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(findings[0].output, 'app.views.AdminView')
  })
})
