import * as assert from 'assert'
import { beforeEach, describe, it } from 'mocha'

const UrfaveCliChecker = require('../../src/checker/taint/go/urfave-cli-checker')
const SyncOnceDoChecker = require('../../src/checker/taint/go/sync-once-do-checker')

function makeGoClos(name: string, line: number, circularLoc = false): any {
  const loc: any = {
    sourcefile: '/repo/cmd/app/main.go',
    start: { line, column: 1 },
    end: { line: line + 4, column: 1 },
  }
  if (circularLoc) {
    loc.self = loc
  }
  const fdef = {
    type: 'FunctionDefinition',
    id: { name },
    parameters: [],
    loc,
  }
  return {
    vtype: 'fclos',
    sid: name,
    qid: `cmd/app.${name}`,
    ast: { node: fdef, fdef },
  }
}

describe('Go urfave/cli and sync.Once.Do built-in checkers: v2/v3, union closures, and null guards', () => {
  describe('urfaveCliChecker', () => {
    let checker: any

    beforeEach(() => {
      checker = new UrfaveCliChecker({})
      checker.triggerAtSymbolInterpretOfEntryPointAfter({}, {}, {}, {}, { entryPoint: { functionName: 'main' } })
    })

    it('supports urfave/cli/v2 App & Command Action/Before/After, unwraps union closures, and handles circular/missing node.right.loc', () => {
      assert.doesNotThrow(() => {
        checker.triggerAtAssignment({}, {}, {}, {}, null)
        checker.triggerAtAssignment({}, {}, {}, {}, { lvalue: null, rvalue: null })
      })

      const runProd = makeGoClos('runProdAction', 20, true)
      const runDry = makeGoClos('runDryAction', 20, true)
      const unionAction: any = { vtype: 'union', value: [runProd, { vtype: 'undefine' }, runDry] }
      unionAction.value.push(unionAction)

      const analyzer: any = {}
      checker.triggerAtAssignment(
        analyzer,
        {},
        { type: 'AssignmentExpression' }, // missing node.right.loc
        {},
        {
          lvalue: {
            object: { qid: 'github.com/urfave/cli/v2.Command<instance_1>' },
            property: { name: 'Action' },
          },
          rvalue: unionAction,
        }
      )

      assert.strictEqual(Array.isArray(analyzer.entryPoints), true)
      assert.strictEqual(analyzer.entryPoints.length, 2)
    })
  })

  describe('syncOnceDoChecker', () => {
    let checker: any

    beforeEach(() => {
      checker = new SyncOnceDoChecker({})
      checker.triggerAtSymbolInterpretOfEntryPointAfter({}, {}, {}, {}, { entryPoint: { functionName: 'main' } })
    })

    it('survives undefined fclos, missing node.loc, and unwraps UnionValue closures in sync.Once.Do', () => {
      const executed: string[] = []
      const analyzer = {
        processAndCallFuncDef: (_sc: any, _fdef: any, fClos: any) => {
          executed.push(fClos.sid)
        },
      }

      assert.doesNotThrow(() => {
        checker.triggerAtFunctionCallBefore(analyzer, {}, {}, {}, null as any)
        checker.triggerAtFunctionCallBefore(analyzer, {}, {}, {}, { fclos: undefined, callInfo: undefined })
      })

      const initA = makeGoClos('initPoolA', 50, true)
      const initB = makeGoClos('initPoolB', 50, true)
      const unionInit = { vtype: 'union', value: new Set([initA, initB]) }

      // Call without node.loc or node.arguments
      checker.triggerAtFunctionCallBefore(
        analyzer,
        {},
        {},
        {},
        {
          fclos: { qid: 'sync.Once<instance_1>.Do' },
          callInfo: { callArgs: { args: [{ index: 0, value: unionInit }] } } as any,
        }
      )

      assert.deepStrictEqual(executed, ['initPoolA', 'initPoolB'])

      // Second identical call before main reset executes 0 times (once-only guarantee)
      checker.triggerAtFunctionCallBefore(
        analyzer,
        {},
        {},
        {},
        {
          fclos: { qid: 'sync.Once<instance_1>.Do' },
          callInfo: { callArgs: { args: [{ index: 0, value: unionInit }] } } as any,
        }
      )
      assert.deepStrictEqual(executed, ['initPoolA', 'initPoolB'])
    })
  })
})
