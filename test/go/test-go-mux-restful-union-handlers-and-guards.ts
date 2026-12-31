import * as assert from 'assert'
import { beforeEach, describe, it } from 'mocha'

const MuxEntryPointCollectChecker = require('../../src/checker/taint/go/gorilla-mux-entrypoint-collect-checker')
const RestfulEntrypointCollectChecker = require('../../src/checker/taint/go/restful-entrypoint-collect-checker')
const IntroduceTaint = require('../../src/checker/taint/common-kit/source-util')

function makeGoHandlerFclos(name: string, line: number, circularLoc = false): any {
  const loc: any = {
    sourcefile: '/repo/internal/api/routes.go',
    start: { line, column: 1 },
    end: { line: line + 4, column: 1 },
  }
  if (circularLoc) {
    loc.parent = loc
  }
  const node = {
    type: 'FunctionDefinition',
    id: { name },
    parameters: [],
    loc,
  }
  return {
    vtype: 'fclos',
    sid: name,
    qid: `app/api.${name}`,
    ast: { node, fdef: node },
  }
}

describe('Gorilla Mux and go-restful entrypoint collectors: union handlers and null guards', () => {
  describe('MuxEntryPointCollectChecker', () => {
    let checker: any

    beforeEach(() => {
      checker = new MuxEntryPointCollectChecker({})
      checker.triggerAtSymbolInterpretOfEntryPointAfter({}, {}, {}, {}, { entryPoint: { functionName: 'main' } })
    })

    it('survives missing info.entryPoint and malformed fclos without ast.node', () => {
      assert.doesNotThrow(() => {
        checker.triggerAtSymbolInterpretOfEntryPointAfter({}, {}, {}, {}, {})
        checker.triggerAtSymbolInterpretOfEntryPointAfter({}, {}, {}, {}, null)
        checker.triggerAtFunctionCallBefore({}, {}, {}, {}, null)
      })

      const callee = {
        object: { qid: '<global>.packageManager.github.com/gorilla/mux.NewRouter()' },
        property: { name: 'HandleFunc' },
      }
      const analyzer: any = {}
      assert.doesNotThrow(() => {
        checker.collectRouteRegistry(
          {},
          callee,
          [{ vtype: 'fclos' }, { vtype: 'fclos', ast: {} }, null, undefined],
          {},
          { analyzer, state: {} }
        )
      })
    })

    it('unwraps nested/cyclic union handlers, supports Subrouter/Route HandlerFunc, and handles circular loc', () => {
      const origIntro = IntroduceTaint.introduceFuncArgTaintBySelfCollection
      const tainted: Array<{ sid: string; idx: string }> = []
      IntroduceTaint.introduceFuncArgTaintBySelfCollection = (fn: any, _st: any, _an: any, idx: string) => {
        tainted.push({ sid: fn.sid, idx })
      }
      try {
        const h1 = makeGoHandlerFclos('ServeProd', 20, true)
        const h2 = makeGoHandlerFclos('ServeCanary', 20, true)
        const unionHandler: any = { vtype: 'union', value: [h1, { vtype: 'undefine' }] }
        const outerUnion: any = { vtype: 'union', value: new Set([unionHandler, h2]) }
        unionHandler.value.push(outerUnion) // cycle

        const subrouterCallee = {
          object: { qid: 'github.com/gorilla/mux.Route<instance_1>' },
          property: { name: 'HandlerFunc' },
        }
        const analyzer: any = {}
        checker.collectRouteRegistry({}, subrouterCallee, [outerUnion], {}, { analyzer, state: {} })

        assert.strictEqual(Array.isArray(analyzer.entryPoints), true)
        assert.strictEqual(analyzer.entryPoints.length, 2)
        assert.deepStrictEqual(
          tainted.map((t) => `${t.sid}:${t.idx}`),
          ['ServeProd:1:', 'ServeCanary:1:']
        )

        // Duplicate call before main reset is deduplicated
        checker.collectRouteRegistry({}, subrouterCallee, [outerUnion], {}, { analyzer, state: {} })
        assert.strictEqual(analyzer.entryPoints.length, 2)
      } finally {
        IntroduceTaint.introduceFuncArgTaintBySelfCollection = origIntro
      }
    })
  })

  describe('RestfulEntrypointCollectChecker', () => {
    let checker: any

    beforeEach(() => {
      checker = new RestfulEntrypointCollectChecker({})
      checker.triggerAtSymbolInterpretOfEntryPointAfter({}, {}, {}, {}, { entryPoint: { functionName: 'main' } })
    })

    it('survives missing info.entryPoint, non-array argValues, and fclos missing ast.node.loc', () => {
      assert.doesNotThrow(() => {
        checker.triggerAtSymbolInterpretOfEntryPointAfter({}, {}, {}, {}, {})
        checker.triggerAtFunctionCallBefore({}, {}, {}, {}, undefined)
      })

      const callee = {
        object: { qid: 'github.com/emicklei/go-restful/v3.WebService<instance_1>' },
        property: { name: 'To' },
      }
      assert.doesNotThrow(() => {
        checker.collectRouteRegistry({}, callee, null, {}, { analyzer: {}, state: {} })
        checker.collectRouteRegistry({}, callee, [{ vtype: 'fclos' }], {}, { analyzer: {}, state: {} })
      })
    })

    it('unwraps union handlers on WebService and RouteBuilder receivers and disambiguates same-line closures', () => {
      const origIntro = IntroduceTaint.introduceFuncArgTaintBySelfCollection
      const tainted: Array<{ sid: string; idx: string }> = []
      IntroduceTaint.introduceFuncArgTaintBySelfCollection = (fn: any, _st: any, _an: any, idx: string) => {
        tainted.push({ sid: fn.sid, idx })
      }
      try {
        const h1 = makeGoHandlerFclos('GetResource', 45, true)
        const h2 = makeGoHandlerFclos('AuditFilter', 45, true)
        const unionArg = { vtype: 'union', value: { primary: h1, fallback: h2, empty: null } }
        const routeBuilderCallee = {
          object: { qid: 'github.com/emicklei/go-restful/v3.RouteBuilder<instance_2>' },
          property: { name: 'To' },
        }
        const analyzer: any = {}
        checker.collectRouteRegistry({}, routeBuilderCallee, [unionArg], {}, { analyzer, state: {} })

        assert.strictEqual(analyzer.entryPoints.length, 2)
        assert.deepStrictEqual(
          tainted.map((t) => `${t.sid}:${t.idx}`),
          ['GetResource:0', 'AuditFilter:0']
        )
      } finally {
        IntroduceTaint.introduceFuncArgTaintBySelfCollection = origIntro
      }
    })
  })
})
