import * as assert from 'assert'
import { beforeEach, describe, it } from 'mocha'

const {
  flattenUnionValues,
  processEntryPointAndTaintSource,
} = require('../../src/checker/taint/common-kit/taint-entrypoint-util')
const BeegoEntrypointCollectChecker = require('../../src/checker/taint/go/beego-entrypoint-collect-checker')
const IntroduceTaint = require('../../src/checker/taint/common-kit/source-util')

function makeFclos(name: string, line: number, ownerQid?: string): any {
  const node = {
    type: 'FunctionDefinition',
    id: { name },
    returnType: { type: 'VoidType' },
    parameters: [],
    loc: {
      sourcefile: '/app/controllers/user.go',
      start: { line, column: 1 },
      end: { line: line + 3, column: 1 },
    },
  }
  return {
    vtype: 'fclos',
    sid: name,
    qid: ownerQid ? `${ownerQid}.${name}` : name,
    _this: ownerQid !== undefined ? { _qid: ownerQid } : {},
    ast: { node, fdef: node },
  }
}

describe('taint-entrypoint-util and BeegoEntrypointCollectChecker guards', () => {
  describe('flattenUnionValues resilience', () => {
    it('ignores undefine, uninitialized, unknown, BVT, scope, and nullish branches without throwing', () => {
      const fn = makeFclos('GetUser', 10, 'app.UserController')
      const union = {
        vtype: 'union',
        value: [
          fn,
          { vtype: 'undefine' },
          { vtype: 'uninitialized' },
          { vtype: 'unknown' },
          { vtype: 'BVT', children: {} },
          { vtype: 'scope', value: {} },
          null,
          undefined,
        ],
      }
      const flat = flattenUnionValues([union as any])
      assert.deepStrictEqual(flat, [fn])
    })

    it('supports Set and object-backed union.value containers', () => {
      const fn1 = makeFclos('CreateOrder', 20)
      const fn2 = makeFclos('CancelOrder', 30)
      const setUnion = { vtype: 'union', value: new Set([fn1, { vtype: 'undefine' }]) }
      const objUnion = { vtype: 'union', value: { a: fn2, b: null } }
      assert.deepStrictEqual(flattenUnionValues([setUnion as any, objUnion as any]), [fn1, fn2])
    })

    it('terminates cleanly on self-referential and mutual union cycles', () => {
      const fn = makeFclos('CyclicHandler', 40)
      const u1: any = { vtype: 'union', value: [fn] }
      const u2: any = { vtype: 'union', value: [u1] }
      u1.value.push(u2)
      assert.deepStrictEqual(flattenUnionValues([u1]), [fn])
    })
  })

  describe('processEntryPointAndTaintSource safety', () => {
    it('initializes missing analyzer.entryPoints, handles circular loc, and disambiguates same-line handlers', () => {
      const origIntro = IntroduceTaint.introduceFuncArgTaintBySelfCollection
      const taintedFns: string[] = []
      IntroduceTaint.introduceFuncArgTaintBySelfCollection = (fnVal: any) => {
        taintedFns.push(fnVal.sid)
      }
      try {
        const registry = new Set<string>()
        const analyzer: any = {}
        const circularLoc: any = {
          sourcefile: '/app/routes.go',
          start: { line: 12, column: 1 },
          end: { line: 12, column: 80 },
        }
        circularLoc.self = circularLoc

        const h1 = { ...makeFclos('InlineGet', 12), ast: { node: { id: { name: 'InlineGet' }, loc: circularLoc } } }
        const h2 = { ...makeFclos('InlinePost', 12), ast: { node: { id: { name: 'InlinePost' }, loc: circularLoc } } }

        processEntryPointAndTaintSource(
          analyzer,
          {},
          registry,
          { vtype: 'union', value: [h1, { vtype: 'undefine' }, h2, h1] } as any,
          '0',
          'GO_INPUT'
        )
        assert.strictEqual(analyzer.entryPoints.length, 2)
        assert.deepStrictEqual(taintedFns, ['InlineGet', 'InlinePost'])
      } finally {
        IntroduceTaint.introduceFuncArgTaintBySelfCollection = origIntro
      }
    })
  })

  describe('BeegoEntrypointCollectChecker controller QID isolation and null guards', () => {
    let checker: any

    beforeEach(() => {
      checker = new BeegoEntrypointCollectChecker({})
      // Reset module-level registries via main completion hook
      checker.triggerAtSymbolInterpretOfEntryPointAfter({}, {}, {}, {}, { entryPoint: { functionName: 'main' } })
    })

    it('never pollutes controllerQids with undefined or empty string when _this._qid is missing', () => {
      const origMark = IntroduceTaint.markTaintSource
      const marked: any[] = []
      IntroduceTaint.markTaintSource = (target: any) => marked.push(target)
      try {
        const analyzer: any = { entryPoints: [] }
        // Register a controller whose _this lacks _qid (previously added undefined / '' to controllerQids!)
        const anonymousMethod = makeFclos('Get', 50) // _this is {}, so _this._qid is undefined
        const ctrlObj = {
          vtype: 'object',
          value: { Get: anonymousMethod },
        }
        checker.handleAutoControllerArgVal(analyzer, ctrlObj)
        assert.strictEqual(analyzer.entryPoints.length, 1)

        // Now trigger an unrelated `other.Ctx` access whose `other._qid` is undefined or ''
        const unrelatedCtx = {
          vtype: 'symbol',
          type: 'MemberAccess',
          object: { type: 'Identifier', name: 'other', _qid: undefined },
          property: { name: 'Ctx' },
        }
        const emptyQidCtx = {
          vtype: 'symbol',
          type: 'MemberAccess',
          object: { type: 'Identifier', name: 'other2', _qid: '' },
          property: { name: 'Ctx' },
        }
        checker.triggerAtMemberAccess(analyzer, {}, {}, {}, { res: unrelatedCtx })
        checker.triggerAtMemberAccess(analyzer, {}, {}, {}, { res: emptyQidCtx })
        assert.strictEqual(marked.length, 0, 'unrelated objects with missing/empty _qid must NOT be tainted')

        // A genuinely registered Beego controller QID still taints c.Ctx properly
        const realMethod = makeFclos('Post', 70, 'pkg.RealController')
        checker.handleAutoControllerArgVal(analyzer, { vtype: 'object', value: { Post: realMethod } })
        const realCtx = {
          vtype: 'symbol',
          type: 'MemberAccess',
          object: { type: 'Identifier', name: 'c', _qid: 'pkg.RealController' },
          property: { name: 'Ctx' },
        }
        checker.triggerAtMemberAccess(analyzer, {}, {}, {}, { res: realCtx })
        assert.strictEqual(marked.length, 1)
      } finally {
        IntroduceTaint.markTaintSource = origMark
      }
    })

    it('supports both quoted and already-unquoted Beego 3-arg Router method mapping strings', () => {
      const loginFn = makeFclos('Login', 100, 'app.AuthController')
      const logoutFn = makeFclos('Logout', 120, 'app.AuthController')
      const ctrl = {
        vtype: 'object',
        _qid: 'app.AuthController',
        value: { Login: loginFn, Logout: logoutFn },
      }
      const analyzer: any = {}

      // Unquoted primitive string (previously corrupted "get:Login" into "et:Logi" via .slice(1, -1))
      checker.handleHttpServerMethod(analyzer, {}, {}, 'Router', [
        { vtype: 'primitive', literalType: 'STRING', value: '/login' },
        ctrl,
        { vtype: 'primitive', literalType: 'STRING', value: 'post:Login' },
      ])
      // Quoted primitive string
      checker.handleHttpServerMethod(analyzer, {}, {}, 'Router', [
        { vtype: 'primitive', literalType: 'STRING', value: '"/logout"' },
        ctrl,
        { vtype: 'primitive', literalType: 'STRING', value: '"get:Logout"' },
      ])
      assert.strictEqual(analyzer.entryPoints.length, 2)
    })

    it('does not crash on unresolved AutoRouter / ErrorController symbols or non-RecoverFunc assignments', () => {
      const analyzer: any = {
        entryPoints: [],
        processInstruction() {
          throw new Error('processInstruction must not run on non-RecoverFunc assignments')
        },
      }
      // Unresolved symbol without `.value` object
      assert.doesNotThrow(() => {
        checker.handleAutoControllerArgVal(analyzer, { vtype: 'symbol', name: 'UnknownCtrl' } as any)
        checker.handleErrorControllerArgVal(analyzer, { vtype: 'undefine' } as any)
      })
      // Ordinary identifier assignment `x = 1`
      assert.doesNotThrow(() => {
        checker.triggerAtAssignment(
          analyzer,
          {},
          { left: { type: 'Identifier', name: 'x' } },
          {},
          { rvalue: { vtype: 'primitive', value: 1 } }
        )
      })
      // Malformed symbol calls missing _qid / object / property / entryPoint
      assert.doesNotThrow(() => {
        checker.triggerAtFunctionCallBefore(analyzer, {}, {}, {}, { fclos: { vtype: 'symbol', type: 'Identifier' } })
        checker.triggerAtFunctionCallBefore(analyzer, {}, {}, {}, { fclos: { vtype: 'symbol', type: 'MemberAccess' } })
        checker.triggerAtFunctionCallAfter(analyzer, {}, {}, {}, { fclos: { vtype: 'symbol', type: 'MemberAccess' } })
        checker.triggerAtMemberAccess(analyzer, {}, {}, {}, { res: { vtype: 'symbol', type: 'MemberAccess' } })
        checker.triggerAtSymbolInterpretOfEntryPointAfter(analyzer, {}, {}, {}, {})
      })
    })
  })
})
