import * as assert from 'assert'
import { beforeEach, describe, it } from 'mocha'

const GRpcEntrypointCollectChecker = require('../../src/checker/taint/go/gRpc-entrypoint-collect-checker')
const IntroduceTaint = require('../../src/checker/taint/common-kit/source-util')

function makeGrpcMethod(name: string, qid: string, line: number, circularLoc = false): any {
  const loc: any = {
    sourcefile: '/repo/internal/rpc/order_service.go',
    start: { line, column: 1 },
    end: { line: line + 5, column: 1 },
  }
  if (circularLoc) {
    loc.self = loc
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
    qid,
    ast: { node, fdef: node },
  }
}

describe('GRpcEntrypointCollectChecker union server implementations and null guards', () => {
  let checker: any

  beforeEach(() => {
    checker = new GRpcEntrypointCollectChecker({})
    checker.triggerAtSymbolInterpretOfEntryPointAfter({}, {}, {}, {}, { entryPoint: { functionName: 'main' } })
  })

  it('survives nullish fclos, missing info.entryPoint, single-arg calls, and anonymous closures in _field', () => {
    assert.doesNotThrow(() => {
      checker.triggerAtCompileUnit({}, {}, { loc: { sourcefile: '/repo/api/empty.pb.go' }, body: null }, {}, {})
      checker.triggerAtFunctionCallBefore({}, {}, {}, {}, null)
      checker.triggerAtFunctionCallBefore({}, {}, {}, {}, { fclos: undefined, callInfo: {} })
      checker.triggerAtSymbolInterpretOfEntryPointAfter({}, {}, {}, {}, {})
    })

    const pbUnit = {
      type: 'CompileUnit',
      loc: { sourcefile: '/repo/api/audit_grpc.pb.go' },
      body: [
        {
          type: 'ClassDefinition',
          id: { name: 'AuditServiceServer' },
          _meta: { isInterface: true },
          body: [
            { type: 'FuncType', id: { name: 'SubmitEvent' } },
            { type: 'FuncType', id: { name: 'mustEmbedUnimplementedAuditServiceServer' } },
          ],
        },
        {
          type: 'FunctionDefinition',
          id: { name: 'RegisterAuditServiceServer' },
        },
      ],
    }

    const mockAnalyzer: any = {
      processClassDefinition: () => {},
      processFunctionDefinition: () => ({ qid: 'pb.RegisterAuditServiceServer' }),
    }
    checker.triggerAtCompileUnit(mockAnalyzer, {}, pbUnit, {}, {})

    // Single argument (missing implServer at argvalues[1]) and anonymous fclos (`id: null`) must not throw
    const implWithAnonHelper = {
      vtype: 'object',
      _field: {
        anon: { vtype: 'fclos', ast: { node: { id: null } } },
        SubmitEvent: makeGrpcMethod('SubmitEvent', 'rpc.AuditImpl.SubmitEvent', 20, true),
      },
    }

    assert.doesNotThrow(() => {
      checker.triggerAtFunctionCallBefore(
        mockAnalyzer,
        {},
        {},
        {},
        {
          fclos: { qid: 'pb.RegisterAuditServiceServer' },
          callInfo: { callArgs: { args: [{ index: 0, value: {} }] } },
        }
      )
    })

    const origIntro = IntroduceTaint.introduceFuncArgTaintBySelfCollection
    const tainted: string[] = []
    IntroduceTaint.introduceFuncArgTaintBySelfCollection = (ep: any) => tainted.push(ep.qid)
    try {
      checker.triggerAtFunctionCallBefore(
        mockAnalyzer,
        {},
        {},
        {},
        {
          fclos: { qid: 'pb.RegisterAuditServiceServer' },
          callInfo: {
            callArgs: {
              args: [
                { index: 0, value: {} },
                { index: 1, value: implWithAnonHelper },
              ],
            },
          },
        }
      )
      assert.strictEqual(Array.isArray(mockAnalyzer.entryPoints), true)
      assert.strictEqual(mockAnalyzer.entryPoints.length, 1)
      assert.deepStrictEqual(tainted, ['rpc.AuditImpl.SubmitEvent'])
    } finally {
      IntroduceTaint.introduceFuncArgTaintBySelfCollection = origIntro
    }
  })

  it('unwraps UnionValue gRPC server implementations and registers all concrete service methods', () => {
    const pbUnit = {
      type: 'CompileUnit',
      loc: { sourcefile: '/repo/api/order_grpc.pb.go' },
      body: [
        {
          type: 'ClassDefinition',
          id: { name: 'OrderServiceServer' },
          _meta: { isInterface: true },
          body: [{ type: 'FuncType', id: { name: 'CreateOrder' } }],
        },
        {
          type: 'FunctionDefinition',
          id: { name: 'RegisterOrderServiceServer' },
        },
      ],
    }

    const analyzer: any = {
      processClassDefinition: () => {},
      processFunctionDefinition: () => ({ qid: 'pb.RegisterOrderServiceServer' }),
    }
    checker.triggerAtCompileUnit(analyzer, {}, pbUnit, {}, {})

    const prodImpl = {
      vtype: 'object',
      _field: {
        CreateOrder: makeGrpcMethod('CreateOrder', 'rpc.ProdOrderServer.CreateOrder', 40, true),
      },
    }
    const canaryImpl = {
      vtype: 'object',
      _field: {
        CreateOrder: makeGrpcMethod('CreateOrder', 'rpc.CanaryOrderServer.CreateOrder', 40, true),
      },
    }
    const unionImpl: any = { vtype: 'union', value: [prodImpl, { vtype: 'undefine' }, canaryImpl] }
    unionImpl.value.push(unionImpl)

    const origIntro = IntroduceTaint.introduceFuncArgTaintBySelfCollection
    const tainted: string[] = []
    IntroduceTaint.introduceFuncArgTaintBySelfCollection = (ep: any) => tainted.push(ep.qid)
    try {
      checker.triggerAtFunctionCallBefore(
        analyzer,
        {},
        {},
        {},
        {
          fclos: { qid: 'pb.RegisterOrderServiceServer' },
          callInfo: {
            callArgs: {
              args: [
                { index: 0, value: {} },
                { index: 1, value: unionImpl },
              ],
            },
          },
        }
      )
      assert.strictEqual(analyzer.entryPoints.length, 2)
      assert.deepStrictEqual(tainted.sort(), ['rpc.CanaryOrderServer.CreateOrder', 'rpc.ProdOrderServer.CreateOrder'])
    } finally {
      IntroduceTaint.introduceFuncArgTaintBySelfCollection = origIntro
    }
  })
})
