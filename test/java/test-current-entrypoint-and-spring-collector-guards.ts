import * as assert from 'assert'
import { describe, it } from 'mocha'

const Config = require('../../src/config')
const Constant = require('../../src/util/constant')
const EntryPoint = require('../../src/engine/analyzer/common/entrypoint/entrypoint')
const CurrentEntryPoint = require('../../src/engine/analyzer/common/entrypoint/current-entrypoint')
const SpringDefaultEntryPoint = require('../../src/engine/analyzer/java/spring/entrypoint-collector/spring-default-entrypoint')

describe('CurrentEntryPoint owner-key cache and SpringDefaultEntryPoint guards', () => {
  it('recomputes getEntryPointOwnerKey when EntryPoint fields are populated after construction and supports fdef.loc fallback', () => {
    const ep = new EntryPoint(Constant.ENGIN_START_FUNCALL)
    assert.strictEqual(CurrentEntryPoint.getEntryPointOwnerKey(ep), undefined)

    ep.filePath = 'C:\\app\\src\\UserController.java'
    ep.functionName = 'getUser'
    ep.attribute = 'HTTP'
    ep.funcLocStart = 12
    ep.funcLocEnd = 24

    const key = CurrentEntryPoint.getEntryPointOwnerKey(ep)
    assert.strictEqual(key, `C:/app/src/UserController.java|getUser|${Constant.ENGIN_START_FUNCALL}|12|24|HTTP`)

    const fdefEp: any = {
      type: Constant.ENGIN_START_FUNCALL,
      functionName: 'handle',
      attribute: 'RPC',
      entryPointSymVal: {
        ast: {
          fdef: {
            loc: {
              sourcefile: 'src\\rpc\\Service.java',
              start: { line: 40 },
              end: { line: 58 },
            },
          },
        },
      },
    }
    assert.strictEqual(
      CurrentEntryPoint.getEntryPointOwnerKey(fdefEp),
      `src/rpc/Service.java|handle|${Constant.ENGIN_START_FUNCALL}|40|58|RPC`
    )
  })

  it('guards nullish values in setCurrentEntryPoint by resetting to YASA_DEFAULT', () => {
    CurrentEntryPoint.setCurrentEntryPoint(null as any)
    const current = CurrentEntryPoint.getCurrentEntryPoint()
    assert.strictEqual(current.filePath, Constant.YASA_DEFAULT)
    assert.strictEqual(CurrentEntryPoint.getEntryPointOwnerKey(current), undefined)
  })

  it('prevents maindirPrefix negative-index path corruption and mixed-slash mismatches in getSpringEntryPointAndSource', () => {
    const prevPrefix = Config.maindirPrefix
    const prevSameTime = Config.entryPointAndSourceAtSameTime
    try {
      Config.maindirPrefix = '/unrelated/prefix/'
      Config.entryPointAndSourceAtSameTime = true

      const fclosUnmatchedPrefix: any = {
        vtype: 'fclos',
        sid: 'listOrders',
        ast: {
          node: {
            type: 'FunctionDefinition',
            id: { type: 'Identifier', name: 'listOrders' },
            _meta: { modifiers: ['@GetMapping("/orders")'] },
            parameters: [
              {
                type: 'VariableDeclaration',
                id: { type: 'Identifier', name: 'orderId', loc: {} },
              },
            ],
            loc: { sourcefile: 'C:\\repo\\src\\OrderController.java' },
          },
        },
      }

      const pkg = {
        vtype: 'package',
        members: new Map([['OrderController.listOrders', fclosUnmatchedPrefix]]),
      }

      const res1 = SpringDefaultEntryPoint.getSpringEntryPointAndSource(pkg)
      assert.strictEqual(res1.selfCollectSpringEntryPoints.length, 1)
      assert.strictEqual(fclosUnmatchedPrefix.filePath, 'C:\\repo\\src\\OrderController.java')
      assert.strictEqual(res1.selfCollectSpringTaintSource.length, 1)
      assert.strictEqual(res1.selfCollectSpringTaintSource[0].path, 'orderId')

      Config.maindirPrefix = 'C:/repo/'
      SpringDefaultEntryPoint.getSpringEntryPointAndSource(pkg)
      assert.strictEqual(fclosUnmatchedPrefix.filePath, 'src/OrderController.java')
    } finally {
      Config.maindirPrefix = prevPrefix
      Config.entryPointAndSourceAtSameTime = prevSameTime
    }
  })

  it('enforces annotation token boundaries and guards non-string modifiers and null node.id in Spring collector', () => {
    const prevSameTime = Config.entryPointAndSourceAtSameTime
    Config.entryPointAndSourceAtSameTime = true
    try {
      const falsePositiveJsonPath: any = {
        vtype: 'fclos',
        sid: 'extractField',
        ast: {
          node: {
            type: 'FunctionDefinition',
            id: { type: 'Identifier', name: 'extractField' },
            _meta: { modifiers: ['public', '@JsonPath("$.user")', '@Tooltip("helper")'] },
            parameters: [],
            loc: { sourcefile: '/src/Helper.java' },
          },
        },
      }
      const realJaxRsPathNullId: any = {
        vtype: 'fclos',
        sid: 'jaxrsEndpoint',
        ast: {
          node: {
            type: 'FunctionDefinition',
            id: null,
            _meta: { modifiers: [{ name: 'public' }, '@jakarta.ws.rs.Path("/items")'] },
            parameters: [{ type: 'VariableDeclaration', id: { type: 'Identifier', name: 'q' } }],
            loc: { sourcefile: '/src/JaxRsResource.java' },
          },
        },
      }
      const pkg = {
        vtype: 'class',
        members: new Map([
          ['extractField', falsePositiveJsonPath],
          ['jaxrsEndpoint', realJaxRsPathNullId],
        ]),
      }

      const res = SpringDefaultEntryPoint.getSpringEntryPointAndSource(pkg)
      assert.strictEqual(res.selfCollectSpringEntryPoints.length, 1)
      assert.strictEqual(res.selfCollectSpringEntryPoints[0].sid, 'jaxrsEndpoint')
    } finally {
      Config.entryPointAndSourceAtSameTime = prevSameTime
    }
  })
})
