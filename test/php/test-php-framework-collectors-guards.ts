import * as assert from 'assert'
import { describe, it } from 'mocha'

const {
  findSpartaEntryPoints,
  isActionMethod,
  isControllerClass,
  buildClassInheritanceMap,
} = require('../../src/engine/analyzer/php/sparta/entrypoint-collector/sparta-default-entrypoint')
const {
  findSoaServiceEntryPoints,
  isServiceMethod,
} = require('../../src/engine/analyzer/php/soa/entrypoint-collector/soa-service-entrypoint')
const {
  findCustomMvcControllerEntryPoints,
} = require('../../src/engine/analyzer/php/custom/entrypoint-collector/custom-mvc-controller-entrypoint')
const {
  findCustomDataBucketEntryPoints,
} = require('../../src/engine/analyzer/php/custom/entrypoint-collector/custom-databucket-entrypoint')

describe('PHP framework entrypoint collectors visibility, inheritance, and path guards', () => {
  it('excludes private/protected/abstract and DI singleton methods in Sparta and SOA collectors', () => {
    const twoParams = [{ name: 'req' }, { name: 'res' }]
    assert.strictEqual(isActionMethod({ id: { name: 'handle' }, parameters: twoParams, modifiers: ['public'] }), true)
    assert.strictEqual(isActionMethod({ id: { name: 'helper' }, parameters: twoParams, modifiers: ['private'] }), false)
    assert.strictEqual(
      isActionMethod({ id: { name: 'internal' }, parameters: twoParams, modifiers: [{ kind: 'protected' }] }),
      false
    )
    assert.strictEqual(isActionMethod({ id: { name: 'setInstance' }, parameters: twoParams }), false)

    assert.strictEqual(isServiceMethod({ id: { name: 'queryRpc' }, parameters: [{ name: 'dto' }] }), true)
    assert.strictEqual(
      isServiceMethod({ id: { name: 'secretRpc' }, parameters: [{ name: 'dto' }], modifiers: ['abstract'] }),
      false
    )
    assert.strictEqual(isServiceMethod({ id: { name: 'getInstance' }, parameters: [{ name: 'id' }] }), false)
  })

  it('resolves PHP namespaced parent classes and case-insensitive Controller/Service inheritance', () => {
    const moduleScopes = new Map<string, any>([
      [
        'C:\\phpproj\\controllers\\OrderAction.php',
        {
          value: {
            BaseController: {
              ast: {
                cdef: {
                  type: 'ClassDefinition',
                  id: { name: 'BaseController' },
                  body: [{ type: 'FunctionDefinition', id: { name: 'baseHook' }, parameters: [{}, {}] }],
                },
              },
            },
            OrderAction: {
              ast: {
                cdef: {
                  type: 'ClassDefinition',
                  id: { name: 'OrderAction' },
                  supers: [{ type: 'Identifier', name: '\\App\\Http\\Basecontroller' }],
                  body: [
                    { type: 'FunctionDefinition', id: { name: 'pay' }, parameters: [{}, {}], modifiers: ['public'] },
                    { type: 'FunctionDefinition', id: { name: '_sign' }, parameters: [{}, {}], modifiers: ['private'] },
                  ],
                },
              },
              value: {
                pay: { vtype: 'fclos', sid: 'pay' },
                _sign: { vtype: 'fclos', sid: '_sign' },
              },
            },
          },
        },
      ],
    ])

    const map = buildClassInheritanceMap(moduleScopes)
    assert.strictEqual(isControllerClass('orderaction', map), true)

    const spartaEps = findSpartaEntryPoints({ moduleScopes }, 'C:\\phpproj')
    assert.strictEqual(spartaEps.length, 1)
    assert.strictEqual(spartaEps[0].functionName, 'pay')
    assert.strictEqual(spartaEps[0].filePath, '/controllers/OrderAction.php')
    assert.strictEqual(spartaEps[0].entryPointSymVal?.sid, 'pay')

    const mvcEps = findCustomMvcControllerEntryPoints({ moduleScopes }, 'C:\\phpproj')
    assert.strictEqual(mvcEps.length, 1)
    assert.strictEqual(mvcEps[0].filePath, '/controllers/OrderAction.php')
  })

  it('skips BaseService/BaseDataBucket classes, filters private methods, and normalizes Windows relative paths', () => {
    const rpcFclos = { vtype: 'fclos', sid: 'transfer' }
    const bucketFclos = { vtype: 'fclos', sid: 'fetchRows' }
    const moduleScopes = new Map<string, any>([
      [
        'C:\\phpproj\\rpc\\WalletHandler.php',
        {
          value: {
            BaseService: {
              ast: {
                cdef: {
                  type: 'ClassDefinition',
                  id: { name: 'BaseService' },
                  body: [{ type: 'FunctionDefinition', id: { name: 'init' }, parameters: [{}] }],
                },
              },
              value: { init: { vtype: 'fclos', sid: 'init' } },
            },
            WalletHandler: {
              ast: {
                cdef: {
                  type: 'ClassDefinition',
                  id: { name: 'WalletHandler' },
                  extends: '\\Framework\\Rpc\\BaseService',
                  body: [
                    { type: 'FunctionDefinition', id: { name: 'transfer' }, parameters: [{}] },
                    {
                      type: 'FunctionDefinition',
                      id: { name: 'verifyKey' },
                      parameters: [{}],
                      modifiers: ['protected'],
                    },
                  ],
                },
              },
              value: { transfer: rpcFclos, verifyKey: { vtype: 'fclos', sid: 'verifyKey' } },
            },
            UserFeedImpl: {
              ast: {
                cdef: {
                  type: 'ClassDefinition',
                  id: { name: 'UserFeedImpl' },
                  extends: '\\App\\Buckets\\BaseDataBucket',
                  body: [{ type: 'FunctionDefinition', id: { name: 'fetchRows' }, parameters: [{}] }],
                },
              },
              value: { fetchRows: bucketFclos },
            },
          },
        },
      ],
    ])

    const soaEps = findSoaServiceEntryPoints({ moduleScopes }, 'C:\\phpproj')
    assert.strictEqual(soaEps.length, 1)
    assert.strictEqual(soaEps[0].functionName, 'transfer')
    assert.strictEqual(soaEps[0].filePath, '/rpc/WalletHandler.php')

    const bucketEps = findCustomDataBucketEntryPoints({ moduleScopes }, 'C:\\phpproj')
    assert.strictEqual(bucketEps.length, 1)
    assert.strictEqual(bucketEps[0].functionName, 'fetchRows')
    assert.strictEqual(bucketEps[0].filePath, '/rpc/WalletHandler.php')
  })

  it('tolerates nullish analyzer and malformed funcDef inputs across all four PHP collectors', () => {
    assert.deepStrictEqual(findSpartaEntryPoints(null, ''), [])
    assert.deepStrictEqual(findSoaServiceEntryPoints(null, ''), [])
    assert.deepStrictEqual(findCustomMvcControllerEntryPoints(null, ''), [])
    assert.deepStrictEqual(findCustomDataBucketEntryPoints(null, ''), [])
    assert.strictEqual(isActionMethod(null), false)
    assert.strictEqual(isServiceMethod(undefined), false)
  })
})
