import * as assert from 'assert'
import { describe, it } from 'mocha'

const ASTManager = require('../../src/engine/analyzer/common/ast-manager')
const SymbolTableManager = require('../../src/engine/analyzer/common/symbol-table-manager')

describe('ASTManager primitive guards and SymbolTableManager fdef/_qid UUID disambiguation', () => {
  it('returns null instead of throwing TypeError when non-object primitives are passed to ASTManager.register', () => {
    const mgr = new ASTManager()
    assert.strictEqual(mgr.register(null), null)
    assert.strictEqual(mgr.register(undefined), null)
    assert.strictEqual(mgr.register(42), null)
    assert.strictEqual(mgr.register(true), null)
    assert.strictEqual(mgr.size(), 0)
  })

  it('coerces string identifiers and preserves existing _meta.nodehash in ASTManager.register', () => {
    const mgr = new ASTManager()
    const hashFromStr = mgr.register('myVar')
    assert.ok(typeof hashFromStr === 'string' && hashFromStr.length > 0)
    assert.strictEqual(mgr.get(hashFromStr)?.name, 'myVar')

    const node = { type: 'Identifier', name: 'x', _meta: { nodehash: 'fixed_hash_01' } }
    assert.strictEqual(mgr.register(node), 'fixed_hash_01')
    assert.strictEqual(mgr.get('fixed_hash_01'), node)
  })

  it('disambiguates closures via ast.fdef._meta.nodehash and _qid fallback in SymbolTableManager.calculateUUID', () => {
    const symMgr = new SymbolTableManager()
    const closureA = {
      vtype: 'fclos',
      _qid: 'mod.closureA',
      ast: { fdef: { type: 'FunctionDefinition', _meta: { nodehash: 'fdef_hash_a' } } },
    }
    const closureB = {
      vtype: 'fclos',
      _qid: 'mod.closureB',
      ast: { fdef: { type: 'FunctionDefinition', _meta: { nodehash: 'fdef_hash_b' } } },
    }

    const uuidA = symMgr.register(closureA)
    const uuidB = symMgr.register(closureB)
    assert.ok(uuidA && uuidB)
    assert.notStrictEqual(uuidA, uuidB)
    assert.strictEqual(symMgr.get(uuidA), closureA)
    assert.strictEqual(symMgr.get(uuidB), closureB)
  })

  it('returns null for primitive values in SymbolTableManager.calculateUUID', () => {
    const symMgr = new SymbolTableManager()
    assert.strictEqual(symMgr.calculateUUID(null), null)
    assert.strictEqual(symMgr.calculateUUID(123), null)
    assert.strictEqual(symMgr.calculateUUID('raw'), null)
  })
})
