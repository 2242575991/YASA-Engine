import assert from 'assert'
import SymAddress = require('../../src/engine/analyzer/common/sym-address')

describe('sym-address MemberAccess NewExpression callees and null/cycle guards', () => {
  it('formats MemberAccess NewExpression callees instead of rendering new undefined(...)', () => {
    const memberNew = {
      type: 'NewExpression',
      callee: {
        type: 'MemberAccess',
        object: { type: 'Identifier', name: 'http' },
        property: { type: 'Identifier', name: 'Client' },
      },
      arguments: [{ type: 'Literal', value: 8080 }],
    }
    assert.strictEqual(SymAddress.toStringID(memberNew), 'new http.Client(8080)')
  })

  it('guards nullish callee, arguments, and elements in NewExpression, CallExpression, and TupleExpression', () => {
    assert.strictEqual(SymAddress.toStringID({ type: 'NewExpression', callee: null, arguments: null }), 'new ()')
    assert.strictEqual(
      SymAddress.toStringID({ type: 'CallExpression', callee: { type: 'Identifier', name: 'fn' }, arguments: null }),
      'fn()'
    )
    assert.strictEqual(SymAddress.toStringID({ type: 'TupleExpression', elements: undefined }), '<>')
  })

  it('terminates cleanly when object values have cyclic parent chains', () => {
    const objA: any = { vtype: 'object', sid: 'a' }
    const objB: any = { vtype: 'object', sid: 'b', parent: objA }
    objA.parent = objB

    const rendered = SymAddress.toStringID(objA)
    assert.strictEqual(typeof rendered, 'string')
    assert.ok(rendered!.includes('a'))
  })

  it('guards non-iterable union values and ignores inherited BVT prototype properties', () => {
    assert.strictEqual(SymAddress.toStringID({ vtype: 'union', value: null }), '{}')

    const proto = { leaked: { type: 'Identifier', name: 'PROTO_LEAK' } }
    const children = Object.create(proto)
    children.branch0 = { type: 'Identifier', name: 'okVal' }
    assert.strictEqual(SymAddress.toStringID({ vtype: 'BVT', children }), 'bvt{okVal,}')
  })
})
