import assert from 'assert'
import { dispatchPythonCallbackApiModel } from '../../src/engine/analyzer/python/framework-call-model'
import { processGoFrameworkCall } from '../../src/engine/analyzer/golang/framework-call-model'

describe('Python ScopedStatement root unwrapping and Go/Python framework-call-model guards', () => {
  it('resolves FastAPI BackgroundTasks.add_task when CompileUnit.body is a ScopedStatement (uast4py)', () => {
    const importStmt: any = {
      type: 'VariableDeclaration',
      id: { type: 'Identifier', name: 'BackgroundTasks' },
      init: {
        type: 'ImportExpression',
        from: { type: 'Literal', value: 'fastapi' },
        imported: { type: 'Identifier', name: 'BackgroundTasks' },
      },
      loc: { start: { line: 1, column: 0 } },
    }
    const paramDecl: any = {
      type: 'VariableDeclaration',
      id: { type: 'Identifier', name: 'tasks' },
      varType: { type: 'Identifier', name: 'BackgroundTasks' },
      loc: { start: { line: 4, column: 12 } },
    }
    const moduleBody: any = {
      type: 'ScopedStatement',
      body: [importStmt, paramDecl],
    }
    const compileUnit: any = {
      type: 'CompileUnit',
      body: moduleBody,
    }
    moduleBody.parent = compileUnit
    importStmt.parent = moduleBody
    paramDecl.parent = moduleBody

    const callbackSym: any = { vtype: 'fclos', sid: 'send_audit' }
    const argVal: any = { vtype: 'primitive', value: 'payload' }
    let invokedCallback: any = null
    let invokedArgs: any[] = []

    const handled = dispatchPythonCallbackApiModel({
      analyzer: {
        executeCall: () => undefined,
        executeCallbackModelCall(_node, cb, _state, _scope, callInfo) {
          invokedCallback = cb
          invokedArgs = (callInfo.callArgs?.args ?? []).map((a) => a.value)
          return true
        },
      },
      scope: {} as any,
      node: {
        type: 'CallExpression',
        callee: {
          type: 'MemberAccess',
          object: { type: 'Identifier', name: 'tasks' },
          property: { type: 'Identifier', name: 'add_task' },
        },
        arguments: [],
      } as any,
      state: {} as any,
      fclos: {} as any,
      res: undefined,
      argvalues: [callbackSym, argVal],
      callInfo: {
        callArgs: {
          receiver: { ast: { fdef: paramDecl } },
          args: [
            { index: 0, value: callbackSym, kind: 'positional' },
            { index: 1, value: argVal, kind: 'positional' },
          ],
        },
      },
      collectedArgs: [],
    })

    assert.strictEqual(handled, true)
    assert.strictEqual(invokedCallback, callbackSym)
    assert.deepStrictEqual(invokedArgs, [argVal])
  })

  it('still blocks callback dispatch when a nested ScopedStatement shadows BackgroundTasks before declaration', () => {
    const importStmt: any = {
      type: 'VariableDeclaration',
      id: { type: 'Identifier', name: 'BackgroundTasks' },
      init: {
        type: 'ImportExpression',
        from: { type: 'Literal', value: 'fastapi' },
        imported: { type: 'Identifier', name: 'BackgroundTasks' },
      },
      loc: { start: { line: 1, column: 0 } },
    }
    const nestedShadow: any = {
      type: 'IfStatement',
      consequent: {
        type: 'VariableDeclaration',
        id: { type: 'Identifier', name: 'BackgroundTasks' },
        loc: { start: { line: 3, column: 4 } },
      },
      loc: { start: { line: 2, column: 0 } },
    }
    const paramDecl: any = {
      type: 'VariableDeclaration',
      id: { type: 'Identifier', name: 'tasks' },
      varType: { type: 'Identifier', name: 'BackgroundTasks' },
      loc: { start: { line: 6, column: 10 } },
    }
    const moduleBody: any = { type: 'ScopedStatement', body: [importStmt, nestedShadow, paramDecl] }
    const compileUnit: any = { type: 'CompileUnit', body: moduleBody }
    moduleBody.parent = compileUnit
    paramDecl.parent = moduleBody

    const handled = dispatchPythonCallbackApiModel({
      analyzer: { executeCall: () => undefined, executeCallbackModelCall: () => true },
      scope: {} as any,
      node: {
        type: 'CallExpression',
        callee: {
          type: 'MemberAccess',
          object: { type: 'Identifier', name: 'tasks' },
          property: { type: 'Identifier', name: 'add_task' },
        },
        arguments: [],
      } as any,
      state: {} as any,
      fclos: {} as any,
      res: undefined,
      argvalues: [],
      callInfo: {
        callArgs: {
          receiver: { ast: { node: paramDecl } },
          args: [{ index: 0, value: { vtype: 'fclos' }, kind: 'positional' }],
        },
      },
      collectedArgs: [],
    })
    assert.strictEqual(handled, false)
  })

  it('terminates on cyclic AST references in Python hasNestedBinding and guards nullish context', () => {
    assert.strictEqual(dispatchPythonCallbackApiModel(null as any), false)

    const cyclicStmt: any = { type: 'IfStatement', loc: { start: { line: 1, column: 0 } } }
    cyclicStmt.alternate = cyclicStmt
    const decl: any = {
      type: 'VariableDeclaration',
      id: { type: 'Identifier', name: 'tasks' },
      varType: { type: 'Identifier', name: 'BackgroundTasks' },
      loc: { start: { line: 2, column: 0 } },
    }
    const root: any = { type: 'CompileUnit', body: [cyclicStmt, decl] }
    decl.parent = root

    const res = dispatchPythonCallbackApiModel({
      analyzer: { executeCall: () => undefined, executeCallbackModelCall: () => true },
      scope: {} as any,
      node: {
        type: 'CallExpression',
        callee: {
          type: 'MemberAccess',
          object: { type: 'Identifier', name: 'tasks' },
          property: { type: 'Identifier', name: 'add_task' },
        },
        arguments: [],
      } as any,
      state: {} as any,
      fclos: {} as any,
      res: undefined,
      argvalues: [],
      callInfo: { callArgs: { receiver: { ast: { node: decl } }, args: [] } },
      collectedArgs: [],
    })
    assert.strictEqual(res, false)
  })

  it('guards nullish input, node, analyzer, and argvalues in Go processGoFrameworkCall', () => {
    assert.strictEqual(processGoFrameworkCall(null), null)
    assert.strictEqual(processGoFrameworkCall(undefined), null)
    assert.strictEqual(processGoFrameworkCall({ analyzer: null as any, node: null as any } as any), null)
    assert.strictEqual(
      processGoFrameworkCall({
        analyzer: { processInstruction: () => null } as any,
        scope: {} as any,
        node: {
          type: 'CallExpression',
          callee: {
            type: 'MemberAccess',
            object: { type: 'Identifier', name: 'ctx' },
            property: { type: 'Identifier', name: 'Value' },
          },
          arguments: [],
        } as any,
        state: {} as any,
        fclos: null,
        argvalues: null as any,
      }),
      null
    )
  })
})
