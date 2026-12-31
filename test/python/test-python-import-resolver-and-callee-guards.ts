import * as assert from 'assert'
import * as path from 'path'
import { describe, it } from 'mocha'
import { tryExecuteFirstArgCallee } from '../../src/engine/analyzer/python/common/callgraph/first-arg-callee-resolver'

const {
  resolveImportPath,
  resolveRelativeImport,
  getAllRelativeImportCandidates,
} = require('../../src/engine/analyzer/python/common/python-import-resolver')
const {
  findSourceOfFuncParam,
} = require('../../src/engine/analyzer/python/common/entrypoint-collector/python-entrypoint-source')

describe('Python import resolver Windows parent relative paths, cache hashing, and first-arg callee guards', () => {
  it('resolves parent relative imports (..utils) on absolute roots without prepending stray separators', () => {
    const root = path.resolve('/tmp/py_rel_proj')
    const currentFile = path.join(root, 'pkg', 'api', 'views.py')
    const targetFile = path.join(root, 'pkg', 'utils.py')
    const pkgInit = path.join(root, 'pkg', '__init__.py')
    const apiInit = path.join(root, 'pkg', 'api', '__init__.py')
    const fileList = [pkgInit, apiInit, currentFile, targetFile]

    const resolved = resolveRelativeImport('..utils', currentFile, fileList)
    assert.strictEqual(resolved, path.normalize(targetFile))

    const candidates = getAllRelativeImportCandidates('..', currentFile, fileList, 'utils')
    assert.deepStrictEqual(candidates, [path.normalize(targetFile)])

    const outOfBounds = resolveRelativeImport('................escape', currentFile, fileList)
    assert.strictEqual(outOfBounds, null)
  })

  it('invalidates fileListCache when middle files change while length, first, and last files stay identical', () => {
    const root = path.resolve('/tmp/py_hash_proj')
    const firstFile = path.join(root, 'a_entry.py')
    const middleV1 = path.join(root, 'mod_alpha.py')
    const middleV2 = path.join(root, 'mod_beta.py')
    const lastFile = path.join(root, 'z_tail.py')

    const list1 = [firstFile, middleV1, lastFile]
    const list2 = [firstFile, middleV2, lastFile]

    assert.strictEqual(resolveImportPath('mod_alpha', firstFile, list1, root), path.normalize(middleV1))
    assert.strictEqual(resolveImportPath('mod_beta', firstFile, list1, root), null)

    assert.strictEqual(resolveImportPath('mod_beta', firstFile, list2, root), path.normalize(middleV2))
    assert.strictEqual(resolveImportPath('mod_alpha', firstFile, list2, root), null)
  })

  it('guards findSourceOfFuncParam against nullish parameter entries, missing id.name, and partial loc objects', () => {
    const funcAst = {
      loc: {},
      parameters: [
        null,
        { type: 'VariableDeclaration', id: null },
        { type: 'VariableDeclaration', id: { type: 'TuplePattern' } },
        { type: 'VariableDeclaration', id: { type: 'Identifier', name: 'query' } },
      ],
    }

    const sources = findSourceOfFuncParam('app/search.py', 'run_search', funcAst, null)
    assert.strictEqual(sources.length, 1)
    assert.strictEqual(sources[0].path, 'query')
    assert.strictEqual(sources[0].locStart, undefined)
  })

  it('propagates legacy argvalues and matches direct-imported asyncio.to_thread via fclos.qid in tryExecuteFirstArgCallee', () => {
    let capturedCallInfo: any = null
    let capturedCallee: any = null
    const analyzer = {
      executeCall: (_node: any, calleeFclos: any, _state: any, _scope: any, calleeCallInfo: any) => {
        capturedCallee = calleeFclos
        capturedCallInfo = calleeCallInfo
      },
    }

    const workerFclos = {
      vtype: 'fclos',
      sid: '_fetch_url',
      ast: { fdef: { type: 'FunctionDefinition', id: { name: '_fetch_url' } } },
    }
    const dispatcherFclos = {
      vtype: 'fclos',
      sid: 'to_thread',
      qid: 'asyncio.to_thread',
    }
    const callNode: any = {
      type: 'CallExpression',
      callee: { type: 'Identifier', name: 'to_thread' },
      arguments: [],
    }

    const handled = tryExecuteFirstArgCallee(
      analyzer,
      {},
      callNode,
      {},
      dispatcherFclos,
      [workerFclos, 'https://example.org', 30],
      { callArgs: { args: [] } } as any
    )

    assert.strictEqual(handled, true)
    assert.strictEqual(capturedCallee, workerFclos)
    assert.strictEqual(capturedCallInfo.callArgs.args.length, 2)
    assert.strictEqual(capturedCallInfo.callArgs.args[0].value, 'https://example.org')
    assert.strictEqual(capturedCallInfo.callArgs.args[1].value, 30)
  })
})
