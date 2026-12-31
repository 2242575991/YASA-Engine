import * as assert from 'assert'
import { describe, it } from 'mocha'

const ParserWorker = require('../../src/engine/parser/parser-worker')

describe('parser-worker >=10s workTime preservation, null config, and IPC disconnect guards', () => {
  it('preserves >= 10000ms parse durations in normalizeWorkTime instead of clamping them to 1ms', () => {
    assert.strictEqual(ParserWorker.normalizeWorkTime(0), 1)
    assert.strictEqual(ParserWorker.normalizeWorkTime(-15), 1)
    assert.strictEqual(ParserWorker.normalizeWorkTime(Number.NaN), 1)
    assert.strictEqual(ParserWorker.normalizeWorkTime(245), 245)
    assert.strictEqual(ParserWorker.normalizeWorkTime(10000), 10000)
    assert.strictEqual(ParserWorker.normalizeWorkTime(25400), 25400)
  })

  it('recursively strips .parent references across cyclic AST structures in deleteParent', () => {
    const parentNode: any = { type: 'CompileUnit', body: [] }
    const childNode: any = { type: 'Identifier', name: 'x', parent: parentNode }
    parentNode.body.push(childNode)
    parentNode.parent = childNode

    ParserWorker.deleteParent(parentNode)
    assert.strictEqual(parentNode.parent, undefined)
    assert.strictEqual(childNode.parent, undefined)
    assert.doesNotThrow(() => JSON.stringify(parentNode))
  })

  it('handles missing task or omitted task.config safely in processParseTask', async () => {
    const badRes = await ParserWorker.processParseTask(null)
    assert.strictEqual(badRes.ast, null)
    assert.ok(typeof badRes.error === 'string')

    const jsRes = await ParserWorker.processParseTask({
      filepath: 'demo.js',
      content: 'const x = 1;\n',
      language: 'javascript',
    })
    assert.strictEqual(jsRes.filepath, 'demo.js')
    assert.ok(jsRes.ast && jsRes.ast.type === 'CompileUnit')
    assert.strictEqual(jsRes.ast.parent, undefined)
  })

  it('returns false without throwing in safeProcessSend when process.send is unavailable', () => {
    assert.strictEqual(
      ParserWorker.safeProcessSend({
        taskId: 1,
        success: true,
        workTime: 10,
        messageTime: 12,
      }),
      false
    )
  })
})
