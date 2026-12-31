import * as assert from 'assert'
import { describe, it } from 'mocha'
import { handleGradioCall } from '../../src/engine/analyzer/python/gradio/gradio-call-model'

const PythonEntrypoint = require('../../src/engine/analyzer/python/common/entrypoint-collector/python-entrypoint')
const { extractRelativePath } = require('../../src/util/file-util')

function makeTaintStub() {
  const tags = new Set<string>()
  let traces: any[] = []
  return {
    addTag(t: string) {
      tags.add(t)
    },
    hasTag(t: string) {
      return tags.has(t)
    },
    hasTraces() {
      return traces.length > 0
    },
    setAllTraces(tr: any[]) {
      traces = tr
    },
    getTraces() {
      return traces
    },
  }
}

describe('Gradio single-component inputs and Python buildFclosIndex/lookupFclos Windows & fdef guards', () => {
  it('propagates PYTHON_INPUT taint when a single Gradio component (non-list) is passed to inputs=', () => {
    const gradioMod = { sid: 'gradio', qid: 'gradio' }
    const singleTextbox: any = {
      vtype: 'object',
      sid: 'prompt_box',
      taint: makeTaintStub(),
    }

    // Step 1: mark singleTextbox as a Gradio component via gr.Textbox()
    handleGradioCall({
      analyzer: {} as any,
      scope: {} as any,
      state: {} as any,
      node: {
        type: 'CallExpression',
        callee: {
          type: 'MemberAccess',
          object: { type: 'Identifier', name: 'gr' },
          property: { type: 'Identifier', name: 'Textbox' },
        },
        loc: { sourcefile: 'app.py', start: { line: 5 }, end: { line: 5 } },
      } as any,
      fclos: { _this: gradioMod } as any,
      res: singleTextbox,
      argvalues: [],
      collectedArgs: [],
      callInfo: { callArgs: { args: [] } },
    })
    assert.strictEqual(singleTextbox.__yasaGradioComponent, true)

    // Step 2: bind btn.release(fn=run_cmd, inputs=prompt_box) with a single component instead of a list
    let executedArgs: any[] = []
    const callbackFn: any = { vtype: 'fclos', sid: 'run_cmd' }
    handleGradioCall({
      analyzer: {
        executeCall(_node: any, _cb: any, _state: any, _scope: any, syntheticInfo: any) {
          executedArgs = syntheticInfo.callArgs.args
        },
      } as any,
      scope: {} as any,
      state: {} as any,
      node: {
        type: 'CallExpression',
        callee: {
          type: 'MemberAccess',
          object: { type: 'Identifier', name: 'btn' },
          property: { type: 'Identifier', name: 'release' },
        },
        loc: { sourcefile: 'app.py', start: { line: 12 }, end: { line: 12 } },
      } as any,
      fclos: { object: singleTextbox } as any,
      res: {} as any,
      argvalues: [callbackFn, singleTextbox],
      collectedArgs: [],
      callInfo: {
        callArgs: {
          args: [
            { index: 0, kind: 'keyword', name: 'fn', value: callbackFn },
            { index: 1, kind: 'keyword', name: 'inputs', value: singleTextbox },
          ],
        },
      },
    })

    assert.strictEqual(executedArgs.length, 1)
    assert.strictEqual(executedArgs[0].value.taint.hasTag('PYTHON_INPUT'), true)
  })

  it('does not misbind positional outputs when inputs=[] is explicitly passed by keyword', () => {
    const comp: any = { __yasaGradioComponent: true, taint: makeTaintStub() }
    const outComp: any = { __yasaGradioComponent: true, taint: makeTaintStub() }
    const callbackFn: any = { vtype: 'fclos', sid: 'clear_fn' }
    let executedArgs: any[] = []

    handleGradioCall({
      analyzer: {
        executeCall(_node: any, _cb: any, _state: any, _scope: any, syntheticInfo: any) {
          executedArgs = syntheticInfo.callArgs.args
        },
      } as any,
      scope: {} as any,
      state: {} as any,
      node: {
        type: 'CallExpression',
        callee: {
          type: 'MemberAccess',
          object: { type: 'Identifier', name: 'btn' },
          property: { type: 'Identifier', name: 'clear' },
        },
      } as any,
      fclos: { object: comp } as any,
      res: {} as any,
      argvalues: [callbackFn, outComp],
      collectedArgs: [],
      callInfo: {
        callArgs: {
          args: [
            { index: 0, kind: 'keyword', name: 'fn', value: callbackFn },
            { index: 1, kind: 'keyword', name: 'inputs', value: { value: [] } },
          ],
        },
      },
    })

    assert.strictEqual(executedArgs.length, 0)
  })

  it('normalizes Windows backslash relative paths and supports ast.fdef closures in buildFclosIndex and lookupFclos', () => {
    const fclosFdef = {
      vtype: 'fclos',
      sid: 'handle_item',
      ast: {
        fdef: {
          type: 'FunctionDefinition',
          id: { type: 'Identifier', name: 'handle_item' },
          loc: { sourcefile: 'C:\\repo\\pkg\\views.py' },
        },
      },
    }
    const moduleManager = {
      _field: {
        views: {
          _field: {
            handle_item: fclosFdef,
          },
        },
      },
    }

    const index = PythonEntrypoint.buildFclosIndex(moduleManager, 'C:\\repo', extractRelativePath)
    // Both Windows '/\\pkg\\views.py' and POSIX '/pkg/views.py' must hit the same indexed fclos
    assert.deepStrictEqual(PythonEntrypoint.lookupFclos(index, '/pkg/views.py', 'handle_item'), [fclosFdef])
    assert.deepStrictEqual(PythonEntrypoint.lookupFclos(index, '/\\pkg\\views.py', 'handle_item'), [fclosFdef])
  })

  it('returns non-empty string entries only from getSourceNameList', () => {
    const names = PythonEntrypoint.getSourceNameList()
    assert.ok(Array.isArray(names))
    assert.ok(names.every((n: unknown) => typeof n === 'string' && n.length > 0))
  })
})
