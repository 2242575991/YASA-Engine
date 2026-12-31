import * as assert from 'assert'
import { afterEach, describe, it } from 'mocha'

const Config = require('../../src/config')
const {
  getOutputTrace,
  normalizeTerminalStringValueOfTrace,
} = require('../../src/checker/taint/common-kit/taint-trace-output')

describe('taint-trace-output cross-platform path normalization and tag tolerance', () => {
  const originalStrategy = Config.taintTraceOutputStrategy

  afterEach(() => {
    Config.taintTraceOutputStrategy = originalStrategy
  })

  it('preserves intermediate callstack steps when step paths and callstack scopes differ in Windows slashes or drive casing', () => {
    Config.taintTraceOutputStrategy = 'callstack-only'
    const finding: any = {
      callstack: [
        {
          vtype: 'fclos',
          ast: {
            node: {
              loc: {
                sourcefile: 'C:\\repo\\app\\controllers\\order.py',
                start: { line: 10 },
                end: { line: 40 },
              },
            },
          },
        },
      ],
      trace: [
        {
          tag: 'SOURCE: ',
          file: 'c:/repo/app/controllers/order.py',
          line: 12,
          affectedNodeName: 'req_id',
        },
        {
          tag: 'Var Pass: ',
          file: 'c:/repo/app/controllers/order.py',
          line: 18,
          affectedNodeName: 'sql_query',
        },
        {
          tag: 'Var Pass: ',
          file: 'c:/repo/app/unrelated/background.py',
          line: 22,
          affectedNodeName: 'unrelated_noise',
        },
        {
          tag: 'SINK: ',
          file: 'C:\\repo\\app\\controllers\\order.py',
          line: 30,
          affectedNodeName: 'cursor.execute',
        },
      ],
    }

    const out = getOutputTrace(finding)
    assert.strictEqual(out.length, 3)
    assert.deepStrictEqual(
      out.map((s: any) => s.affectedNodeName),
      ['req_id', 'sql_query', 'cursor.execute']
    )
  })

  it('matches relative trace step paths against absolute callstack/entrypointLoc sourcefiles', () => {
    Config.taintTraceOutputStrategy = 'folded'
    const finding: any = {
      entrypointLoc: {
        sourcefile: '/workspace/service/src/handler/upload.go',
        start: { line: 5 },
        end: { line: 60 },
      },
      trace: [
        { tag: 'SOURCE:', file: 'src/handler/upload.go', line: 8, affectedNodeName: 'r.FormValue' },
        { tag: 'CALL: ', file: 'src/handler/upload.go', line: 20, affectedNodeName: 'saveFile' },
        { tag: 'SINK:', file: 'src/handler/upload.go', line: 35, affectedNodeName: 'os.Create' },
      ],
    }

    const out = getOutputTrace(finding)
    assert.strictEqual(out.length, 3)
    assert.deepStrictEqual(
      out.map((s: any) => s.affectedNodeName),
      ['r.FormValue', 'saveFile', 'os.Create']
    )
  })

  it('deduplicates temporary __tmpN__ aliases and redundant CALL steps across mixed Windows/POSIX paths', () => {
    Config.taintTraceOutputStrategy = 'callstack-only'
    const finding: any = {
      entrypointLoc: {
        sourcefile: 'D:\\webapp\\src\\api.ts',
        start: { line: 1 },
        end: { line: 50 },
      },
      trace: [
        { tag: 'SOURCE: ', file: 'd:/webapp/src/api.ts', line: 4, affectedNodeName: 'req.body' },
        { tag: 'Var Pass: ', file: 'D:\\webapp\\src\\api.ts', line: 10, affectedNodeName: '__tmp0__' },
        { tag: 'Var Pass:', file: 'd:/webapp/src/api.ts', line: 10, affectedNodeName: 'cmd' },
        { tag: 'CALL: ', file: 'D:\\webapp\\src\\api.ts', line: 15, affectedNodeName: 'runShell' },
        { tag: 'CALL:', file: 'd:/webapp/src/api.ts', line: 15, affectedNodeName: 'runShell' },
        { tag: 'SINK: ', file: 'd:/webapp/src/api.ts', line: 20, affectedNodeName: 'execSync' },
      ],
    }

    const out = getOutputTrace(finding)
    assert.deepStrictEqual(
      out.map((s: any) => s.affectedNodeName),
      ['req.body', 'cmd', 'runShell', 'execSync']
    )
  })

  it('normalizes terminal String.valueOf Var Pass steps even with mixed slashes and trimmed SINK tag', () => {
    const trace = [
      { tag: 'SOURCE: ', file: 'C:\\app\\ExecController.java', line: 12, affectedNodeName: 'cmd' },
      {
        tag: 'Var Pass: ',
        file: 'c:/app/ExecController.java',
        line: 25,
        affectedNodeName: 'String',
        node: { _prettyPrint: 'String.valueOf(cmd)' },
      },
      {
        tag: 'SINK:',
        file: 'C:\\app\\ExecController.java',
        line: 25,
        affectedNodeName: 'ProcessBuilder',
      },
    ]

    const normalized = normalizeTerminalStringValueOfTrace(trace)
    assert.strictEqual(normalized.length, 2)
    assert.deepStrictEqual(
      normalized.map((s: any) => s.affectedNodeName),
      ['cmd', 'ProcessBuilder']
    )
  })

  it('supports fclos.ast.fdef.loc fallback and inverted or string-typed line numbers safely', () => {
    Config.taintTraceOutputStrategy = 'callstack-only'
    const finding: any = {
      callstack: [
        {
          vtype: 'fclos',
          ast: {
            fdef: {
              loc: {
                sourcefile: '/repo/pkg/worker.py',
                start: { line: '30' },
                end: { line: '10' },
              },
            },
          },
        },
      ],
      trace: [
        { tag: 'SOURCE: ', file: '/repo/pkg/worker.py', line: 12, affectedNodeName: 'payload' },
        { tag: 'Var Pass: ', file: '/repo/pkg/worker.py', line: ['18'], affectedNodeName: 'decoded' },
        { tag: 'SINK: ', file: '/repo/pkg/worker.py', line: 25, affectedNodeName: 'eval' },
      ],
    }

    const out = getOutputTrace(finding)
    assert.strictEqual(out.length, 3)
    assert.strictEqual(out[1].affectedNodeName, 'decoded')
  })
})
