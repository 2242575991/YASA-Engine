import * as assert from 'assert'
import * as fs from 'fs'
import * as os from 'os'
import * as path from 'path'
import { describe, it } from 'mocha'
import { buildNewValueInstance, lodashCloneWithTag } from '../../src/util/clone-util'
import {
  describeEntryPointForLog,
  EntryPointMetricsCollector,
  summarizeEntryPointFile,
} from '../../src/util/entrypoint-metrics'

const { getProjectName, generateScanSummary } = require('../../src/util/diagnostics-log-util')

describe('clone-util, entrypoint-metrics, and diagnostics-log-util cross-platform guards', () => {
  it('extracts Windows basenames in buildNewValueInstance and clones plain fclos objects in lodashCloneWithTag', () => {
    const winNode = {
      loc: {
        sourcefile: 'D:\\repos\\billing\\pkg\\handler.go',
        start: { line: 12, column: 2 },
        end: { line: 12, column: 24 },
      },
    }
    const inst = buildNewValueInstance(
      null,
      { sid: 'Handler', qid: 'pkg.Handler', value: { token: 'symuuid_missing' }, _field: { ref: 'symuuid_missing' } },
      winNode,
      null,
      () => false,
      () => false
    )
    assert.ok(inst.qid.includes('<instance_handler_12_2_12_24_'), `unexpected qid: ${inst.qid}`)
    assert.ok(!inst.qid.includes('D:\\repos'), `expected Windows directory prefix to be stripped: ${inst.qid}`)

    const pojoFclos = { vtype: 'fclos', sid: 'dispatch', qid: 'app.routes.dispatch' }
    const cloned = lodashCloneWithTag(pojoFclos, 'overload')
    assert.ok(cloned.qid.startsWith('app.routes.dispatch<cloned_'))
    assert.strictEqual(cloned._cloneDepth, 1)
    assert.strictEqual(lodashCloneWithTag(null), null)
  })

  it('splits Windows paths in summarizeEntryPointFile and preserves dotted parent directories in describeEntryPointForLog', () => {
    assert.strictEqual(summarizeEntryPointFile('D:\\workspace\\app\\OrderController.java'), 'OrderController')
    assert.strictEqual(summarizeEntryPointFile('/workspace/app/routes.py'), 'routes')

    assert.strictEqual(
      describeEntryPointForLog({ filePath: '/workspace/.cache/bin/worker', functionName: 'main' }),
      '[/workspace/.cache/bin/worker.main]'
    )
    assert.strictEqual(
      describeEntryPointForLog({ filePath: 'D:\\.work\\service\\handler.go', functionName: 'ServeHTTP' }),
      '[D:\\.work\\service\\handler.ServeHTTP]'
    )

    const collector = new EntryPointMetricsCollector()
    collector.record({
      type: 'function',
      durationMs: 4.25,
      entryPoint: {
        attribute: 'HTTP',
        entryPointSymVal: {
          ast: {
            fdef: {
              id: { name: 'listItems' },
              loc: { sourcefile: 'app/items.py', start: { line: 10, column: 0 }, end: { line: 18, column: 4 } },
            },
          },
        },
      },
    })
    const snap = collector.snapshot()
    assert.strictEqual(snap.length, 1)
    assert.ok(snap[0].epKey.includes('app/items.py#10:0-18:4'))
  })

  it('preserves dotted project directory names and guards NaN timestamps in diagnostics-log-util', () => {
    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-diag-test-'))
    const dottedDir = path.join(tmpBase, 'my.service.v2')
    fs.mkdirSync(dottedDir, { recursive: true })
    try {
      assert.strictEqual(getProjectName(dottedDir), 'my.service.v2')
      assert.strictEqual(getProjectName('D:\\projects\\portal.v3\\'), 'portal.v3')
      assert.strictEqual(getProjectName('/projects/portal/single_script.py'), 'single_script')

      const summaryJson = generateScanSummary({}, null, Number.NaN, Number.NaN)
      const parsed = JSON.parse(summaryJson)
      assert.strictEqual(parsed.scanStartTime, null)
      assert.strictEqual(parsed.scanEndTime, null)
    } finally {
      fs.rmSync(tmpBase, { recursive: true, force: true })
    }
  })
})
