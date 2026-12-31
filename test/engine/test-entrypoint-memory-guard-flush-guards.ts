import assert from 'assert'
import fs from 'fs'
import os from 'os'
import path from 'path'
import {
  flushFindingsToReport,
  mergeSarifResults,
} from '../../src/engine/analyzer/common/memory-guard/entrypoint-memory-guard'

describe('entrypoint-memory-guard SARIF self-merge and nullish resultManager guards', () => {
  it('clones initial SARIF results and prevents self-duplication when shared SARIF container is re-merged', () => {
    const accumulator: Record<string, any> = {}
    const sharedResults = [{ ruleId: 'R1' }]
    const sharedEnvelope = { version: '2.1.0', runs: [{ results: sharedResults }] }

    mergeSarifResults(accumulator, 'taint_flow_test', sharedEnvelope)
    assert.strictEqual(accumulator.taint_flow_test.runs[0].results.length, 1)
    assert.notStrictEqual(accumulator.taint_flow_test.runs[0].results, sharedResults)

    // Merging distinct batch appends cleanly without mutating sharedResults
    mergeSarifResults(accumulator, 'taint_flow_test', {
      version: '2.1.0',
      runs: [{ results: [{ ruleId: 'R2' }] }],
    })
    assert.strictEqual(accumulator.taint_flow_test.runs[0].results.length, 2)
    assert.strictEqual(sharedResults.length, 1)

    // Merging the exact same accumulator reference does not double entries
    mergeSarifResults(accumulator, 'taint_flow_test', accumulator.taint_flow_test)
    assert.strictEqual(accumulator.taint_flow_test.runs[0].results.length, 2)
  })

  it('ignores malformed SARIF payloads or nullish accumulators in mergeSarifResults', () => {
    assert.doesNotThrow(() => {
      mergeSarifResults(null as any, 's', { runs: [{ results: [] }] })
      mergeSarifResults({}, 's', null)
      mergeSarifResults({}, 's', { runs: [{}] })
    })
  })

  it('guards nullish getFindings() return values without throwing in flushFindingsToReport', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-memguard-test-'))
    try {
      const rm: any = {
        getFindings: () => null,
        dedupIndex: null,
        sarifResultsAccumulator: null,
      }
      const flushed = flushFindingsToReport(rm, { reportDir: tmpDir } as any, undefined, tmpDir)
      assert.strictEqual(flushed, 0)
      assert.ok(rm.dedupIndex && typeof rm.dedupIndex === 'object')
      assert.ok(rm.sarifResultsAccumulator && typeof rm.sarifResultsAccumulator === 'object')
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })

  it('initializes missing dedupIndex and falls back to clearFindings when clearFindingsKeepDedup is absent', () => {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'yasa-memguard-fallback-'))
    try {
      let clearedViaFallback = false
      const rm: any = {
        findings: { unknown_custom_strategy: [{ ruleName: 'demo', source: 's', sink: 'k' }] },
        getFindings() {
          return this.findings
        },
        clearFindings() {
          clearedViaFallback = true
          this.findings = {}
        },
      }
      const flushed = flushFindingsToReport(rm, { reportDir: tmpDir } as any, undefined, tmpDir)
      assert.strictEqual(flushed, 1)
      assert.strictEqual(clearedViaFallback, true)
      assert.strictEqual(rm.dedupIndex.unknown_custom_strategy.length, 1)
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true })
    }
  })
})
