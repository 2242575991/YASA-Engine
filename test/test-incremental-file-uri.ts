import * as assert from 'assert'
import { describe, it } from 'mocha'
import { buildFindingsIndexFromSarif, mergeSarifFindings, type SarifLog } from '../src/util/incremental-findings'

function sarif(uri: string): SarifLog {
  return {
    version: '2.1.0',
    runs: [
      {
        results: [
          {
            ruleId: 'uri-fixture',
            entrypoint: { entrypointKey: 'src/keep.ts|keep|ENTRY|8|12|fixture' },
            locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: 10, endLine: 10 } } }],
            codeFlows: [
              {
                threadFlows: [
                  {
                    locations: [
                      {
                        location: {
                          physicalLocation: { artifactLocation: { uri }, region: { startLine: 4, endLine: 4 } },
                        },
                      },
                    ],
                  },
                ],
              },
            ],
          },
        ],
      },
    ],
  }
}

describe('incremental SARIF file URI paths', () => {
  it('indexes encoded file URIs as their filesystem paths with stable finding IDs', () => {
    const encoded = buildFindingsIndexFromSarif(sarif('file:///repo/source%20%231%25.ts'))
    const plain = buildFindingsIndexFromSarif(sarif('/repo/source #1%.ts'))

    assert.strictEqual(encoded.findings[0].sink.file, 'repo/source #1%.ts')
    assert.strictEqual(encoded.findings[0].findingId, plain.findings[0].findingId)
  })

  it('decodes a literal percent escape exactly once', () => {
    const encoded = buildFindingsIndexFromSarif(sarif('file:///repo/source%2520.ts'))
    const plain = buildFindingsIndexFromSarif(sarif('/repo/source%20.ts'))

    assert.strictEqual(encoded.findings[0].sink.file, 'repo/source%20.ts')
    assert.strictEqual(encoded.findings[0].findingId, plain.findings[0].findingId)
  })

  it('decodes Unicode filenames in file URIs', () => {
    const index = buildFindingsIndexFromSarif(sarif('file:///repo/%E7%A4%BA%E4%BE%8B.ts'))
    assert.strictEqual(index.findings[0].sink.file, 'repo/示例.ts')
  })

  it('remaps result, trace, and index lines against unencoded change filenames', () => {
    const base = sarif('file:///repo/source%20%231%25.ts')
    const empty: SarifLog = { runs: [{ results: [] }] }
    const merged = mergeSarifFindings(
      base,
      buildFindingsIndexFromSarif(base),
      empty,
      buildFindingsIndexFromSarif(empty),
      {
        epChanges: [
          {
            status: 'modified',
            epKey: 'repo/source #1%.ts|edited|ENTRY|1|1|fixture',
            fileOld: 'repo/source #1%.ts',
            fileNew: 'repo/source #1%.ts',
            rangeOld: [1, 1],
            rangeNew: [1, 3],
          },
        ],
      }
    )
    const result = merged.sarif.runs![0].results![0]

    assert.strictEqual(result.locations![0].physicalLocation!.region!.startLine, 12)
    assert.strictEqual(
      result.codeFlows![0].threadFlows![0].locations![0].location!.physicalLocation!.region!.startLine,
      6
    )
    assert.strictEqual(merged.findingsIndex.findings[0].sink.startLine, 12)
    assert.strictEqual(merged.findingsIndex.findings[0].source!.startLine, 6)
  })

  it('matches decoded source roots and emits an encoded URI after relocating a report', () => {
    const base = sarif('file:///base%20workspace/src/file%2520.ts')
    const empty: SarifLog = { runs: [{ results: [] }] }
    const merged = mergeSarifFindings(
      base,
      buildFindingsIndexFromSarif(base),
      empty,
      buildFindingsIndexFromSarif(empty),
      { epChanges: [] },
      { baseRoot: 'base workspace', headRoot: 'head workspace #%' }
    )
    const actual = merged.sarif.runs![0].results![0].locations![0].physicalLocation!.artifactLocation!.uri!

    assert.strictEqual(actual, 'file:///head%20workspace%20%23%25/src/file%2520.ts')
    assert.strictEqual(new URL(actual).hash, '')
    assert.strictEqual(new URL(actual).search, '')
  })

  it('accepts legacy malformed percent escapes without throwing', () => {
    const index = buildFindingsIndexFromSarif(sarif('file:///repo/file%.ts'))
    assert.strictEqual(index.findings[0].sink.file, 'repo/file%.ts')
  })

  it('preserves literal percent sequences in ordinary filesystem paths', () => {
    const index = buildFindingsIndexFromSarif(sarif('/repo/source%20.ts'))
    assert.strictEqual(index.findings[0].sink.file, 'repo/source%20.ts')
  })
})
