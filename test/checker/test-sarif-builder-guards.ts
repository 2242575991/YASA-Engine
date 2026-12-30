import * as assert from 'assert'
import { describe, it } from 'mocha'

const {
  prepareCallstackElements,
  prepareLocation,
  prepareResult,
  prepareSarifFormat,
  prepareTrace,
} = require('../../src/engine/analyzer/common/sarif')
const TaintOutputStrategy = require('../../src/checker/common/output/taint-output-strategy')

function frame(nodeHash: unknown, vtype = 'fclos'): any {
  return { vtype, ast: { node: { _meta: { nodehash: nodeHash } } } }
}

function location(snippetText: unknown = 'checked', properties?: Record<string, unknown>): any {
  return prepareLocation(2, 3, 4, 5, 'file:///sample.js', snippetText, 'node', 'value', properties)
}

function result(tags: unknown, callstack?: unknown, properties?: Record<string, unknown>): any {
  return prepareResult(
    'finding',
    'error',
    1,
    { functionName: 'entry' },
    { sinkRule: 'sink' },
    prepareTrace([]),
    location(),
    tags,
    callstack,
    properties
  )
}

describe('SARIF builder callstack guards', () => {
  for (const input of [undefined, null, false, 42, 'frames', {}, { length: 1 }, new Set()]) {
    it(`ignores a non-array callstack: ${String(input)}`, () => {
      assert.deepStrictEqual(prepareCallstackElements(input), [])
      assert.deepStrictEqual(prepareCallstackElements(input, { _meta: { nodehash: 'sink' } }), [
        { type: 1, nodeHash: 'sink' },
      ])
    })
  }

  it('skips sparse, nullish, unsupported and unhashed frames without changing valid order', () => {
    const frames = [
      ,
      null,
      undefined,
      false,
      42,
      'frame',
      {},
      { vtype: 'fclos' },
      { vtype: 'scope', ast: null },
      frame(undefined),
      frame(null),
      frame(42),
      frame(''),
      frame('ignored', 'object'),
      frame('first'),
      frame('second', 'scope'),
      frame('first'),
    ]
    assert.deepStrictEqual(prepareCallstackElements(frames, { _meta: { nodehash: 'sink' } }), [
      { type: 0, nodeHash: 'first' },
      { type: 0, nodeHash: 'second' },
      { type: 0, nodeHash: 'first' },
      { type: 1, nodeHash: 'sink' },
    ])
    assert.strictEqual(frames.length, 17)
    assert.strictEqual(0 in frames, false)
  })

  for (const sink of [undefined, null, {}, { _meta: null }, { _meta: {} }, false, 42, 'sink']) {
    it(`omits an unhashed sink: ${JSON.stringify(sink)}`, () => {
      assert.deepStrictEqual(prepareCallstackElements([frame('method')], sink), [{ type: 0, nodeHash: 'method' }])
    })
  }

  for (const nodehash of [undefined, null, '', 0, 42, false, {}, []]) {
    it(`rejects an invalid sink hash: ${JSON.stringify(nodehash)}`, () => {
      const callstack = prepareCallstackElements([], { _meta: { nodehash } })
      assert.deepStrictEqual(callstack, [])
      assert.deepStrictEqual(JSON.parse(JSON.stringify(callstack)), [])
    })
  }

  it('keeps valid duplicate hashes and does not mutate frozen input', () => {
    const frames = Object.freeze([Object.freeze(frame('same'))])
    const sink = Object.freeze({ _meta: Object.freeze({ nodehash: 'same' }) })
    assert.deepStrictEqual(prepareCallstackElements(frames, sink), [
      { type: 0, nodeHash: 'same' },
      { type: 1, nodeHash: 'same' },
    ])
  })
})

describe('SARIF builder trace guards', () => {
  for (const input of [undefined, null, false, 42, 'locations', {}, { length: 2 }, new Set()]) {
    it(`keeps the empty trace envelope for a non-array: ${String(input)}`, () => {
      assert.deepStrictEqual(prepareTrace(input), [{ threadFlows: [{ locations: [] }] }])
    })
  }

  it('keeps exact valid Step 0/Step 1 output and location properties', () => {
    const first = location('source', { kind: 'source' })
    const second = location('sink')
    const locations = Object.freeze([Object.freeze(first), Object.freeze(second)])
    assert.deepStrictEqual(prepareTrace(locations), [
      {
        threadFlows: [
          {
            locations: [
              {
                location: {
                  message: { text: 'Step 0' },
                  physicalLocation: first.physicalLocation,
                  properties: { kind: 'source' },
                },
              },
              {
                location: {
                  message: { text: 'Step 1' },
                  physicalLocation: second.physicalLocation,
                },
              },
            ],
          },
        ],
      },
    ])
  })

  it('skips malformed entries and numbers retained locations from zero', () => {
    const first = location('source')
    const second = location('sink')
    const locations = [, null, first, undefined, false, 42, 'invalid', second]
    assert.deepStrictEqual(prepareTrace(locations), prepareTrace([first, second]))
    assert.strictEqual(0 in locations, false)
    assert.strictEqual(locations.length, 8)
  })

  it('retains optional physical locations and empty property bags as before', () => {
    assert.deepStrictEqual(prepareTrace([{}, { properties: {} }]), [
      {
        threadFlows: [
          {
            locations: [
              { location: { message: { text: 'Step 0' }, physicalLocation: undefined } },
              { location: { message: { text: 'Step 1' }, physicalLocation: undefined, properties: {} } },
            ],
          },
        ],
      },
    ])
  })
})

describe('SARIF builder result and snippet guards', () => {
  for (const [input, expected] of [
    [undefined, ''],
    [null, ''],
    [0, '0'],
    [false, 'false'],
    [42, '42'],
    [{ value: 1 }, '[object Object]'],
    [['a', 'b'], 'a,b'],
    ['', ''],
    ['unchanged\ntext', 'unchanged\ntext'],
  ]) {
    it(`normalizes snippet text: ${JSON.stringify(input)}`, () => {
      const actual = prepareLocation(2, 3, 4, 5, 'file:///sample.js', input, 'node')
      assert.strictEqual(actual.physicalLocation.region.snippet.text, expected)
      assert.strictEqual(JSON.parse(JSON.stringify(actual)).physicalLocation.region.snippet.text, expected)
    })
  }

  for (const tags of [undefined, null, [], {}, false, 42, 'tags', [null, undefined, false, 42, 'tag']]) {
    it(`preserves the empty-string sanitizer default: ${JSON.stringify(tags)}`, () => {
      assert.strictEqual(result(tags).matchedSanitizerTags, '')
    })
  }

  it('preserves formatted valid sanitizer tags while ignoring nullish entries', () => {
    const tag = Object.freeze({
      id: 'guard',
      sanitizerType: 'FunctionCallSanitizer',
      sanitizerScenario: 'test',
      node: { type: 'Identifier', name: 'checked' },
    })
    const expected =
      '[{"id":"guard","sanitizerType":"FunctionCallSanitizer","sanitizerScenario":"test","codeSnippet":"checked","callstackElements":[]}]'
    assert.strictEqual(result([tag]).matchedSanitizerTags, expected)
    assert.strictEqual(result(Object.freeze([null, tag, undefined])).matchedSanitizerTags, expected)
  })

  it('defaults only nullish result callstacks to independent empty arrays', () => {
    const first = result([], undefined)
    const second = result([], null)
    assert.deepStrictEqual(first.callstack, [])
    assert.deepStrictEqual(second.callstack, [])
    assert.notStrictEqual(first.callstack, second.callstack)
    const frames = Object.freeze([{ type: 0, nodeHash: 'method' }])
    assert.strictEqual(result([], frames).callstack, frames)
  })

  it('keeps valid location fields, affected names and nonempty properties unchanged', () => {
    const properties = { confidence: 0.9 }
    const actual = location('checked', properties)
    assert.deepStrictEqual(actual, {
      physicalLocation: {
        artifactLocation: { uri: 'file:///sample.js' },
        region: {
          startLine: 2,
          startColumn: 3,
          endLine: 4,
          endColumn: 5,
          snippet: { text: 'checked', affectedNodeName: 'value' },
        },
        nodeHash: 'node',
      },
      properties,
    })
    assert.strictEqual(actual.properties, properties)
    assert.strictEqual(result([], [], properties).properties, properties)
    assert.ok(!('properties' in location('checked', {})))
    assert.ok(!('properties' in result([], [], {})))
    const unnamed = prepareLocation(0, 0, 0, 0, 'synthetic', '', undefined, 42)
    assert.deepStrictEqual(unnamed.physicalLocation.region.snippet, { text: '' })
  })

  it('serializes a synthetic finding through the real taint output strategy', () => {
    const strategy = new TaintOutputStrategy()
    const report = strategy.getTaintFlowAsSarif(
      [
        {
          desc: 'synthetic finding',
          severity: 1,
          sourcefile: 'sample.js',
          node: {
            type: 'Identifier',
            name: 'value',
            _prettyPrint: 42,
            loc: { sourcefile: 'sample.js', start: { line: 1, column: 0 }, end: { line: 1, column: 5 } },
          },
          trace: [],
          callstack: null,
          matchedSanitizerTags: null,
        },
      ],
      {}
    )
    const finding = JSON.parse(JSON.stringify(report)).runs[0].results[0]
    assert.deepStrictEqual(finding.callstack, [])
    assert.strictEqual(finding.locations[0].physicalLocation.region.snippet.text, '42')
    assert.strictEqual(finding.matchedSanitizerTags, '')
  })

  it('keeps the SARIF 2.1.0 wrapper and valid result fields unchanged', () => {
    const finding = result([], [{ type: 1, nodeHash: 'sink' }])
    const report = prepareSarifFormat([finding], [])
    assert.deepStrictEqual(report, {
      runs: [{ tool: { driver: { name: 'yasa', version: '0.1' } }, graphs: [], results: [finding] }],
      version: '2.1.0',
    })
    assert.deepStrictEqual(finding.message, { text: 'finding' })
    assert.strictEqual(finding.level, 'error')
    assert.strictEqual(finding.rank, 1)
    assert.deepStrictEqual(finding.entrypoint, { functionName: 'entry' })
    assert.deepStrictEqual(finding.sinkInfo, { sinkRule: 'sink' })
    assert.deepStrictEqual(finding.codeFlows, [{ threadFlows: [{ locations: [] }] }])
  })
})
