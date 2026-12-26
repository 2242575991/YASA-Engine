import * as assert from 'assert'
import * as fs from 'fs'
import * as path from 'path'
import { fileURLToPath, pathToFileURL } from 'url'
import { afterEach, describe, it } from 'mocha'

const Config = require('../../src/config')
const { sourceFileURI } = require('../../src/util/finding-util')
const TaintOutputStrategy = require('../../src/checker/common/output/taint-output-strategy')
const { parseSingleFile } = require('../../src/engine/parser/javascript/js-ast-builder')

describe('SARIF file URIs', () => {
  const originalPrefix = Config.maindirPrefix
  const originalTraceStrategy = Config.taintTraceOutputStrategy

  afterEach(() => {
    Config.maindirPrefix = originalPrefix
    Config.taintTraceOutputStrategy = originalTraceStrategy
  })

  const cases = [
    {
      label: 'spaces and reserved characters in a POSIX path',
      file: '/project name/source#1?draft%.ts',
      uri: 'file:///project%20name/source%231%3Fdraft%25.ts',
    },
    {
      label: 'Windows drive paths with backslashes',
      file: 'C:\\project name\\source#1%.ts',
      uri: 'file:///C:/project%20name/source%231%25.ts',
    },
    {
      label: 'Windows UNC paths',
      file: '\\\\server\\shared folder\\source#1.ts',
      uri: 'file://server/shared%20folder/source%231.ts',
    },
    {
      label: 'Unicode filenames',
      file: '/project/示例.ts',
      uri: 'file:///project/%E7%A4%BA%E4%BE%8B.ts',
    },
    {
      label: 'literal percent-encoded-looking filenames',
      file: '/project/source%20name.ts',
      uri: 'file:///project/source%2520name.ts',
    },
  ]

  for (const { label, file, uri } of cases) {
    it(`encodes ${label} without introducing a query or fragment`, () => {
      Config.maindirPrefix = ''
      const actual = sourceFileURI(file)

      assert.strictEqual(actual, uri)
      assert.strictEqual(new URL(actual).search, '')
      assert.strictEqual(new URL(actual).hash, '')
    })
  }

  it('preserves prefix shortening before URI encoding', () => {
    Config.maindirPrefix = '/project'
    assert.strictEqual(sourceFileURI('/project/src/source #1.ts'), 'file:///src/source%20%231.ts')
  })

  it('preserves the existing empty and ordinary path behavior', () => {
    Config.maindirPrefix = ''
    assert.strictEqual(sourceFileURI(''), '')
    assert.strictEqual(sourceFileURI('/project/source.ts'), 'file:///project/source.ts')
    assert.strictEqual(sourceFileURI('src/source.ts'), 'file:///src/source.ts')
  })

  it('uses the same round-trippable file URI in a result and its code flow', () => {
    Config.maindirPrefix = ''
    Config.taintTraceOutputStrategy = 'callstack-only'
    fs.mkdirSync(path.join(process.cwd(), 'report'), { recursive: true })
    const directory = fs.mkdtempSync(path.join(process.cwd(), 'report', 'sarif uri #%-'))
    const sourcefile = path.join(directory, 'source #1%.js')
    const source = 'consume(value);'
    fs.writeFileSync(sourcefile, source)

    try {
      const ast = parseSingleFile(source, { sourcefile })
      const node = ast.body[0].expression
      node._prettyPrint = source.slice(0, -1)
      node._meta.nodehash = 'sarif-uri-sink'
      const finding = {
        type: 'taint_flow_js_input',
        desc: 'URI regression fixture',
        severity: 1,
        sourcefile,
        node,
        trace: [{ file: sourcefile, line: 1, node, tag: 'SINK: ' }],
        callstack: [],
      }
      const report = new TaintOutputStrategy().getTaintFlowAsSarif([finding], [])
      const result = report.runs[0].results[0]
      const expected = pathToFileURL(sourcefile).href
      const resultUri = result.locations[0].physicalLocation.artifactLocation.uri
      const traceUri = result.codeFlows[0].threadFlows[0].locations[0].location.physicalLocation.artifactLocation.uri

      assert.strictEqual(resultUri, expected)
      assert.strictEqual(traceUri, expected)
      assert.strictEqual(fileURLToPath(resultUri), sourcefile)
      assert.strictEqual(fileURLToPath(traceUri), sourcefile)
      assert.strictEqual(node.loc.start.column, 1, 'report serialization must preserve parser coordinates')
    } finally {
      fs.rmSync(directory, { recursive: true, force: true })
    }
  })
})
