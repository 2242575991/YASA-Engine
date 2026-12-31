import * as assert from 'assert'
import { afterEach, beforeEach, describe, it } from 'mocha'

const SourceLine = require('../../src/engine/analyzer/common/source-line')
const { PrimitiveValue } = require('../../src/engine/analyzer/common/value/primitive')

describe('source-line Windows signature, cross-platform cache lookup, and null loc guards', () => {
  let prevAnalyzer: any

  beforeEach(() => {
    prevAnalyzer = SourceLine.getGlobalAnalyzer()
  })

  afterEach(() => {
    SourceLine.setGlobalAnalyzer(prevAnalyzer)
  })

  it('resolves getCodeBySourceFile and getCodeByLocation across mixed Windows and POSIX separators and drive casing', () => {
    const analyzer = { sourceCodeCache: new Map<string, string[]>() }
    SourceLine.setGlobalAnalyzer(analyzer)
    SourceLine.storeCode('D:\\project\\app\\service.py', 'import os\ndef run(cmd):\n    os.system(cmd)')

    assert.strictEqual(
      SourceLine.getCodeBySourceFile('d:/project/app/service.py'),
      'import os\ndef run(cmd):\n    os.system(cmd)'
    )
    assert.strictEqual(
      SourceLine.getCodeByLocation({
        sourcefile: 'D:/project/app/service.py',
        start: { line: 2 },
        end: { line: 3 },
      }),
      'def run(cmd):\n    os.system(cmd)'
    )
  })

  it('strips Windows directory prefixes cleanly in addSrcLineInfo array copy signatures', () => {
    const symbolTable = {
      calculateUUID: (_v: any, tag: string) => `uuid_${tag}`,
      has: () => false,
    }
    SourceLine.setGlobalAnalyzer({ symbolTable, sourceCodeCache: new Map() })

    const taintedItem = new PrimitiveValue({ qid: 'x', sid: 'x', value: 'user_input' })
    taintedItem.taint.markSource('PYTHON_INPUT')
    const arrVal: any = [taintedItem]
    arrVal._qid = 'arr'

    const winNode = {
      loc: {
        sourcefile: 'D:\\.hidden.dir\\app\\controller.py',
        start: { line: 10, column: 4 },
        end: { line: 10, column: 18 },
      },
    }
    const res = SourceLine.addSrcLineInfo(arrVal, winNode, winNode.loc.sourcefile, 'ARG: ', 'cmd')
    assert.ok(res._qid.includes('<copied_controller_10_4_10_18_endtag>'), `unexpected _qid: ${res._qid}`)
    assert.ok(!res._qid.includes('D:\\'), `expected Windows prefix stripped: ${res._qid}`)
  })

  it('guards formatSingleTrace and formatTraces against parent nodes lacking loc and nullish trace inputs', () => {
    SourceLine.setGlobalAnalyzer({
      sourceCodeCache: new Map([['D:\\app\\main.py', ['x = input()', 'eval(x)']]]),
    })

    const leafWithoutLoc: any = {
      parent: {
        // intermediate parent without loc!
        loc: undefined,
        parent: {
          loc: { sourcefile: 'd:/app/main.py' },
        },
      },
    }

    assert.doesNotThrow(() => {
      const formatted = SourceLine.formatSingleTrace({
        node: leafWithoutLoc,
        line: 2,
        tag: 'SINK:',
      })
      assert.ok(formatted.includes('eval(x)'), `expected cached line in trace: ${formatted}`)
    })

    assert.strictEqual(SourceLine.formatTraces(null), '')
    assert.strictEqual(SourceLine.formatTraces([]), '')
  })
})
