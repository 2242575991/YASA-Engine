import * as assert from 'assert'
import { describe, it } from 'mocha'

const locationUtil = require('../../src/checker/antql/util/location-util')
const symbolUtil = require('../../src/checker/antql/util/symbol-util')

describe('AntQL location-util and symbol-util cross-platform & backtracking guards', function () {
  it('parses and compares Windows drive-letter QL location strings without shifting line/column fields', function () {
    const parsed = locationUtil.convertQLLocationStringToUastLocation('C:\\workspace\\demo\\app.js:14:2:18:20', '.')
    assert.strictEqual(parsed.sourcefile, 'C:\\workspace\\demo\\app.js')
    assert.strictEqual(parsed.start.line, 14)
    assert.strictEqual(parsed.start.column, 2)
    assert.strictEqual(parsed.end.line, 18)
    assert.strictEqual(parsed.end.column, 20)

    const uastLoc = {
      sourcefile: 'c:/workspace/demo/src/handler.ts',
      start: { line: 10, column: 4 },
      end: { line: 12, column: 9 },
    }
    const found = locationUtil.findUastLocationInList(uastLoc, ['src\\handler.ts:10:4:12:8'], 'C:\\workspace\\demo')
    assert.strictEqual(found, 'src\\handler.ts:10:4:12:8')
  })

  it('strips prefixPath cleanly without leaking leading separators or producing negative endColumn', function () {
    const uastLoc = {
      sourcefile: '/repo/src/index.js',
      start: { line: 1, column: 0 },
      end: { line: 3, column: 0 },
    }
    assert.strictEqual(locationUtil.convertUastLocationToString(uastLoc, '/repo'), 'src/index.js:1:0:3:0')
    // Unrelated path that does NOT start with prefixPath must remain intact
    const externalLoc = {
      sourcefile: '/other/pkg/lib.js',
      start: { line: 5, column: 1 },
      end: { line: 5, column: 8 },
    }
    assert.strictEqual(
      locationUtil.convertUastLocationToString(externalLoc, '/repo_longer_prefix'),
      '/other/pkg/lib.js:5:1:5:7'
    )
  })

  it('supports backtracking on ** followed by repeated tokens, **.*, consecutive **, and nullish inputs', function () {
    assert.strictEqual(symbolUtil.matchPattern('com.foo.service.foo.UserController', 'com.**.foo.UserController'), true)
    assert.strictEqual(symbolUtil.matchPattern('com.a.b.UserController', 'com.**.*.UserController'), true)
    assert.strictEqual(symbolUtil.matchPattern('com.a.b.bar', 'com.**.**.bar'), true)
    assert.strictEqual(symbolUtil.matchPattern('com.UserController', 'com.**.UserController'), true)
    assert.strictEqual(symbolUtil.matchPattern('com.foo.service.OtherController', 'com.**.foo.UserController'), false)
    assert.strictEqual(symbolUtil.matchPattern(null, 'com.**'), false)
    assert.strictEqual(symbolUtil.matchPattern('com.demo', undefined), false)
  })
})
