import * as assert from 'assert'
import { afterEach, beforeEach, describe, it } from 'mocha'

const completeEntryPoint = require('../../src/checker/taint/common-kit/entry-points-util')
const EntryPoint = require('../../src/engine/analyzer/common/entrypoint/entrypoint')
const constants = require('../../src/util/constant')
const config = require('../../src/config')

function symbolWithSource(sourcefile: string | undefined) {
  return { ast: { node: { loc: { sourcefile }, id: { name: 'handler' } } } }
}

describe('completeEntryPoint prefix and null guards', () => {
  let originalPrefix: PropertyDescriptor | undefined

  beforeEach(() => {
    originalPrefix = Object.getOwnPropertyDescriptor(config, 'maindirPrefix')
  })

  afterEach(() => {
    if (originalPrefix) Object.defineProperty(config, 'maindirPrefix', originalPrefix)
    else delete config.maindirPrefix
  })

  const paths: Array<[string, string, string, string]> = [
    ['relative source', '/repo/project/', 'src/controllers/user.ts', 'src/controllers/user.ts'],
    ['short source', '/a/very/long/repository/prefix/', 'app.ts', 'app.ts'],
    ['external source', '/repo/project/', '/external/module/app.ts', '/external/module/app.ts'],
    ['sibling directory', '/repo', '/repository/app.ts', '/repository/app.ts'],
    ['sibling with trailing separator', '/repo/', '/repository/app.ts', '/repository/app.ts'],
    ['POSIX trailing separator', '/repo/', '/repo/app/index.js', 'app/index.js'],
    ['POSIX directory boundary', '/repo', '/repo/app/index.js', '/app/index.js'],
    ['exact mixed suffix', '/repo/', '/repo/app\\index.js', 'app\\index.js'],
    ['POSIX root', '/', '/app/index.js', 'app/index.js'],
    ['equal directory', '/repo', '/repo', ''],
    ['empty source', '/repo/', '', ''],
    ['empty prefix', '', '/repo/app.ts', '/repo/app.ts'],
    ['relative directory prefix', 'src/', 'src/app.ts', 'app.ts'],
    ['relative component boundary', 'src', 'src/app.ts', '/app.ts'],
    ['relative sibling', 'src', 'src-old/app.ts', 'src-old/app.ts'],
    ['POSIX case mismatch', '/Repo/', '/repo/app.ts', '/repo/app.ts'],
    ['Windows exact prefix', 'C:\\repo\\', 'C:\\repo\\app\\index.js', 'app\\index.js'],
    ['Windows forward prefix', 'C:/repo/', 'C:\\repo\\app\\index.js', 'app\\index.js'],
    ['Windows backward prefix', 'C:\\repo\\', 'C:/repo/app/index.js', 'app/index.js'],
    ['Windows mixed separators', 'C:/repo\\', 'C:\\repo/app\\index.js', 'app\\index.js'],
    ['Windows drive case', 'c:\\repo\\', 'C:\\repo\\app\\index.js', 'app\\index.js'],
    ['Windows drive and separators', 'c:/repo/', 'C:\\repo\\app\\index.js', 'app\\index.js'],
    ['Windows boundary', 'c:/repo', 'C:\\repo\\app\\index.js', '\\app\\index.js'],
    ['Windows sibling', 'c:/repo', 'C:\\repository\\app.ts', 'C:\\repository\\app.ts'],
    ['Windows other drive', 'c:/repo/', 'D:\\repo\\app.ts', 'D:\\repo\\app.ts'],
    ['Windows directory case mismatch', 'c:/Repo/', 'C:\\repo\\app.ts', 'C:\\repo\\app.ts'],
    ['UNC separators', '//server/share/', '\\\\server\\share\\app.ts', 'app.ts'],
    ['UNC sibling', '//server/share', '\\\\server\\share-old\\app.ts', '\\\\server\\share-old\\app.ts'],
    ['Unicode suffix', '/项目/', '/项目/控制器\\用户.ts', '控制器\\用户.ts'],
    ['suffix spelling', '/repo/', '/repo/./src/../app.ts', './src/../app.ts'],
  ]

  for (const [name, prefix, sourcefile, expected] of paths) {
    it(`handles ${name}`, () => {
      config.maindirPrefix = prefix
      assert.strictEqual(completeEntryPoint(symbolWithSource(sourcefile)).filePath, expected)
    })
  }

  for (const prefix of [undefined, null, false, true, 0, 42, {}, { length: 10 }, ['repo/']]) {
    it(`ignores a non-string prefix ${JSON.stringify(prefix)}`, () => {
      config.maindirPrefix = prefix
      const sourcefile = '/repo/app.ts'
      assert.strictEqual(completeEntryPoint(symbolWithSource(sourcefile)).filePath, sourcefile)
    })
  }

  it('does not read length on a non-string prefix', () => {
    config.maindirPrefix = {
      get length() {
        throw new Error('invalid prefix length must not be read')
      },
    }
    assert.strictEqual(completeEntryPoint(symbolWithSource('/repo/app.ts')).filePath, '/repo/app.ts')
  })

  for (const main of [undefined, null]) {
    it(`returns an EntryPoint for ${main}`, () => {
      config.maindirPrefix = '/repo/'
      const result = completeEntryPoint(main)
      assert.ok(result instanceof EntryPoint)
      assert.strictEqual(result.type, constants.ENGIN_START_FUNCALL)
      assert.deepStrictEqual(result.entryPointSymVal, {})
      assert.deepStrictEqual(result.argValues, [])
      for (const key of ['scopeVal', 'parent', 'filePath', 'functionName', 'funcReceiverType']) {
        assert.strictEqual(result[key], undefined)
      }
      assert.strictEqual(result.attribute, 'HTTP')
      assert.strictEqual(result.isPreProcess, false)
    })
  }

  for (const main of [{}, { ast: {} }, { ast: { node: {} } }, { ast: { node: { loc: {} } } }]) {
    it(`accepts missing source metadata ${JSON.stringify(main)}`, () => {
      config.maindirPrefix = '/repo/'
      assert.strictEqual(completeEntryPoint(main).filePath, undefined)
    })
  }

  it('preserves valid symbol fields and identity without mutation', () => {
    config.maindirPrefix = '/repo'
    const parent = Object.freeze({ name: 'scope' })
    const main = Object.freeze({
      ...symbolWithSource('/repo/app.ts'),
      parent,
      functionName: 'explicitHandler',
      funcReceiverType: 'Controller',
    })
    const result = completeEntryPoint(main, true)
    assert.strictEqual(result.entryPointSymVal, main)
    assert.strictEqual(result.scopeVal, parent)
    assert.strictEqual(result.parent, parent)
    assert.strictEqual(result.functionName, 'explicitHandler')
    assert.strictEqual(result.funcReceiverType, 'Controller')
    assert.strictEqual(result.filePath, '/app.ts')
    assert.strictEqual(result.isPreProcess, true)
    assert.strictEqual(result.attribute, 'HTTP')
    assert.deepStrictEqual(result.argValues, [])
  })

  it('preserves explicit filePath priority and exact bytes', () => {
    config.maindirPrefix = '/repo/'
    const main = { ...symbolWithSource('/repo/fallback.ts'), filePath: '/explicit\\app.ts' }
    assert.strictEqual(completeEntryPoint(main).filePath, main.filePath)
  })

  it('preserves empty-field fallbacks', () => {
    config.maindirPrefix = '/repo/'
    const result = completeEntryPoint({ ...symbolWithSource('/repo/app.ts'), filePath: '', functionName: '' })
    assert.strictEqual(result.filePath, 'app.ts')
    assert.strictEqual(result.functionName, 'handler')
  })

  it('creates independent argument arrays and nullish fallback symbols', () => {
    const first = completeEntryPoint(null, true)
    const second = completeEntryPoint(undefined)
    assert.notStrictEqual(first.argValues, second.argValues)
    assert.notStrictEqual(first.entryPointSymVal, second.entryPointSymVal)
    assert.strictEqual(first.isPreProcess, true)
  })
})
