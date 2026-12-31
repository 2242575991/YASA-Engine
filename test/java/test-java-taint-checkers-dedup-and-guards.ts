import * as assert from 'assert'
import { afterEach, beforeEach, describe, it } from 'mocha'

const Config = require('../../src/config')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const JavaTaintChecker = require('../../src/checker/taint/java/java-taint-checker')
const JavaDefaultTaintChecker = require('../../src/checker/taint/java/java-default-taint-checker')

function buildMockSpringPackageTree() {
  const methodAst = {
    type: 'FunctionDefinition',
    id: { type: 'Identifier', name: 'searchOrder' },
    _meta: { modifiers: ['@GetMapping'] },
    loc: { sourcefile: 'src/main/java/com/example/OrderController.java', start: { line: 15 }, end: { line: 28 } },
    parameters: [
      {
        type: 'VariableDeclaration',
        id: {
          type: 'Identifier',
          name: 'keyword',
          loc: { start: { line: 15, column: 20 }, end: { line: 15, column: 27 } },
        },
      },
    ],
  }
  const fclos: any = {
    vtype: 'fclos',
    sid: 'searchOrder',
    ast: { node: methodAst, fdef: methodAst },
  }
  const controllerClass: any = {
    vtype: 'class',
    sid: 'OrderController',
    members: new Map<string, any>([['searchOrder', fclos]]),
    value: { searchOrder: fclos },
  }
  fclos.parent = controllerClass
  const examplePkg: any = {
    vtype: 'package',
    sid: 'example',
    members: new Map<string, any>([['OrderController', controllerClass]]),
  }
  const comPkg: any = {
    vtype: 'package',
    sid: 'com',
    members: new Map<string, any>([['example', examplePkg]]),
  }
  const rootPackages: any = {
    vtype: 'package',
    sid: '<packages>',
    members: new Map<string, any>([['com', comPkg]]),
  }
  return { rootPackages, fclos }
}

describe('JavaTaintChecker and JavaDefaultTaintChecker deduplication and package guards', () => {
  let prevEntryPointMode: unknown
  let prevEpAndSource: unknown

  beforeEach(() => {
    prevEntryPointMode = Config.entryPointMode
    prevEpAndSource = Config.entryPointAndSourceAtSameTime
  })

  afterEach(() => {
    Config.entryPointMode = prevEntryPointMode
    Config.entryPointAndSourceAtSameTime = prevEpAndSource
  })

  it('resets entryPoints and deduplicates self-collected TaintSource rules across repeated prepareEntryPoints calls', () => {
    Config.entryPointMode = 'SELF_COLLECT'
    Config.entryPointAndSourceAtSameTime = true
    const { rootPackages } = buildMockSpringPackageTree()
    const topScope = { context: { packages: rootPackages } }

    const checker = new JavaTaintChecker(new ResultManager())
    checker.prepareEntryPoints({}, topScope)
    assert.strictEqual(checker.entryPoints.length, 1)
    assert.strictEqual(checker.checkerRuleConfigContent.sources.TaintSource.length, 1)

    checker.prepareEntryPoints({}, topScope)
    assert.strictEqual(checker.entryPoints.length, 1)
    assert.strictEqual(checker.checkerRuleConfigContent.sources.TaintSource.length, 1)

    const defaultChecker = new JavaDefaultTaintChecker(new ResultManager())
    defaultChecker.prepareEntryPoints(null, topScope)
    assert.strictEqual(defaultChecker.entryPoints.length, 1)
    assert.strictEqual(defaultChecker.checkerRuleConfigContent.sources.TaintSource.length, 1)

    defaultChecker.prepareEntryPoints(null, topScope)
    assert.strictEqual(defaultChecker.entryPoints.length, 1)
    assert.strictEqual(defaultChecker.checkerRuleConfigContent.sources.TaintSource.length, 1)
  })

  it('normalizes slash-delimited and leading/trailing-dot packageName configs in ONLY_CUSTOM mode', () => {
    Config.entryPointMode = 'ONLY_CUSTOM'
    const { rootPackages } = buildMockSpringPackageTree()
    const topScope = { context: { packages: rootPackages } }

    const checker = new JavaTaintChecker(new ResultManager())
    checker.checkerRuleConfigContent = {
      entrypoints: [
        { packageName: 'com/example/OrderController', functionName: 'searchOrder' },
        { packageName: '..com.example.OrderController.', functionName: 'searchOrder' },
        { packageName: '...', functionName: 'searchOrder' },
        { packageName: 'com.example.OrderController', functionName: '' },
      ],
    }
    checker.prepareEntryPoints({}, topScope)
    assert.strictEqual(checker.entryPoints.length, 2)

    const defaultChecker = new JavaDefaultTaintChecker(new ResultManager())
    defaultChecker.checkerRuleConfigContent = {
      entrypoints: [{ packageName: 'com\\example\\OrderController', functionName: 'searchOrder' }],
    }
    defaultChecker.prepareEntryPoints({}, topScope)
    assert.strictEqual(defaultChecker.entryPoints.length, 1)
  })

  it('tolerates nullish checkerRuleConfigContent, analyzer, and topScope without throwing', () => {
    const checker = new JavaTaintChecker(new ResultManager())
    checker.checkerRuleConfigContent = undefined
    assert.doesNotThrow(() => {
      checker.prepareEntryPoints(null, null)
      checker.prepareEntryPoints({}, { context: {} })
    })
    assert.deepStrictEqual(checker.entryPoints, [])

    const defaultChecker = new JavaDefaultTaintChecker(new ResultManager())
    defaultChecker.checkerRuleConfigContent = undefined
    assert.doesNotThrow(() => {
      defaultChecker.prepareEntryPoints(null, null)
      defaultChecker.prepareEntryPoints(undefined, { context: {} })
    })
    assert.deepStrictEqual(defaultChecker.entryPoints, [])
  })
})
