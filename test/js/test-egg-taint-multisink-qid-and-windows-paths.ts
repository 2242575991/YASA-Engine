import * as assert from 'assert'
import { afterEach, describe, it } from 'mocha'

const Config = require('../../src/config')
const EggTaintChecker = require('../../src/checker/taint/js/egg-taint-checker')
const SanitizerChecker = require('../../src/checker/sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../src/checker/common/output/taint-output-strategy')

describe('EggTaintChecker multi-sink matching, QID prefix slicing, and Windows entrypoint paths', () => {
  const origMaindirPrefix = Config.maindirPrefix
  const origEntryPointMode = Config.entryPointMode

  afterEach(() => {
    Config.maindirPrefix = origMaindirPrefix
    Config.entryPointMode = origEntryPointMode
  })

  it('does not corrupt rewritten this.ctx.service QIDs and strips matching sourcefile prefixes without extension over-slicing', () => {
    Config.maindirPrefix = 'C:\\repo\\egg-app\\'
    const checker = new EggTaintChecker({})

    // Case 1: QID rewritten from Egg.Application.service -> this.ctx.service (does NOT start with file prefix)
    const rewrittenFclos = {
      qid: 'Egg.Application.service.payment.refund',
      ast: { node: { loc: { sourcefile: 'C:\\repo\\egg-app\\app\\service\\payment.js' } } },
    }
    assert.strictEqual(checker.getObj(rewrittenFclos), 'this.ctx.service.payment.refund')

    // Case 2: QID prefixed with dotted relative module path `app.service.payment.refund`
    const filePrefixedFclos = {
      qid: 'app.service.payment.refund',
      ast: { node: { loc: { sourcefile: 'c:/repo/egg-app/app/service/payment.js' } } },
    }
    assert.strictEqual(checker.getObj(filePrefixedFclos), 'refund')

    // Case 3: Nullish inputs and cyclic `_this` chains terminate safely and fall back to string `sid`
    assert.strictEqual(checker.getObj(null), undefined)
    assert.strictEqual(checker.getObj({ sid: 123 }), undefined)
    const a: any = { sid: '<global>.curl' }
    const b: any = {}
    a._this = b
    b._this = a
    assert.strictEqual(checker.getObj(a), 'curl')
  })

  it('evaluates all matching FuncCallTaintSink rules at a single callsite instead of truncating to rule[0]', () => {
    const recordedFindings: any[] = []
    const resultManager = {
      findings: {},
      dedupIndex: {},
      newFinding: (f: any) => recordedFindings.push(f),
    }
    const checker = new EggTaintChecker(resultManager)
    checker.checkerRuleConfigContent = {
      sinks: {
        FuncCallTaintSink: [
          { fsig: 'execCommand', args: ['0'], attribute: 'EggCmdSinkPrimary' },
          { fsig: 'execCommand', args: ['1'], attribute: 'EggCmdSinkOptions' },
        ],
      },
    }

    const origFindTag = SanitizerChecker.findTagAndMatchedSanitizer
    const origIsNew = TaintOutputStrategy.isNewFinding
    const origBuild = checker.buildTaintFinding
    SanitizerChecker.findTagAndMatchedSanitizer = (_n: any, _f: any, args: any[]) =>
      Array.isArray(args) && args.length > 0 ? [{ nd: args[0], matchedSanitizerTags: [] }] : []
    TaintOutputStrategy.isNewFinding = () => true
    checker.buildTaintFinding = (
      _cid: any,
      _desc: any,
      _node: any,
      _nd: any,
      _fclos: any,
      _tag: any,
      ruleName: string
    ) => ({
      ruleName,
    })

    try {
      const node = { type: 'CallExpression', callee: { type: 'Identifier', name: 'execCommand' } }
      const fclos = { sid: 'execCommand' }
      const callInfo = {
        callArgs: {
          args: [
            { index: 0, value: { sid: 'arg0' } },
            { index: 1, value: { sid: 'arg1' } },
          ],
        },
      }
      checker.checkSinkAtFunctionCall(node, fclos, callInfo as any, {})
      assert.strictEqual(recordedFindings.length, 2)
      assert.deepStrictEqual(
        recordedFindings.map((f) => f.ruleName),
        ['execCommand\nSINK Attribute: EggCmdSinkPrimary', 'execCommand\nSINK Attribute: EggCmdSinkOptions']
      )
    } finally {
      SanitizerChecker.findTagAndMatchedSanitizer = origFindTag
      TaintOutputStrategy.isNewFinding = origIsNew
      checker.buildTaintFinding = origBuild
    }
  })

  it('resolves custom Egg entrypoints across Windows backslash module keys and guards malformed entrypoint records', () => {
    Config.entryPointMode = 'ONLY_CUSTOM'
    const checker = new EggTaintChecker({})
    const handlerFclos = { vtype: 'fclos', sid: 'upload' }
    const moduleScope = {
      vtype: 'scope',
      ast: { node: { type: 'CompileUnit', loc: { sourcefile: 'C:\\repo\\egg-app\\app\\controller\\file.js' } } },
      value: { upload: handlerFclos },
      members: new Map([['upload', handlerFclos]]),
    }
    const topScope = {
      members: new Map(),
      context: {
        modules: {
          members: new Map([['C:\\repo\\egg-app\\app\\controller\\file.js', moduleScope]]),
        },
      },
    }
    checker.checkerRuleConfigContent = {
      entrypoints: [
        null,
        { filePath: null, functionName: 'ignored' },
        { filePath: 'app/controller/file.js', functionName: 'upload', attribute: 'EggHTTP' },
      ],
    }

    assert.doesNotThrow(() => {
      checker.prepareEntryPoints({}, topScope, {})
    })
    assert.strictEqual(checker.entryPoints.length, 1)
    assert.strictEqual(checker.entryPoints[0].functionName, 'upload')
    assert.strictEqual(checker.entryPoints[0].entryPointSymVal, handlerFclos)
  })
})
