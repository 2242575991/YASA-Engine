import * as assert from 'assert'
import { afterEach, beforeEach, describe, it } from 'mocha'

const Config = require('../../src/config')
const ResultManager = require('../../src/engine/analyzer/common/result-manager')
const SourceLine = require('../../src/engine/analyzer/common/source-line')
const GoCallchainChecker = require('../../src/checker/callchain/go/go-callchain-checker')
const PhpCallchainChecker = require('../../src/checker/callchain/php/php-callchain-checker')

describe('GoCallchainChecker and PhpCallchainChecker cross-platform and null-safety guards', () => {
  let prevEntryPointMode: unknown
  let prevMaindir: unknown
  let prevMaindirPrefix: unknown

  beforeEach(() => {
    prevEntryPointMode = Config.entryPointMode
    prevMaindir = Config.maindir
    prevMaindirPrefix = Config.maindirPrefix
  })

  afterEach(() => {
    Config.entryPointMode = prevEntryPointMode
    Config.maindir = prevMaindir
    Config.maindirPrefix = prevMaindirPrefix
  })

  it('matches Windows backslash sourcefiles and receiver methods in GoCallchainChecker without duplicate accumulation', () => {
    Config.entryPointMode = 'ONLY_CUSTOM'
    Config.maindir = 'C:\\goapp'
    Config.maindirPrefix = 'C:\\goapp'

    const methodAst = {
      type: 'FunctionDefinition',
      id: { name: 'ExecTask' },
      loc: { sourcefile: 'C:\\goapp\\internal\\runner\\worker.go', start: { line: 12 }, end: { line: 25 } },
    }
    const receiverClass = {
      ast: { node: { type: 'ClassDefinition', id: { name: 'Worker' } } },
      _field: {},
    }
    const methodFclos: any = {
      vtype: 'fclos',
      sid: 'ExecTask',
      parent: receiverClass,
      ast: { node: methodAst, fdef: methodAst },
    }
    ;(receiverClass._field as any).ExecTask = methodFclos
    const packages = { _field: { Worker: receiverClass } }

    const checker = new GoCallchainChecker(new ResultManager())
    checker.checkerRuleConfigContent = {
      entrypoints: [
        {
          filePath: 'internal/runner/worker.go',
          funcReceiverType: 'Worker',
          functionName: 'ExecTask',
          attribute: 'RPC',
        },
      ],
    }

    const analyzer: any = {
      topScope: { context: { packages } },
      getCheckerManager: () => ({ Rules: { getRules: () => [] } }),
    }

    checker.triggerAtStartOfAnalyze(analyzer, null, null, null, null)
    assert.strictEqual(checker.entryPoints.length, 1)
    assert.strictEqual(checker.entryPoints[0].funcReceiverType, 'Worker')

    checker.triggerAtStartOfAnalyze(analyzer, null, null, null, null)
    assert.strictEqual(checker.entryPoints.length, 1)
  })

  it('matches Windows PHP paths and binds CompileUnit symbols for custom fileBegin PHP entrypoints', () => {
    Config.entryPointMode = 'ONLY_CUSTOM'
    Config.maindir = 'C:\\phpapp'
    Config.maindirPrefix = 'C:\\phpapp'

    const fnAst = {
      type: 'FunctionDefinition',
      id: { name: 'runBackup' },
      loc: { sourcefile: 'C:\\phpapp\\admin\\backup.php', start: { line: 10 }, end: { line: 30 } },
    }
    const fnFclos = {
      vtype: 'fclos',
      sid: 'runBackup',
      ast: { node: fnAst, fdef: fnAst },
    }
    const compileUnitSym = {
      ast: {
        node: {
          type: 'CompileUnit',
          loc: { sourcefile: 'C:\\phpapp\\public\\index.php' },
        },
      },
    }
    const symbolTable = new Map<string, unknown>([['php-cu-1', compileUnitSym]])
    const analyzer: any = {
      symbolTable,
      fileManager: { 'c:/phpapp/public/index.php': { uuid: 'php-cu-1' } },
      topScope: {
        context: {
          packages: { _field: { runBackup: fnFclos } },
        },
      },
      getCheckerManager: () => ({ Rules: { getRules: () => [] } }),
    }

    const checker = new PhpCallchainChecker(new ResultManager())
    checker.checkerRuleConfigContent = {
      entrypoints: [
        { filePath: 'admin/backup.php', functionName: 'runBackup', attribute: 'HTTP' },
        { filePath: 'public/index.php', attribute: 'SCRIPT' },
      ],
    }

    checker.triggerAtStartOfAnalyze(analyzer, null, null, null, null)
    assert.strictEqual(checker.entryPoints.length, 2)
    assert.strictEqual(checker.entryPoints[0].functionName, 'runBackup')
    assert.strictEqual(checker.entryPoints[1].entryPointSymVal, compileUnitSym)
    assert.strictEqual(checker.entryPoints[1].scopeVal, compileUnitSym)
  })

  it('matches <global>.-prefixed and fregex-only PHP callchain sink rules without crashing on missing fsig', () => {
    const rm = new ResultManager()
    const checker = new PhpCallchainChecker(rm)
    checker.checkerRuleConfigContent = {
      sinks: {
        FuncCallTaintSink: [{ fregex: '^shell_exec$', attribute: 'CMD' }],
      },
    }

    const fakeAnalyzer = {
      sourceCodeCache: new Map([['C:/phpapp/cmd.php', ['<?php', 'function run() {', '  shell_exec($cmd);', '}']]]),
    }
    SourceLine.setGlobalAnalyzer(fakeAnalyzer)

    const callerFclos = {
      vtype: 'fclos',
      sid: 'run',
      qid: 'run',
      ast: { node: { id: { name: 'run' }, loc: { sourcefile: 'C:/phpapp/cmd.php', start: { line: 2, column: 0 } } } },
    }
    const sinkFclos = {
      vtype: 'fclos',
      qid: '<global>.shell_exec',
    }
    const callNode = {
      type: 'CallExpression',
      callee: { type: 'Identifier', name: 'shell_exec' },
      loc: { sourcefile: 'C:/phpapp/cmd.php', start: { line: 3, column: 2 }, end: { line: 3, column: 19 } },
    }
    const state = {
      callstack: [callerFclos],
      callsites: [
        {
          code: 'run()',
          nodeHash: 'nh1',
          loc: { sourcefile: 'C:/phpapp/cmd.php', start: { line: 2, column: 0 } },
        },
      ],
    }

    checker.triggerAtFunctionCallBefore(fakeAnalyzer, null, callNode, state, {
      fclos: sinkFclos,
      callInfo: { args: [] },
    })

    const findings = rm.getFindings()?.callchain || []
    assert.strictEqual(findings.length, 1)
    assert.strictEqual(findings[0].sinkRule, '^shell_exec$')
  })

  it('tolerates nullish analyzer, topScope, node, and info inputs in Go and PHP callchain checkers', () => {
    const goChecker = new GoCallchainChecker(new ResultManager())
    const phpChecker = new PhpCallchainChecker(new ResultManager())
    assert.doesNotThrow(() => {
      goChecker.triggerAtStartOfAnalyze(null, null, null, null, null)
      goChecker.triggerAtStartOfAnalyze({ topScope: {} }, null, null, null, null)
      goChecker.triggerAtFunctionCallBefore(null, null, null, null, null)
      phpChecker.triggerAtStartOfAnalyze(null, null, null, null, null)
      phpChecker.triggerAtStartOfAnalyze({ topScope: {} }, null, null, null, null)
      phpChecker.triggerAtFunctionCallBefore(null, null, null, null, null)
    })
  })
})
