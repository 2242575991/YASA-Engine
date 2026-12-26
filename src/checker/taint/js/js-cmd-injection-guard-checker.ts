import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import type { CallExpression } from '../../../types/uast'
import { commandCalleeName, isGuardedCommandArgument, isShellFreeArgvCall } from './js-cmd-injection-guards'

const JsTaintChecker = require('./js-taint-checker')
const Config = require('../../../config')
const Rules = require('../../common/rules-basic-handler')
const CommonUtil = require('../../../util/common-util')
const IntroduceTaint = require('../common-kit/source-util')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')

const CHECKER_ID = 'taint_flow_js_cmd_injection_guard'
const TAINT_TAG = 'JS_INPUT'
const PROCESS_METHODS = ['exec', 'execSync', 'spawn', 'spawnSync', 'execFile', 'execFileSync']
const COMMAND_ONLY = new Set(['exec', 'execSync', 'execaCommand', 'shelljs.exec'])
const BUILTIN_SINKS = [
  ...PROCESS_METHODS.map((method) => `child_process.${method}`),
  ...PROCESS_METHODS,
  'execa',
  'execaCommand',
  'execaSync',
  'shelljs.exec',
].map((fsig) => ({
  fsig,
  args: COMMAND_ONLY.has(fsig) || COMMAND_ONLY.has(fsig.replace(/^child_process\./, '')) ? ['0'] : ['0', '1'],
  attribute: 'CWE-78',
}))
const SOURCE_PATHS = [
  'req.query',
  'req.params',
  'req.body',
  'req.headers',
  'req.url',
  'request.query',
  'request.body',
  'ctx.query',
  'ctx.request.body',
  'process.argv',
  'process.env',
]

type SinkRule = { fsig?: string; args?: Array<string | number>; attribute?: string | string[] }
type Evidence = { qid?: string; sid?: string; object?: unknown }
type CallEvent = { fclos?: Evidence; callInfo?: CallInfo; ret?: unknown }
type State = { callstack?: unknown[]; callsites?: unknown[] }

/** Isolated opt-in sink policy; taint propagation and trace construction stay shared. */
class JsCmdInjectionGuardChecker extends JsTaintChecker {
  constructor(resultManager: unknown) {
    super(resultManager, CHECKER_ID)
    this.desc = 'JavaScript/TypeScript OS command injection (CWE-78)'
    if (!this.checkerRuleConfigContent.sinks?.FuncCallTaintSink?.length) {
      this.checkerRuleConfigContent.sinks = {
        ...this.checkerRuleConfigContent.sinks,
        FuncCallTaintSink: BUILTIN_SINKS.map((rule) => ({ ...rule, args: [...rule.args] })),
      }
    }
    if (this.checkerRuleConfigContent.sources === undefined) {
      this.checkerRuleConfigContent.sources = {
        TaintSource: SOURCE_PATHS.map((path) => ({ path, scopeFile: 'all', scopeFunc: 'all', kind: TAINT_TAG })),
      }
      CommonUtil.initSourceScope(this.sourceScope, this.checkerRuleConfigContent.sources.TaintSource)
    }
  }

  triggerAtFunctionCallBefore(
    analyzer: unknown,
    scope: unknown,
    node: CallExpression,
    state: State | undefined,
    info: CallEvent
  ): void {
    if (Config.analyzer !== 'JavaScriptAnalyzer') return
    IntroduceTaint.introduceFuncArgTaintByRuleConfig(
      info.fclos?.object,
      node,
      info.callInfo,
      this.checkerRuleConfigContent.sources?.FuncCallArgTaintSource
    )
    this.checkSinkAtFunctionCall(node, info.fclos, info.callInfo, state)
  }

  checkSinkAtFunctionCall(
    node: CallExpression,
    fclos: Evidence | undefined,
    callInfo: CallInfo | undefined,
    state?: State
  ): void {
    if (Config.analyzer !== 'JavaScriptAnalyzer' || !Rules.getPreprocessReady() || node.type !== 'CallExpression')
      return
    const syntax = commandCalleeName(node.callee)
    const evidence = [fclos?.qid, ...(node.callee.type === 'Identifier' ? [fclos?.sid] : [])]
      .filter((name): name is string => typeof name === 'string')
      .map((name) =>
        name
          .replace(/node:child_process/g, 'child_process')
          .replace(/require\(['"]?(child_process|shelljs|execa)['"]?\)/g, '$1')
      )
    const rules: SinkRule[] = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink ?? []
    const rule = rules.find(
      ({ fsig }) =>
        fsig &&
        (syntax === fsig || evidence.some((name) => name === fsig || (fsig.includes('.') && name.endsWith(`.${fsig}`))))
    )
    if (!rule?.fsig) return
    const indexes = new Set((rule.args ?? ['0', '1']).map(Number))
    const tainted = (callInfo?.callArgs?.args ?? [])
      .filter((arg) => indexes.has(arg.index))
      .map((arg) => ({
        arg,
        matches: SanitizerChecker.findTagAndMatchedSanitizer(
          node,
          fclos,
          [arg.value],
          null,
          TAINT_TAG,
          true,
          []
        ) as Array<{ nd: unknown; matchedSanitizerTags: unknown[] }>,
      }))
      .filter(({ matches }) => matches.length)
    if (
      isShellFreeArgvCall(
        node,
        rule.fsig,
        tainted.map(({ arg }) => arg.index)
      )
    )
      return
    for (const { arg, matches } of tainted) {
      // A spread argument has no reliable positional or validation proof.
      if (arg.kind === 'positional' && isGuardedCommandArgument(node.arguments[arg.index], node)) continue
      for (const { nd, matchedSanitizerTags } of matches) {
        const finding = this.buildTaintFinding(
          CHECKER_ID,
          this.desc,
          node,
          nd,
          fclos,
          TAINT_TAG,
          `${rule.fsig}\nSINK Attribute: CWE-78`,
          matchedSanitizerTags,
          state?.callstack,
          state?.callsites
        )
        if (!finding || !TaintOutputStrategy.isNewFinding(this.resultManager, finding)) continue
        this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
      }
    }
  }

  /** The inherited field matcher must not report the same sink outside this policy. */
  checkByFieldMatch(): void {}
}

module.exports = JsCmdInjectionGuardChecker
