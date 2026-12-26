import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import type { CallExpression, Node } from '../../../types/uast'
import { isNoSqlArgumentSafe, reference } from './js-nosqli-guards'

const JsTaintChecker = require('./js-taint-checker')
const CommonUtil = require('../../../util/common-util')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')

const CHECKER_ID = 'taint_flow_js_nosql_injection_guard'

type SinkRule = { fsig: string; args: string[]; attribute?: string }
type FunctionEvidence = { qid?: string; sid?: string }
type CallState = { callstack?: unknown[]; callsites?: unknown[] }

const DEFAULT_NOSQL_RULES: SinkRule[] = [
  ...['find', 'findOne', 'findOneAndDelete', 'deleteOne', 'deleteMany', 'countDocuments', 'aggregate'].map(
    (method) => ({
      fsig: `*.${method}`,
      args: ['0'],
      attribute: 'NoSQLInjection',
    })
  ),
  ...['findOneAndUpdate', 'findOneAndReplace', 'updateOne', 'updateMany'].map((method) => ({
    fsig: `*.${method}`,
    args: ['0', '1'],
    attribute: 'NoSQLInjection',
  })),
  { fsig: '*.distinct', args: ['1'], attribute: 'NoSQLInjection' },
  { fsig: '*.$where', args: ['0'], attribute: 'NoSQLJavaScriptInjection' },
]

const DEFAULT_NOSQL_SOURCES = ['req', 'request', 'ctx.request', 'this.ctx.request'].flatMap((receiver) =>
  ['body', 'query', 'params', 'cookies', 'headers'].map((member) => ({
    path: `${receiver}.${member}`,
    scopeFile: 'all',
    scopeFunc: 'all',
  }))
)

function matches(rule: SinkRule, node: CallExpression, fclos: FunctionEvidence | undefined): boolean {
  if (typeof rule.fsig !== 'string') return false
  const pattern = new RegExp(
    `^${rule.fsig
      .split('*')
      .map((part) => part.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
      .join('.*')}$`
  )
  return [reference(node.callee), fclos?.qid, fclos?.sid].some((name) => typeof name === 'string' && pattern.test(name))
}

/** Opt-in CWE-943 checker; guard proofs never modify shared engine taint. */
class JsNoSqlInjectionGuardChecker extends JsTaintChecker {
  constructor(resultManager: unknown) {
    super(resultManager, CHECKER_ID)
    this.desc = 'Untrusted input reaches a MongoDB or Mongoose query (CWE-943)'
    // Absent sections receive defaults. Explicit empty sections/arrays remain opt-outs.
    if (this.checkerRuleConfigContent.sources === undefined) {
      this.checkerRuleConfigContent.sources = { TaintSource: DEFAULT_NOSQL_SOURCES.map((source) => ({ ...source })) }
      CommonUtil.initSourceScope(this.sourceScope, this.checkerRuleConfigContent.sources.TaintSource)
    }
    if (this.checkerRuleConfigContent.sinks === undefined) {
      this.checkerRuleConfigContent.sinks = {
        FuncCallTaintSink: DEFAULT_NOSQL_RULES.map((rule) => ({ ...rule, args: [...rule.args] })),
      }
    }
  }

  checkSinkAtFunctionCall(
    node: Node,
    fclos: FunctionEvidence | undefined,
    callInfo: CallInfo | undefined,
    state?: CallState
  ): void {
    if (node.type !== 'CallExpression') return
    const rules = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink as SinkRule[] | undefined
    if (!Array.isArray(rules)) return
    for (const rule of rules) {
      if (!matches(rule, node, fclos) || !Array.isArray(rule.args)) continue
      for (const argumentIndex of rule.args) {
        if (!/^\d+$/.test(argumentIndex)) continue
        const index = Number(argumentIndex)
        const argument = node.arguments[index]
        const callArg = callInfo?.callArgs?.args.find((arg) => arg.index === index && arg.kind === 'positional')
        if (!argument || !callArg?.value) continue
        const code =
          reference(node.callee)?.endsWith('.$where') === true || rule.attribute === 'NoSQLJavaScriptInjection'
        if (isNoSqlArgumentSafe(argument, node, code, callArg.value)) continue
        const results = SanitizerChecker.findTagAndMatchedSanitizer(
          node,
          fclos,
          [callArg.value],
          null,
          'JS_INPUT',
          true,
          []
        )
        for (const { nd, matchedSanitizerTags } of results ?? []) {
          const finding = this.buildTaintFinding(
            CHECKER_ID,
            this.desc,
            node,
            nd,
            fclos,
            'JS_INPUT',
            `${rule.fsig}\nSINK Attribute: ${rule.attribute ?? 'NoSQLInjection'},CWE-943`,
            matchedSanitizerTags,
            state?.callstack,
            state?.callsites
          )
          if (!finding || !TaintOutputStrategy.isNewFinding(this.resultManager, finding)) continue
          this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
        }
      }
    }
  }

  /** The guard-aware matcher above is the sole sink path for this checker. */
  checkByFieldMatch(): void {}
}

module.exports = JsNoSqlInjectionGuardChecker
module.exports.DEFAULT_NOSQL_RULES = DEFAULT_NOSQL_RULES
module.exports.DEFAULT_NOSQL_SOURCES = DEFAULT_NOSQL_SOURCES
