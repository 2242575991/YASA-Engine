import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import {
  classifyJavaCommandSink,
  hasJavaCommandConstructor,
  isGuardedJavaCommand,
  type CommandNode,
  type JavaCommandSink,
} from './java-cmd-injection-guards'

const JavaTaintAbstractChecker = require('./java-taint-abstract-checker')
const JavaDefaultTaintChecker = require('./java-default-taint-checker')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const { getOrBuildCallInfo } = require('../common-kit/call-info-util')

export const JAVA_COMMAND_CHECKER_ID = 'taint_flow_java_cmd_injection_guard'

/** Kept independent of resource files so direct --checkerIds works without a rule file. */
export const JAVA_COMMAND_FALLBACK_SINKS = [
  { calleeType: 'java.lang.Runtime', fsig: 'exec', args: ['0'], attribute: 'CWE-78' },
  { calleeType: 'java.lang.ProcessBuilder', fsig: 'ProcessBuilder', args: ['*'], attribute: 'CWE-78' },
  { calleeType: 'java.lang.ProcessBuilder', fsig: 'command', args: ['*'], attribute: 'CWE-78' },
  { calleeType: 'org.apache.commons.exec.CommandLine', fsig: 'parse', args: ['0'], attribute: 'CWE-78' },
  { calleeType: 'org.apache.commons.exec.CommandLine', fsig: 'addArgument', args: ['0'], attribute: 'CWE-78' },
]

const sinkNames: Record<JavaCommandSink, string> = {
  runtime: 'java.lang.Runtime.exec',
  'builder-init': 'java.lang.ProcessBuilder.<init>',
  'builder-command': 'java.lang.ProcessBuilder.command',
  'commons-parse': 'org.apache.commons.exec.CommandLine.parse',
  'commons-argument': 'org.apache.commons.exec.CommandLine.addArgument',
}

function typeEvidence(fclos: any, callInfo: CallInfo | undefined): string[] {
  const receiver = callInfo?.callArgs?.receiver ?? fclos?.getThisObj?.() ?? fclos?._this
  const types = [
    fclos?.qid,
    fclos?.object?.qid,
    receiver?.qid,
    receiver?.rtype?.definiteType,
    fclos?.rtype?.definiteType,
  ]
  return types
    .map((item) => (typeof item === 'string' ? item : item?.name))
    .filter((item): item is string => typeof item === 'string')
}

/** Opt-in CWE-78 checker: inherit Java source/trace handling, keep proofs checker-local. */
class JavaCommandInjectionGuardChecker extends JavaTaintAbstractChecker {
  constructor(resultManager: any) {
    super(resultManager, JAVA_COMMAND_CHECKER_ID)
    this.desc = `CWE-78: Java command injection (${JAVA_COMMAND_CHECKER_ID})`
    this.entryPoints = []
    if (!this.checkerRuleConfigContent.sinks?.FuncCallTaintSink) {
      this.checkerRuleConfigContent.sinks = {
        ...this.checkerRuleConfigContent.sinks,
        FuncCallTaintSink: JAVA_COMMAND_FALLBACK_SINKS.map((rule) => ({ ...rule, args: [...rule.args] })),
      }
    }
  }

  prepareEntryPoints(analyzer: any, topScope: any): void {
    JavaDefaultTaintChecker.prototype.prepareEntryPoints.call(this, analyzer, topScope)
    this.preserveConstructorSinkPruning(analyzer)
  }

  /**
   * JavaAnalyzer's EntryPoint pruner matches FuncCallTaintSink rules against invocationMap,
   * which only records CallExpressions and omits NewExpression constructor calls such as
   * `new ProcessBuilder(...)`. JavaAnalyzer also clones each entrypoint symbol via
   * tmpTableCopyUnit before calling checkFclosCanPrune, so retain constructor-bearing
   * methods by AST node identity on matchSinkCacheMap without touching core engine code.
   */
  private preserveConstructorSinkPruning(analyzer: any): void {
    const cache = analyzer?.pruneInfoMap?.matchSinkCacheMap
    if (!(cache instanceof Map) || !this.isEnabledSink('builder-init')) return
    const preservedFdefs = new Set<CommandNode>()
    const candidates = new Set<any>()
    for (const ep of this.entryPoints) {
      if (ep?.entryPointSymVal) candidates.add(ep.entryPointSymVal)
    }
    const cgNodes = analyzer?.ainfo?.callgraph?.nodes
    if (cgNodes instanceof Map) {
      for (const node of cgNodes.values()) {
        if (node?.opts?.funcDef) candidates.add(node.opts.funcDef)
      }
    }
    const getFdefs = (fclos: any): CommandNode[] =>
      Array.isArray(fclos?.overloaded) && fclos.overloaded.length
        ? fclos.overloaded
        : fclos?.ast?.node
          ? [fclos.ast.node]
          : []
    for (const fclos of candidates) {
      for (const fn of getFdefs(fclos)) {
        if (hasJavaCommandConstructor(fn)) {
          preservedFdefs.add(fn)
          cache.set(fclos, true)
        }
      }
    }
    if (!preservedFdefs.size) return
    const matchesPreserved = (key: any): boolean => getFdefs(key).some((fn) => preservedFdefs.has(fn))
    const origHas = cache.has.bind(cache)
    const origGet = cache.get.bind(cache)
    cache.has = (key: any): boolean => origHas(key) || matchesPreserved(key)
    cache.get = (key: any): any => (origHas(key) ? origGet(key) : matchesPreserved(key) ? true : undefined)
  }

  /** The base hooks introduce configured sources before invoking this method. */
  checkByNameAndClassMatch(
    node: CommandNode,
    fclos: any,
    callInfo: CallInfo | undefined,
    scope: any,
    state: any,
    _info: any,
    _analyzer: any
  ): boolean {
    const caller = [...(state?.callstack ?? [])]
      .reverse()
      .find((frame: any) => frame?.ast?.node?.type === 'FunctionDefinition')?.ast?.node
    const sink = classifyJavaCommandSink(node, typeEvidence(fclos, callInfo), caller)
    if (!sink || !this.isEnabledSink(sink)) return false
    const values = (callInfo?.callArgs?.args ?? [])
      .filter((arg) => (sink === 'builder-init' || sink === 'builder-command' ? true : arg.index === 0))
      .map((arg) => arg.value)
    if (!values.length) return false
    // No generic sanitizer can override the mandatory single-string/shell/parse rules.
    const tainted =
      SanitizerChecker.findTagAndMatchedSanitizer(node, fclos, values, scope, 'JAVA_INPUT', true, []) ?? []
    if (!tainted.length || isGuardedJavaCommand(node, sink, caller)) return false
    for (const { nd } of tainted) {
      const finding = this.buildTaintFinding(
        JAVA_COMMAND_CHECKER_ID,
        this.desc,
        node,
        nd,
        fclos,
        'JAVA_INPUT',
        `${sinkNames[sink]}\nSINK Attribute: CWE-78,JavaCommandExec`,
        [],
        state?.callstack ?? [],
        state?.callsites
      )
      if (!finding) continue
      finding.severity = 8
      finding.sinkInfo = { ...finding.sinkInfo, checkerId: JAVA_COMMAND_CHECKER_ID, cwe: 'CWE-78' }
      if (TaintOutputStrategy.isNewFinding(this.resultManager, finding))
        this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
    }
    return true
  }

  private isEnabledSink(sink: JavaCommandSink): boolean {
    const fullName = sinkNames[sink]
    return this.checkerRuleConfigContent.sinks.FuncCallTaintSink.some(
      (rule: { calleeType?: string; fsig?: string }) =>
        rule.fsig === fullName ||
        `${rule.calleeType}.${rule.fsig}` === fullName ||
        (sink === 'builder-init' &&
          (rule.fsig === 'java.lang.ProcessBuilder' ||
            (rule.calleeType === 'java.lang.ProcessBuilder' &&
              (rule.fsig === 'ProcessBuilder' || rule.fsig === '<init>'))))
    )
  }

  triggerAtNewExprAfter(analyzer: any, scope: any, node: CommandNode, state: any, info: any): void {
    this.checkByNameAndClassMatch(node, info?.fclos, getOrBuildCallInfo(info), scope, state, info, analyzer)
  }
}

module.exports = JavaCommandInjectionGuardChecker
// Also expose the immutable-by-convention template to parity tests without another registry.
module.exports.JAVA_COMMAND_CHECKER_ID = JAVA_COMMAND_CHECKER_ID
module.exports.JAVA_COMMAND_FALLBACK_SINKS = JAVA_COMMAND_FALLBACK_SINKS
