import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import {
  assessJavaRedirect,
  JAVA_OPEN_REDIRECT_SINKS,
  type JavaRedirectNode,
  type JavaRedirectSinkRule,
} from './java-open-redirect-guards'

const JavaTaintAbstractChecker = require('./java-taint-abstract-checker')
const JavaDefaultTaintChecker = require('./java-default-taint-checker')
const AstUtil = require('../../../util/ast-util')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')

const CHECKER_ID = 'taint_flow_java_open_redirect_guard'

/** Opt-in CWE-601 checker; shares Java entrypoints and canonical taint traces. */
class JavaOpenRedirectGuardChecker extends JavaTaintAbstractChecker {
  constructor(resultManager: unknown) {
    super(resultManager, CHECKER_ID)
    this.entryPoints = []
    this.desc = 'Untrusted Java redirect target without a proven redirect guard (CWE-601)'
    this.checkerRuleConfigContent.sources ??= {}
    this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource ??= [
      ...['javax.servlet.http.HttpServletRequest', 'jakarta.servlet.http.HttpServletRequest'].flatMap((calleeType) =>
        ['getParameter', 'getHeader', 'getQueryString', 'getRequestURI'].map((fsig) => ({ fsig, calleeType }))
      ),
    ]
    this.checkerRuleConfigContent.sinks ??= {}
    this.checkerRuleConfigContent.sinks.FuncCallTaintSink ??= JAVA_OPEN_REDIRECT_SINKS.map((rule) => ({
      ...rule,
      args: [...rule.args],
    }))
  }

  prepareEntryPoints(analyzer: unknown, topScope: unknown): void {
    JavaDefaultTaintChecker.prototype.prepareEntryPoints.call(this, analyzer, topScope)
  }

  checkByNameAndClassMatch(
    node: JavaRedirectNode,
    fclos: any,
    callInfo: CallInfo | undefined,
    scope: unknown,
    state: any,
    _info: unknown,
    _analyzer: unknown
  ): void {
    const rules = this.checkerRuleConfigContent.sinks.FuncCallTaintSink as JavaRedirectSinkRule[]
    const receiverTypes: string[] = [
      fclos?.object?.rtype?.definiteType,
      fclos?._this?.rtype?.definiteType,
      fclos?.rtype?.definiteType,
    ]
      .map((type) => (type ? AstUtil.prettyPrint(type) : ''))
      .filter(Boolean)
    const assessment = assessJavaRedirect(node, rules, receiverTypes)
    if (!assessment || assessment.safe) return
    const value = callInfo?.callArgs?.args.find((arg) => arg.index === assessment.argumentIndex)?.value
    if (!value) return
    const tainted = SanitizerChecker.findTagAndMatchedSanitizer(node, fclos, value, scope, 'JAVA_INPUT', true, [])
    for (const { nd, matchedSanitizerTags } of tainted ?? []) {
      const finding = this.buildTaintFinding(
        CHECKER_ID,
        this.desc,
        node,
        nd,
        fclos,
        'JAVA_INPUT',
        `${assessment.rule.fsig}\nSINK Attribute: CWE-601,JavaOpenRedirect`,
        matchedSanitizerTags,
        state.callstack,
        state.callsites
      )
      if (finding && TaintOutputStrategy.isNewFinding(this.resultManager, finding)) {
        this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
      }
    }
  }
}

module.exports = JavaOpenRedirectGuardChecker
