import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import { inspectPhpSsrfCall, PHP_SSRF_SINK_RULES } from './php-ssrf-guards'

const PhpDefaultTaintChecker = require('./php-default-taint-checker')
const BasicRuleHandler = require('../../common/rules-basic-handler')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../util/constant')
const Config = require('../../../config')
const { addMatchedSinkCount } = require('../common-kit/sink-util')

const CHECKER_ID = 'taint_flow_php_ssrf_guard'
const TAINT_TAG = 'PHP_INPUT'

/** Opt-in SSRF checker; the existing PHP checker and its default packs are unchanged. */
class PhpSsrfGuardChecker extends PhpDefaultTaintChecker {
  constructor(resultManager: any) {
    super(resultManager)
    this.checkerId = CHECKER_ID
    this.desc = 'PHP outbound request with an untrusted destination (CWE-918)'
    const configured = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink || []
    this.checkerRuleConfigContent.sinks = {
      ...this.checkerRuleConfigContent.sinks,
      FuncCallTaintSink: configured.length
        ? configured
        : PHP_SSRF_SINK_RULES.map((rule) => ({ ...rule, args: [...rule.args] })),
    }
  }

  // The base constructor calls this virtual method while loading this checker's own rules.
  getCheckerId(): string {
    return CHECKER_ID
  }

  prepareEntryPoints(analyzer: any): void {
    super.prepareEntryPoints(analyzer)
    if (Config.entryPointMode === 'ONLY_CUSTOM') return
    // The shared helper currently admits only JS/Python file entrypoints. Keep PHP support local.
    for (const entry of Object.values(analyzer.fileManager || {}) as any[]) {
      const file = analyzer.symbolTable?.get(typeof entry === 'string' ? entry : entry.uuid)
      if (file?.ast?.node?.type !== 'CompileUnit') continue
      const ep = new EntryPoint(Constant.ENGIN_START_FILE_BEGIN)
      ep.scopeVal = file
      ep.entryPointSymVal = file
      ep.filePath = file.ast.node.loc?.sourcefile
      ep.attribute = 'fullfileManagerMade'
      this.entryPoints.push(ep)
    }
  }

  verifyCallstackEdgeInvariant(finding: any): boolean {
    // A PHP file body has no function-call edge. The shared invariant otherwise drops
    // its valid SOURCE -> SINK trace because the callstack is empty.
    if (
      Array.isArray(finding?.callstack) &&
      finding.callstack.length === 0 &&
      finding.entrypoint?.attribute === 'fullfileManagerMade'
    ) {
      const trace = finding.trace || []
      const file = finding.entrypointLoc?.sourcefile
      return (
        typeof file === 'string' &&
        trace.length >= 2 &&
        trace[0].tag === 'SOURCE: ' &&
        trace[trace.length - 1].tag === 'SINK: ' &&
        trace.every((step: any) => (step.node?.loc?.sourcefile || step.file) === file)
      )
    }
    return super.verifyCallstackEdgeInvariant(finding)
  }

  checkByNameAndClassMatch(
    node: any,
    fclos: any,
    callInfo: CallInfo | undefined,
    scope: any,
    state?: any
  ): boolean | undefined {
    if (!callInfo || !fclos) return
    const inspection = inspectPhpSsrfCall(node, scope?.ast?.fdef || scope?.ast?.node, fclos)
    if (!inspection) return
    addMatchedSinkCount(1)
    if (inspection.guarded) return
    const { sink } = inspection
    const args = BasicRuleHandler.prepareArgs(callInfo, fclos, sink)
    // Generic URL validation, HTML escaping and shell escaping are not SSRF sanitizers.
    const matches = SanitizerChecker.findTagAndMatchedSanitizer(node, fclos, args, scope, TAINT_TAG, true, [])
    if (!matches) return
    for (const { nd, matchedSanitizerTags } of matches) {
      const finding = this.buildTaintFinding(
        CHECKER_ID,
        this.desc,
        node,
        nd,
        fclos,
        TAINT_TAG,
        `${sink.fsig}\nSINK Attribute: CWE-918`,
        matchedSanitizerTags,
        state?.callstack,
        state?.callsites
      )
      if (!TaintOutputStrategy.isNewFinding(this.resultManager, finding)) continue
      this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
    }
    return true
  }
}

module.exports = PhpSsrfGuardChecker
