import type { CallInfo } from '../../../engine/analyzer/common/call-args'

const _ = require('lodash')
const GoEntryPoint = require('../../../engine/analyzer/golang/common/entrypoint-collector/go-default-entrypoint')
const completeEntryPoint = require('../common-kit/entry-points-util')
const Config = require('../../../config')
const BasicRuleHandler = require('../../common/rules-basic-handler')
const AstUtil = require('../../../util/ast-util')
const FileUtil = require('../../../util/file-util')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../util/constant')
const IntroduceTaint = require('../common-kit/source-util')
const { matchSinkAtFuncCallWithCalleeType } = require('../common-kit/sink-util')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const FullCallGraphFileEntryPoint = require('../../common/full-callgraph-file-entrypoint')
const logger = require('../../../util/logger')(__filename)
const TaintChecker = require('../taint-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')

const TAINT_TAG_NAME = 'GO_INPUT'

function normalizeRelativeGoPath(p: unknown): string {
  if (typeof p !== 'string') return ''
  return p.replace(/\\/g, '/').replace(/^\/+/, '')
}

/**
 * Go framework checker
 */
class GoDefaultTaintChecker extends TaintChecker {
  entryPoints: any[]

  /**
   * constructor
   * @param resultManager
   */
  constructor(resultManager: unknown, checkerId = 'taint_flow_go_input') {
    super(resultManager, checkerId)
    this.entryPoints = []
  }

  /**
   * starter trigger
   */
  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any) {
    void scope
    void node
    void state
    void info
    if (!analyzer) return
    const { topScope } = analyzer
    this.checkerRuleConfigContent = this.checkerRuleConfigContent || {}
    this.prepareEntryPoints(topScope, analyzer)
    analyzer.mainEntryPoints = this.entryPoints
    this.addSourceTagForSourceScope(TAINT_TAG_NAME, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME, this.checkerRuleConfigContent)
  }

  /**
   * 添加main entryPoints、callGraph边界入口及用户自定义entrypoint
   */
  prepareEntryPoints(topScope: any, analyzer: any) {
    this.entryPoints = []
    if (!analyzer) return
    this.checkerRuleConfigContent = this.checkerRuleConfigContent || {}
    const packages = topScope?.context?.packages

    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      let mainEntryPoints = packages ? GoEntryPoint.getMainEntryPoints(packages) : []
      if (_.isEmpty(mainEntryPoints)) {
        logger.info(
          '[go-default-taint-checker]Main EntryPoints are not found, continuing with callGraph/custom entrypoints'
        )
      } else {
        if (Array.isArray(mainEntryPoints)) {
          mainEntryPoints = _.uniqBy(
            mainEntryPoints,
            (value: any) => value?.ast?.fdef ?? value?.ast?.node ?? value?.qid ?? value
          )
        } else {
          mainEntryPoints = [mainEntryPoints]
        }
        mainEntryPoints.forEach((main: any) => {
          if (main) {
            const entryPoint = completeEntryPoint(main)
            this.entryPoints.push(entryPoint)
          }
        })
      }

      if (analyzer.typeResolver?.findClassHierarchy) {
        analyzer.classHierarchyMap = analyzer.typeResolver.findClassHierarchy(analyzer, null)
      }
      if (Config.cgAlgo === 'CHA' && analyzer.typeResolver) {
        FullCallGraphFileEntryPoint.makeFullCallGraphByType(analyzer, analyzer.typeResolver)
      } else {
        FullCallGraphFileEntryPoint.makeFullCallGraph(analyzer)
      }
      const fullCallGraphEntrypoint = FullCallGraphFileEntryPoint.getAllEntryPointsUsingCallGraph(
        analyzer.ainfo?.callgraph,
        analyzer
      )
      this.entryPoints.push(...fullCallGraphEntrypoint)
    }

    // 使用用户规则中指定的entrypoint（ONLY_CUSTOM 和 BOTH 模式下均生效）
    const { entrypoints: ruleConfigEntryPoints } = this.checkerRuleConfigContent
    if (packages && !_.isEmpty(ruleConfigEntryPoints) && Config.entryPointMode !== 'SELF_COLLECT') {
      analyzer.ruleEntrypoints = analyzer.ruleEntrypoints || []
      for (const entrypoint of ruleConfigEntryPoints) {
        const expectedFile = normalizeRelativeGoPath(entrypoint.filePath)
        let entryPointSymVal
        if (entrypoint.funcReceiverType) {
          entryPointSymVal = AstUtil.satisfy(
            packages,
            (n: any) =>
              n?.vtype === 'fclos' &&
              normalizeRelativeGoPath(
                FileUtil.extractAfterSubstring(n?.ast?.node?.loc?.sourcefile, Config.maindirPrefix)
              ) === expectedFile &&
              n?.parent?.ast?.node?.type === 'ClassDefinition' &&
              n?.parent?.ast?.node?.id?.name === entrypoint.funcReceiverType &&
              n?.ast?.node?.id?.name === entrypoint.functionName,
            (_node: any, prop: any) => prop === '_field',
            null,
            false
          )
        } else {
          entryPointSymVal = AstUtil.satisfy(
            packages,
            (n: any) =>
              n?.vtype === 'fclos' &&
              normalizeRelativeGoPath(
                FileUtil.extractAfterSubstring(n?.ast?.node?.loc?.sourcefile, Config.maindirPrefix)
              ) === expectedFile &&
              n?.ast?.node?.id?.name === entrypoint.functionName,
            (_node: any, prop: any) => prop === '_field',
            null,
            false
          )
        }
        if (_.isEmpty(entryPointSymVal)) {
          continue
        }
        if (Array.isArray(entryPointSymVal)) {
          entryPointSymVal = _.uniqBy(
            entryPointSymVal,
            (value: any) => value?.ast?.fdef ?? value?.ast?.node ?? value?.qid ?? value
          )
        } else {
          entryPointSymVal = [entryPointSymVal]
        }

        const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
        entryPoint.scopeVal = entryPointSymVal[0].parent
        entryPoint.argValues = []
        entryPoint.functionName = entrypoint.functionName
        entryPoint.filePath = entrypoint.filePath
        entryPoint.attribute = entrypoint.attribute
        entryPoint.packageName = entrypoint.packageName
        entryPoint.entryPointSymVal = entryPointSymVal[0]
        analyzer.ruleEntrypoints.push(entryPoint)
      }
    }
  }

  /**
   * MemberAccess trigger
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any) {
    void analyzer
    void state
    if (!info) return
    const taintSource = this.checkerRuleConfigContent?.sources?.TaintSource
    IntroduceTaint.introduceTaintAtMemberAccess(info.res, node, scope, taintSource)
  }

  /**
   * FunctionCall trigger
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (!info) return
    const { fclos, callInfo } = info
    const calleeObject = fclos?.object
    this.checkByNameAndClassMatch(node, fclos, callInfo, scope, state, analyzer)
    const funcCallArgTaintSource = this.checkerRuleConfigContent?.sources?.FuncCallArgTaintSource
    IntroduceTaint.introduceFuncArgTaintByRuleConfig(calleeObject, node, callInfo, funcCallArgTaintSource, fclos)
  }

  /**
   * FunctionCallAfter trigger
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any) {
    void analyzer
    void scope
    void state
    if (!info) return
    const { fclos, ret } = info
    const funcCallReturnValueTaintSource = this.checkerRuleConfigContent?.sources?.FuncCallReturnValueTaintSource
    IntroduceTaint.introduceTaintAtFuncCallReturnValue(fclos, node, ret, funcCallReturnValueTaintSource)
  }

  /**
   * check if sink or not by name and class
   */
  checkByNameAndClassMatch(
    node: any,
    fclos: any,
    callInfo: CallInfo | undefined,
    scope: any,
    state?: any,
    analyzer?: any
  ) {
    if (fclos === undefined) {
      return
    }
    const rules = this.checkerRuleConfigContent?.sinks?.FuncCallTaintSink

    if (!rules || !callInfo) return
    const matchedRules = matchSinkAtFuncCallWithCalleeType(node, fclos, rules, scope, callInfo, analyzer)
    if (!Array.isArray(matchedRules) || matchedRules.length === 0) return

    for (const rule of matchedRules) {
      const args = BasicRuleHandler.prepareArgs(callInfo, fclos, rule)
      const sanitizers = SanitizerChecker.findSanitizerByIds((rule as any).sanitizerIds)
      const ndResultWithMatchedSanitizerTagsArray = SanitizerChecker.findTagAndMatchedSanitizer(
        node,
        fclos,
        args,
        scope,
        TAINT_TAG_NAME,
        true,
        sanitizers
      )
      if (!ndResultWithMatchedSanitizerTagsArray || ndResultWithMatchedSanitizerTagsArray.length === 0) continue
      let ruleProducedFinding = false
      for (const ndResultWithMatchedSanitizerTags of ndResultWithMatchedSanitizerTagsArray) {
        const { nd } = ndResultWithMatchedSanitizerTags
        const { matchedSanitizerTags } = ndResultWithMatchedSanitizerTags
        let ruleName = (rule as any).fsig
        if (typeof (rule as any).attribute !== 'undefined') {
          const attrStr = Array.isArray((rule as any).attribute)
            ? (rule as any).attribute.join(',')
            : (rule as any).attribute
          ruleName += `\nSINK Attribute: ${attrStr}`
        }
        const taintFlowFinding = this.buildTaintFinding(
          this.getCheckerId(),
          this.desc,
          node,
          nd,
          fclos,
          TAINT_TAG_NAME,
          ruleName,
          matchedSanitizerTags,
          state?.callstack,
          state?.callsites
        )

        if (!TaintOutputStrategy.isNewFinding(this.resultManager, taintFlowFinding)) continue
        this.resultManager.newFinding(taintFlowFinding, TaintOutputStrategy.outputStrategyId)
        ruleProducedFinding = true
      }
      if (ruleProducedFinding) return true
    }
  }

  /**
   *
   */
  triggerAtIdentifier(analyzer: any, scope: any, node: any, state: any, info: any) {
    void state
    if (!info) return
    IntroduceTaint.introduceTaintAtIdentifierDirect(analyzer, scope, node, info.res, this.sourceScope.value)
  }
}

module.exports = GoDefaultTaintChecker
