import type { BaseAnalyzer } from '../../../engine/analyzer/common/base-analyzer'
import type { Scope, State, Value } from '../../../types/analyzer'
import type { Identifier } from '../../../types/uast'
import { getLegacyArgValues, type CallInfo } from '../../../engine/analyzer/common/call-args'

const _ = require('lodash')
const BasicRuleHandler = require('../../common/rules-basic-handler')
const FileUtil = require('../../../util/file-util')
const CommonUtil = require('../../../util/common-util')
const { matchSinkAtFuncCallWithCalleeType } = require('../common-kit/sink-util')
const IntroduceTaint = require('../common-kit/source-util')
const GinEntryPoint = require('../../../engine/analyzer/golang/gin/entrypoint-collector/gin-default-entrypoint')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../util/constant')
const completeEntryPoint = require('../common-kit/entry-points-util')
const AstUtil = require('../../../util/ast-util')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const Config = require('../../../config')
const TaintChecker = require('../taint-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const SourceLine = require('../../../engine/analyzer/common/source-line')
const logger = require('../../../util/logger')(__filename)

const TAINT_TAG_NAME_GIN = 'GO_INPUT'

function normalizeRelativeGoPath(p: unknown): string {
  if (typeof p !== 'string') return ''
  return p.replace(/\\/g, '/').replace(/^\/+/, '')
}

/**
 * Gin taint_flow checker
 */
class GinTaintChecker extends TaintChecker {
  /**
   * constructor
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_gin_input_inner')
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
    this.prepareEntryPoints(analyzer, topScope)
    this.addSourceTagForSourceScope(TAINT_TAG_NAME_GIN, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME_GIN, this.checkerRuleConfigContent)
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
   * Identifier trigger（识别自定义配置中的形参 / 局部变量 source）
   */
  triggerAtIdentifier(
    analyzer: BaseAnalyzer,
    scope: Scope,
    node: Identifier,
    state: State,
    info: { res: Value }
  ): void {
    void state
    if (!info) return
    const before = Boolean(info.res?.taint?.isTaintedRec)
    info.res = IntroduceTaint.introduceTaintAtIdentifier(analyzer, scope, node, info.res, this.sourceScope.value)
    if (!before && info.res?.taint?.isTaintedRec && node?.loc?.sourcefile) {
      info.res = SourceLine.addSrcLineInfo(info.res, node, node.loc.sourcefile, 'SOURCE: ', node.name)
    }
  }

  /**
   * set entry-points and taint-source from rule-config.json
   */
  prepareEntryPoints(analyzer: any, topScope: any) {
    if (!analyzer) return
    this.checkerRuleConfigContent = this.checkerRuleConfigContent || {}
    const { entrypoints: ruleConfigEntryPoints, sources: ruleConfigSources } = this.checkerRuleConfigContent

    const {
      TaintSource: TaintSourceRules,
      FuncCallArgTaintSource: FuncCallArgTaintSourceRules,
      FuncCallReturnValueTaintSource: FuncCallReturnValueTaintSourceRules,
    } = ruleConfigSources || {}

    const packages = topScope?.context?.packages
    analyzer.ruleEntrypoints = analyzer.ruleEntrypoints || []
    analyzer.entryPoints = analyzer.entryPoints || []

    // 添加rule_config中的route入口
    if (packages && !_.isEmpty(ruleConfigEntryPoints) && Config.entryPointMode !== 'SELF_COLLECT') {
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

    if (analyzer.typeResolver?.findClassHierarchy) {
      analyzer.classHierarchyMap = analyzer.typeResolver.findClassHierarchy(analyzer, null)
    }

    if (!packages) return
    const { TaintSource, FuncCallArgTaintSource, FuncCallReturnValueTaintSource } =
      GinEntryPoint.getGinEntryPointAndSource(packages)
    const shouldLoadAllDefaultSources = Config.entryPointMode !== 'ONLY_CUSTOM'

    if (
      shouldLoadAllDefaultSources &&
      _.isEmpty(TaintSource) &&
      _.isEmpty(FuncCallArgTaintSource) &&
      _.isEmpty(FuncCallReturnValueTaintSource) &&
      _.isEmpty(TaintSourceRules) &&
      _.isEmpty(FuncCallArgTaintSourceRules) &&
      _.isEmpty(FuncCallReturnValueTaintSourceRules)
    ) {
      logger.info('[gin-taint-checker]TaintSource are not found')
      return
    }

    if (shouldLoadAllDefaultSources && !_.isEmpty(TaintSource)) {
      this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
      this.checkerRuleConfigContent.sources.TaintSource = this.checkerRuleConfigContent.sources.TaintSource || []
      this.checkerRuleConfigContent.sources.TaintSource = Array.isArray(
        this.checkerRuleConfigContent.sources.TaintSource
      )
        ? this.checkerRuleConfigContent.sources.TaintSource
        : [this.checkerRuleConfigContent.sources.TaintSource]
      this.checkerRuleConfigContent.sources.TaintSource.push(...TaintSource)
    }

    if (!_.isEmpty(FuncCallArgTaintSource)) {
      this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
      this.checkerRuleConfigContent.sources.FuncCallArgTaintSource =
        this.checkerRuleConfigContent.sources.FuncCallArgTaintSource || []
      this.checkerRuleConfigContent.sources.FuncCallArgTaintSource = Array.isArray(
        this.checkerRuleConfigContent.sources.FuncCallArgTaintSource
      )
        ? this.checkerRuleConfigContent.sources.FuncCallArgTaintSource
        : [this.checkerRuleConfigContent.sources.FuncCallArgTaintSource]
      this.checkerRuleConfigContent.sources.FuncCallArgTaintSource.push(...FuncCallArgTaintSource)
    }

    if (shouldLoadAllDefaultSources && !_.isEmpty(FuncCallReturnValueTaintSource)) {
      this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
      this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource =
        this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource || []
      this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource = Array.isArray(
        this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource
      )
        ? this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource
        : [this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource]
      this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource.push(...FuncCallReturnValueTaintSource)
    }
  }

  /**
   * FunctionDefinition trigger
   */
  triggerAtFunctionDefinition(analyzer: any, scope: any, node: any, state: any, info: any) {
    void analyzer
    void scope
    void node
    void state
    if (!info?.fclos) return
    CommonUtil.fillSourceScope(info.fclos, this.sourceScope)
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

    if (Config.entryPointMode === 'ONLY_CUSTOM') return
    const argvalues = getLegacyArgValues(callInfo)
    this.collectRouteRegistry(node, calleeObject, argvalues, scope, analyzer)
  }

  /**
   * 路由entryPoint自采集
   */
  collectRouteRegistry(callExpNode: any, calleeObject: any, argValues: any, scope: any, analyzer: any) {
    if (
      !analyzer ||
      !callExpNode ||
      !callExpNode.callee ||
      callExpNode.callee.type !== 'MemberAccess' ||
      !callExpNode.loc ||
      !calleeObject ||
      !argValues ||
      argValues.length <= 0
    )
      return null
    const routeFCloses = GinEntryPoint.collectRouteRegistry(callExpNode, calleeObject, argValues, scope)
    if (routeFCloses) {
      analyzer.entryPoints = analyzer.entryPoints || []
      for (const routeFClos of routeFCloses) {
        const entryPoint = completeEntryPoint(routeFClos)
        analyzer.entryPoints.push(entryPoint)
      }
    }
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
   * 每次运行完main后清空hash
   */
  triggerAtSymbolInterpretOfEntryPointAfter(analyzer: any, scope: any, node: any, state: any, info: any) {
    void scope
    void node
    void state
    if (info?.entryPoint?.functionName === 'main' && analyzer) {
      GinEntryPoint.clearProcessedRouteRegistry()
      analyzer.entryPoints = analyzer.entryPoints || []
      const autoCollectedCount = analyzer.entryPoints.filter((ep: any) => ep?.functionName !== 'main').length
      if (autoCollectedCount === 0) {
        const packages = analyzer.topScope?.context?.packages
        if (!packages) return
        const fallbackEntrypoints = GinEntryPoint.getGinDefaultEntrypoint(packages)
        if (!_.isEmpty(fallbackEntrypoints)) {
          analyzer.entryPoints.push(...fallbackEntrypoints)
          logger.info(
            '[gin-taint-checker] route auto-collection found 0 routes after main, fallback to gin.Context signature scan: %d entrypoints',
            fallbackEntrypoints.length
          )
        }
      }
    }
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
    if (matchedRules.length === 0) return

    for (const rule of matchedRules) {
      const args = BasicRuleHandler.prepareArgs(callInfo, fclos, rule)
      const sanitizers = SanitizerChecker.findSanitizerByIds(rule.sanitizerIds)
      const ndResultWithMatchedSanitizerTagsArray = SanitizerChecker.findTagAndMatchedSanitizer(
        node,
        fclos,
        args,
        scope,
        TAINT_TAG_NAME_GIN,
        true,
        sanitizers
      )
      if (!ndResultWithMatchedSanitizerTagsArray || ndResultWithMatchedSanitizerTagsArray.length === 0) continue
      let ruleProducedFinding = false
      for (const ndResultWithMatchedSanitizerTags of ndResultWithMatchedSanitizerTagsArray) {
        const { nd } = ndResultWithMatchedSanitizerTags
        const { matchedSanitizerTags } = ndResultWithMatchedSanitizerTags
        let ruleName = rule.fsig
        if (typeof rule.attribute !== 'undefined') {
          const attrStr = Array.isArray(rule.attribute) ? rule.attribute.join(',') : rule.attribute
          ruleName += `\nSINK Attribute: ${attrStr}`
        }
        const taintFlowFinding = this.buildTaintFinding(
          this.getCheckerId(),
          this.desc,
          node,
          nd,
          fclos,
          TAINT_TAG_NAME_GIN,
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
}

module.exports = GinTaintChecker
