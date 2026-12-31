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
const logger = require('../../../util/logger')(__filename)
const TaintChecker = require('../taint-checker')
const TaintOutputStrategyGinDefault = require('../../common/output/taint-output-strategy')

const TAINT_TAG_NAME_GIN_DEFAULT = 'GO_INPUT'

function normalizeRelPath(p: unknown): string {
  if (typeof p !== 'string') return ''
  return p
    .replace(/\\/g, '/')
    .replace(/^\.\/+/, '')
    .replace(/^\/+/, '')
}

function matchesEntrypointFilePath(sourcefile: unknown, maindirPrefix: unknown, targetPath: unknown): boolean {
  if (typeof sourcefile !== 'string' || typeof targetPath !== 'string' || !targetPath) {
    return false
  }
  const normSource = sourcefile.replace(/\\/g, '/')
  const normTarget = normalizeRelPath(targetPath)
  if (!normTarget) return false
  const extracted = normalizeRelPath(FileUtil.extractAfterSubstring(sourcefile, maindirPrefix))
  return extracted === normTarget || normSource === normTarget || normSource.endsWith(`/${normTarget}`)
}

function mergeUniqueRuleList(existing: any, incoming: any[]): any[] {
  const baseList = Array.isArray(existing) ? existing : existing ? [existing] : []
  const combined = [...baseList, ...incoming.filter(Boolean)]
  const seen = new Set<string>()
  const deduped: any[] = []
  for (const item of combined) {
    const key = JSON.stringify(item)
    if (!seen.has(key)) {
      seen.add(key)
      deduped.push(item)
    }
  }
  return deduped
}

function pushUniqueEntryPoint(targetList: any[], ep: any): void {
  if (!ep) return
  const epSym = ep.entryPointSymVal
  const exists = targetList.some(
    (existing) =>
      existing &&
      existing.entryPointSymVal === epSym &&
      existing.functionName === ep.functionName &&
      existing.filePath === ep.filePath
  )
  if (!exists) {
    targetList.push(ep)
  }
}

/**
 * Gin taint_flow checker
 */
class GinDefaultTaintChecker extends TaintChecker {
  /**
   * constructor
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_gin_input')
  }

  /**
   * starter trigger
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any) {
    void scope
    void node
    void state
    void info
    if (!analyzer) return
    const { topScope } = analyzer
    this.prepareEntryPoints(analyzer, topScope)
    this.addSourceTagForSourceScope(TAINT_TAG_NAME_GIN_DEFAULT, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME_GIN_DEFAULT, this.checkerRuleConfigContent)
  }

  /**
   * MemberAccess trigger
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtMemberAccess(analyzer: any, scope: any, node: any, state: any, info: any) {
    void analyzer
    void state
    if (!info) return
    const taintSource = this.checkerRuleConfigContent?.sources?.TaintSource

    IntroduceTaint.introduceTaintAtMemberAccess(info.res, node, scope, taintSource)
  }

  /**
   * set entry-points and taint-source from rule-config.json
   * for Gin application's taint check
   * @param analyzer
   * @param topScope
   */
  prepareEntryPoints(analyzer: any, topScope: any) {
    if (!analyzer) return
    this.checkerRuleConfigContent = this.checkerRuleConfigContent || {}
    analyzer.ruleEntrypoints = analyzer.ruleEntrypoints || []
    const packageRoot = topScope?.context?.packages
    const { entrypoints: ruleConfigEntryPoints, sources: ruleConfigSources } = this.checkerRuleConfigContent

    const {
      TaintSource: TaintSourceRules,
      FuncCallArgTaintSource: FuncCallArgTaintSourceRules,
      FuncCallReturnValueTaintSource: FuncCallReturnValueTaintSourceRules,
    } = ruleConfigSources || {}

    if (Config.entryPointMode !== 'SELF_COLLECT' && packageRoot) {
      if (!_.isEmpty(ruleConfigEntryPoints)) {
        for (const entrypoint of ruleConfigEntryPoints) {
          if (!entrypoint || !entrypoint.filePath || !entrypoint.functionName) continue
          let entryPointSymVal
          if (entrypoint.funcReceiverType) {
            entryPointSymVal = AstUtil.satisfy(
              packageRoot,
              (n: any) =>
                n?.vtype === 'fclos' &&
                matchesEntrypointFilePath(n?.ast?.node?.loc?.sourcefile, Config.maindirPrefix, entrypoint.filePath) &&
                n?.parent?.ast?.node?.type === 'ClassDefinition' &&
                n?.parent?.ast?.node?.id?.name === entrypoint.funcReceiverType &&
                n?.ast?.node?.id?.name === entrypoint.functionName,
              (_node: any, prop: any) => prop === '_field',
              null,
              true
            )
          } else {
            entryPointSymVal = AstUtil.satisfy(
              packageRoot,
              (n: any) =>
                n?.vtype === 'fclos' &&
                matchesEntrypointFilePath(n?.ast?.node?.loc?.sourcefile, Config.maindirPrefix, entrypoint.filePath) &&
                n?.ast?.node?.id?.name === entrypoint.functionName,
              (_node: any, prop: any) => prop === '_field',
              null,
              true
            )
          }
          if (_.isEmpty(entryPointSymVal)) {
            continue
          }
          const matchedSyms = Array.isArray(entryPointSymVal)
            ? _.uniqBy(entryPointSymVal, (value: any) => value?.ast?.fdef ?? value?.ast?.node ?? value)
            : [entryPointSymVal]

          for (const sym of matchedSyms) {
            if (!sym) continue
            const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
            entryPoint.scopeVal = sym.parent
            entryPoint.argValues = []
            entryPoint.functionName = entrypoint.functionName
            entryPoint.filePath = entrypoint.filePath
            entryPoint.attribute = entrypoint.attribute
            entryPoint.packageName = entrypoint.packageName
            entryPoint.funcReceiverType = sym.funcReceiverType || entrypoint.funcReceiverType
            entryPoint.entryPointSymVal = sym
            pushUniqueEntryPoint(analyzer.ruleEntrypoints, entryPoint)
          }
        }
      }
    }
    if (Config.entryPointMode !== 'ONLY_CUSTOM' && packageRoot) {
      const ginDefaultEntrypoint = GinEntryPoint.getGinDefaultEntrypoint(packageRoot)
      if (Array.isArray(ginDefaultEntrypoint)) {
        for (const ep of ginDefaultEntrypoint) {
          pushUniqueEntryPoint(analyzer.ruleEntrypoints, ep)
        }
      }

      const { TaintSource, FuncCallArgTaintSource, FuncCallReturnValueTaintSource } =
        GinEntryPoint.getGinEntryPointAndSource(packageRoot) || {}

      if (
        _.isEmpty(TaintSource) &&
        _.isEmpty(FuncCallArgTaintSource) &&
        _.isEmpty(FuncCallReturnValueTaintSource) &&
        _.isEmpty(TaintSourceRules) &&
        _.isEmpty(FuncCallArgTaintSourceRules) &&
        _.isEmpty(FuncCallReturnValueTaintSourceRules)
      ) {
        logger.info('[gin-default-taint-checker]TaintSource are not found')
        return
      }

      if (Array.isArray(TaintSource) && !_.isEmpty(TaintSource)) {
        this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
        this.checkerRuleConfigContent.sources.TaintSource = mergeUniqueRuleList(
          this.checkerRuleConfigContent.sources.TaintSource,
          TaintSource
        )
      }

      if (Array.isArray(FuncCallArgTaintSource) && !_.isEmpty(FuncCallArgTaintSource)) {
        this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
        this.checkerRuleConfigContent.sources.FuncCallArgTaintSource = mergeUniqueRuleList(
          this.checkerRuleConfigContent.sources.FuncCallArgTaintSource,
          FuncCallArgTaintSource
        )
      }

      if (Array.isArray(FuncCallReturnValueTaintSource) && !_.isEmpty(FuncCallReturnValueTaintSource)) {
        this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
        this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource = mergeUniqueRuleList(
          this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource,
          FuncCallReturnValueTaintSource
        )
      }
    }
  }

  /**
   * FunctionDefinition trigger
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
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
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any) {
    if (!info || !node) return
    const { fclos, callInfo } = info
    const calleeObject = fclos?.object
    this.checkByNameAndClassMatch(node, fclos, callInfo, scope, state, analyzer)
    const funcCallArgTaintSource = this.checkerRuleConfigContent?.sources?.FuncCallArgTaintSource
    if (calleeObject) {
      IntroduceTaint.introduceFuncArgTaintByRuleConfig(calleeObject, node, callInfo, funcCallArgTaintSource)
    }

    if (Config.entryPointMode === 'ONLY_CUSTOM' || !analyzer) return
    const argvalues = getLegacyArgValues(callInfo)
    this.collectRouteRegistry(node, calleeObject, argvalues, scope, analyzer)
  }

  /**
   * 路由entryPoint自采集
   * @param callExpNode
   * @param calleeObject
   * @param argValues
   * @param scope
   * @param analyzer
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
        pushUniqueEntryPoint(analyzer.entryPoints, entryPoint)
      }
    }
  }

  /**
   * FunctionCallAfter trigger
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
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
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtSymbolInterpretOfEntryPointAfter(analyzer: any, scope: any, node: any, state: any, info: any) {
    void analyzer
    void scope
    void node
    void state
    if (info?.entryPoint?.functionName === 'main') GinEntryPoint.clearProcessedRouteRegistry()
  }

  /**
   * check if sink or not by name and class
   * @param node
   * @param fclos
   * @param callInfo
   * @param scope
   * @param state
   * @param analyzer
   */
  checkByNameAndClassMatch(
    node: any,
    fclos: any,
    callInfo: CallInfo | undefined,
    scope: any,
    state?: any,
    analyzer?: any
  ) {
    if (!node || fclos === undefined) {
      return
    }
    const rules = this.checkerRuleConfigContent?.sinks?.FuncCallTaintSink

    if (!Array.isArray(rules) || rules.length === 0 || !callInfo) return
    const matchedRules = matchSinkAtFuncCallWithCalleeType(node, fclos, rules, scope, callInfo, analyzer)
    for (const rule of Array.isArray(matchedRules) ? matchedRules : []) {
      const args = BasicRuleHandler.prepareArgs(callInfo, fclos, rule)
      const sanitizers = SanitizerChecker.findSanitizerByIds(rule.sanitizerIds)
      const ndResultWithMatchedSanitizerTagsArray = SanitizerChecker.findTagAndMatchedSanitizer(
        node,
        fclos,
        args,
        scope,
        TAINT_TAG_NAME_GIN_DEFAULT,
        true,
        sanitizers
      )
      if (ndResultWithMatchedSanitizerTagsArray) {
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
            TAINT_TAG_NAME_GIN_DEFAULT,
            ruleName,
            matchedSanitizerTags,
            state?.callstack,
            state?.callsites
          )
          if (!TaintOutputStrategyGinDefault.isNewFinding(this.resultManager, taintFlowFinding)) continue
          this.resultManager.newFinding(taintFlowFinding, TaintOutputStrategyGinDefault.outputStrategyId)
        }
      }
    }
  }
}

module.exports = GinDefaultTaintChecker
