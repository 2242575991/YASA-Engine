import type { BaseAnalyzer } from '../../../engine/analyzer/common/base-analyzer'
import type { Scope, State, Value } from '../../../types/analyzer'
import type { Identifier } from '../../../types/uast'
const _ = require('lodash')
const Config = require('../../../config')
const CommonUtil = require('../../../util/common-util')
const IntroduceTaint = require('../common-kit/source-util')
const GoHttpEntryPoint = require('../../../engine/analyzer/golang/common/entrypoint-collector/go-http-default-entrypoint')
const AstUtil = require('../../../util/ast-util')
const logger = require('../../../util/logger')(__filename)
const TaintChecker = require('../taint-checker')

const TAINT_TAG_NAME_GO_HTTP = 'GO_INPUT'

function isHttpRequestDefiniteType(definiteType: unknown): boolean {
  if (!definiteType) return false
  const text =
    typeof definiteType === 'string'
      ? definiteType
      : typeof (definiteType as { name?: unknown }).name === 'string'
        ? String((definiteType as { name: string }).name)
        : AstUtil.prettyPrint(definiteType)
  if (typeof text !== 'string') return false
  const normalized = text.trim()
  return (
    normalized === '*http.Request' ||
    normalized === 'http.Request' ||
    normalized === '*net/http.Request' ||
    normalized === 'net/http.Request'
  )
}

function appendUniqueRules(target: any[], incoming: any[]): any[] {
  const existingKeys = new Set(target.map((item) => JSON.stringify(item)))
  for (const rule of incoming) {
    const key = JSON.stringify(rule)
    if (!existingKeys.has(key)) {
      existingKeys.add(key)
      target.push(rule)
    }
  }
  return target
}

/**
 * net/http taint_flow checker
 * 仅做 source 注入（*http.Request / *url.URL / url.Values）
 * 不做 entrypoint 自采集（net/http 路由形态多样，由现有 main / callgraph 兜底）
 */
class GoHttpTaintChecker extends TaintChecker {
  /**
   * constructor
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_go_http_input')
  }

  /**
   * starter trigger
   */
  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any) {
    void scope
    void node
    void state
    void info
    const topScope = analyzer?.topScope
    this.checkerRuleConfigContent = this.checkerRuleConfigContent || {}
    this.prepareEntryPoints(analyzer, topScope)
    this.addSourceTagForSourceScope(TAINT_TAG_NAME_GO_HTTP, this.sourceScope.value)
    this.addSourceTagForcheckerRuleConfigContent(TAINT_TAG_NAME_GO_HTTP, this.checkerRuleConfigContent)
  }

  /**
   * MemberAccess trigger（识别 r.URL 等字段 source）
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
    IntroduceTaint.introduceTaintAtIdentifier(analyzer, scope, node, info.res, this.sourceScope.value)
  }

  /**
   * FunctionCallAfter trigger（识别 .Query() / .Get() / .FormValue() 返回值 source）
   */
  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: any, state: any, info: any) {
    void analyzer
    void scope
    void state
    if (!info) return
    const { fclos, ret } = info
    const funcCallReturnValueTaintSource = this.checkerRuleConfigContent?.sources?.FuncCallReturnValueTaintSource
    IntroduceTaint.introduceTaintAtFuncCallReturnValue(fclos, node, ret, funcCallReturnValueTaintSource)
    // 链式调用补偿：支持 AST 类型节点与字符串 definiteType（如 *http.Request / *net/http.Request）
    if (
      ret &&
      !ret.taint?.hasTraces() &&
      node?.callee?.type === 'MemberAccess' &&
      node?.callee?.object?.type === 'CallExpression' &&
      isHttpRequestDefiniteType(fclos?.rtype?.definiteType)
    ) {
      const propName = node.callee.property?.name
      if (propName === 'Get' || propName === 'FormValue' || propName === 'PostFormValue') {
        IntroduceTaint.markTaintSource(ret, { path: node, kind: TAINT_TAG_NAME_GO_HTTP })
      }
    }
  }

  /**
   * FunctionDefinition trigger（填充 sourceScope，跨函数 source 复用）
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
   * 把 net/http default source 并入 checkerRuleConfigContent.sources
   */
  prepareEntryPoints(analyzer: any, topScope: any) {
    void analyzer
    void topScope
    this.checkerRuleConfigContent = this.checkerRuleConfigContent || {}
    const { sources: ruleConfigSources } = this.checkerRuleConfigContent

    const {
      TaintSource: TaintSourceRules,
      FuncCallArgTaintSource: FuncCallArgTaintSourceRules,
      FuncCallReturnValueTaintSource: FuncCallReturnValueTaintSourceRules,
    } = ruleConfigSources || {}

    if (Config.entryPointMode === 'ONLY_CUSTOM') return

    const { TaintSource, FuncCallArgTaintSource, FuncCallReturnValueTaintSource } =
      GoHttpEntryPoint.getGoHttpEntryPointAndSource()

    if (
      _.isEmpty(TaintSource) &&
      _.isEmpty(FuncCallArgTaintSource) &&
      _.isEmpty(FuncCallReturnValueTaintSource) &&
      _.isEmpty(TaintSourceRules) &&
      _.isEmpty(FuncCallArgTaintSourceRules) &&
      _.isEmpty(FuncCallReturnValueTaintSourceRules)
    ) {
      logger.info('[go-http-taint-checker]TaintSource are not found')
      return
    }

    this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}

    if (!_.isEmpty(TaintSource)) {
      const current = this.checkerRuleConfigContent.sources.TaintSource
      const base = Array.isArray(current) ? current : current ? [current] : []
      this.checkerRuleConfigContent.sources.TaintSource = appendUniqueRules(base, TaintSource)
    }

    if (!_.isEmpty(FuncCallArgTaintSource)) {
      const current = this.checkerRuleConfigContent.sources.FuncCallArgTaintSource
      const base = Array.isArray(current) ? current : current ? [current] : []
      this.checkerRuleConfigContent.sources.FuncCallArgTaintSource = appendUniqueRules(base, FuncCallArgTaintSource)
    }

    if (!_.isEmpty(FuncCallReturnValueTaintSource)) {
      const current = this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource
      const base = Array.isArray(current) ? current : current ? [current] : []
      this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource = appendUniqueRules(
        base,
        FuncCallReturnValueTaintSource
      )
    }
  }
}

module.exports = GoHttpTaintChecker
