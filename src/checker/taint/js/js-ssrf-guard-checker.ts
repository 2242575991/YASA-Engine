import type { CallInfo, FunctionCallInfo } from '../../../engine/analyzer/common/call-args'
import type { BaseNode } from '../../../types/uast'
import { hasSsrfUrlGuard, resolveSsrfTarget, type UrlGuardNode } from './js-ssrf-guards'

const JsTaintChecker = require('./js-taint-checker')
const Config = require('../../../config')
const { matchSinkAtFuncCall } = require('../common-kit/sink-util')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')

const CHECKER_ID = 'taint_flow_js_ssrf_guard'
const TAINT_TAG = 'JS_INPUT'
const SINK_NAMES = [
  'fetch',
  'globalThis.fetch',
  'axios.get',
  'axios.post',
  'axios.put',
  'axios.delete',
  'axios.request',
  'axios',
  'http.get',
  'http.request',
  'https.get',
  'https.request',
  'got',
  'got.get',
  'got.post',
  'undici.request',
  'undici.fetch',
  'superagent.get',
  'superagent.post',
]
const SOURCE_PATHS = [
  'req.query',
  'req.params',
  'req.body',
  'req.headers',
  'req.url',
  'ctx.query',
  'ctx.params',
  'ctx.request.body',
  'ctx.request.query',
  'this.ctx.query',
  'this.ctx.params',
  'this.ctx.request.body',
  'process.argv',
  'process.env',
]

type SinkRule = { fsig: string; args?: string[]; attribute?: string; [key: string]: unknown }
type SourceRule = { path?: string; [key: string]: unknown }
type CheckerRules = {
  sources?: { TaintSource?: SourceRule[]; [key: string]: unknown }
  sinks?: { FuncCallTaintSink?: SinkRule[]; [key: string]: unknown }
  [key: string]: unknown
}
type SymbolicValue = {
  members?: { get(key: string): SymbolicValue | undefined }
  field?: Record<string, SymbolicValue>
}
type Target = { node: UrlGuardNode; value: unknown }
type CallState = { callstack?: unknown[]; callsites?: unknown[] }
type ScopeFrame = { vtype?: string; ast?: { node?: BaseNode }; parent?: ScopeFrame }

function propertyName(node: UrlGuardNode): string | undefined {
  return node.key?.name || (typeof node.key?.value === 'string' ? node.key.value : undefined)
}

function memberValue(value: unknown, name: string): unknown {
  if (!value || typeof value !== 'object') return undefined
  const symbol = value as SymbolicValue
  return symbol.members?.get(name) || symbol.field?.[name]
}

/** All defaults belong to this checker; no default JS pack or shared rule is changed. */
class JsSsrfGuardChecker extends JsTaintChecker {
  constructor(resultManager: unknown) {
    super(resultManager, CHECKER_ID)
    this.desc = 'User-controlled outbound HTTP destination without an effective URL guard (CWE-918)'
  }

  // CheckerBase calls this before TaintChecker builds its source scope.
  loadRuleConfig(checker: { checkerRuleConfigContent: CheckerRules }): void {
    super.loadRuleConfig(checker)
    const rules = checker.checkerRuleConfigContent
    rules.sources = rules.sources || {}
    const configuredSources = rules.sources.TaintSource || []
    rules.sources.TaintSource = [
      ...configuredSources,
      ...SOURCE_PATHS.filter(
        (path) => !configuredSources.some((source: { path?: string }) => source.path === path)
      ).map((path) => ({ path, scopeFile: 'all', scopeFunc: 'all', kind: TAINT_TAG })),
    ]
    rules.sinks = rules.sinks || {}
    const configuredSinks: SinkRule[] = rules.sinks.FuncCallTaintSink || []
    rules.sinks.FuncCallTaintSink = [
      ...configuredSinks,
      ...SINK_NAMES.filter((fsig) => !configuredSinks.some((sink) => sink.fsig === fsig)).map((fsig) => ({
        fsig,
        args: ['0'],
        attribute: 'CWE-918',
      })),
    ]
  }

  triggerAtFunctionCallBefore(
    analyzer: unknown,
    scope: unknown,
    node: UrlGuardNode,
    state: CallState,
    info: FunctionCallInfo
  ): void {
    if (Config.analyzer !== 'JavaScriptAnalyzer') return
    // File entrypoints have no function frames. Use their actual module scope so
    // the existing trace validator can retain a source-to-sink file-level flow.
    let frame = scope as ScopeFrame | undefined
    while (frame && frame.vtype !== 'scope' && frame.vtype !== 'fclos') frame = frame.parent
    const effectiveState =
      state?.callstack?.length === 0 && frame?.vtype === 'scope' && frame.ast?.node?.loc
        ? { ...state, callstack: [frame] }
        : state
    super.triggerAtFunctionCallBefore(analyzer, scope, node, effectiveState, info)
  }

  private targets(node: UrlGuardNode, callInfo: CallInfo | undefined, rule: SinkRule): Target[] {
    const first = node.arguments?.[0]
    if (!first) return []
    const firstValue = callInfo?.callArgs?.args.find((arg) => arg.index === 0)?.value
    const expression = resolveSsrfTarget(node, first)
    const targets: Target[] = []
    const supportsOptions = ![
      'fetch',
      'globalThis.fetch',
      'undici.fetch',
      'superagent.get',
      'superagent.post',
    ].includes(rule.fsig)
    if (supportsOptions && expression.type === 'ObjectExpression') {
      const properties = expression.properties || []
      // Unknown spreads / computed keys can replace an earlier destination.
      if (properties.some((property) => property.type !== 'ObjectProperty' || property.computed)) {
        return [{ node: first, value: firstValue }]
      }
      const destinationFields =
        rule.fsig.startsWith('http.') || rule.fsig.startsWith('https.')
          ? ['hostname', 'host', 'protocol', 'href']
          : ['url', 'baseURL', 'baseUrl', 'prefixUrl', 'origin', 'hostname', 'host']
      for (const property of properties) {
        const name = propertyName(property)
        const target = property.value as UrlGuardNode | undefined
        if (!name || !destinationFields.includes(name) || !target || typeof target !== 'object') continue
        targets.push({ node: target, value: memberValue(firstValue, name) ?? firstValue })
      }
    } else targets.push({ node: first, value: firstValue })

    // Axios URL overloads can also take a user-controlled baseURL in their config.
    const configIndex = ['axios.post', 'axios.put'].includes(rule.fsig) ? 2 : 1
    if (rule.fsig.startsWith('axios.')) {
      const config = node.arguments?.[configIndex]
      if (config) {
        const configValue = callInfo?.callArgs?.args.find((arg) => arg.index === configIndex)?.value
        const options = resolveSsrfTarget(node, config)
        if (
          options.type !== 'ObjectExpression' ||
          options.properties?.some((property) => property.type !== 'ObjectProperty' || property.computed)
        ) {
          targets.push({ node: config, value: configValue })
        }
        for (const base of options.properties || []) {
          if (propertyName(base) === 'baseURL' && base.value && typeof base.value === 'object') {
            targets.push({
              node: base.value as UrlGuardNode,
              value: memberValue(configValue, 'baseURL') ?? configValue,
            })
          }
        }
      }
    }
    if (/^(?:https?\.|got(?:\.|$))/.test(rule.fsig)) {
      const optionsArg = node.arguments?.[1]
      if (optionsArg) {
        const options = resolveSsrfTarget(node, optionsArg)
        const optionsValue = callInfo?.callArgs?.args.find((arg) => arg.index === 1)?.value
        if (
          options.type !== 'ObjectExpression' ||
          options.properties?.some((property) => property.type !== 'ObjectProperty' || property.computed)
        ) {
          targets.push({ node: optionsArg, value: optionsValue })
        }
        for (const property of options.properties || []) {
          const name = propertyName(property)
          if (
            name &&
            ['hostname', 'host', 'protocol', 'prefixUrl', 'baseUrl'].includes(name) &&
            property.value &&
            typeof property.value === 'object'
          ) {
            targets.push({
              node: property.value as UrlGuardNode,
              value: memberValue(optionsValue, name) ?? optionsValue,
            })
          }
        }
      }
    }
    return targets.length ? targets : [{ node: first, value: firstValue }]
  }

  checkSinkAtFunctionCall(node: UrlGuardNode, fclos: unknown, callInfo: CallInfo | undefined, state?: CallState): void {
    const rules: SinkRule[] = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink || []
    const matched: SinkRule[] = matchSinkAtFuncCall(node, fclos, rules, callInfo)
    if (!matched.length) return
    const rule = matched[0]
    for (const target of this.targets(node, callInfo, rule)) {
      if (hasSsrfUrlGuard(node, target.node)) continue
      const matches = SanitizerChecker.findTagAndMatchedSanitizer(
        node,
        fclos,
        [target.value],
        null,
        TAINT_TAG,
        true,
        []
      )
      for (const { nd, matchedSanitizerTags } of matches || []) {
        const finding = this.buildTaintFinding(
          CHECKER_ID,
          this.desc,
          node,
          nd,
          fclos,
          TAINT_TAG,
          `${rule.fsig}\nSINK Attribute: CWE-918`,
          matchedSanitizerTags,
          state?.callstack,
          state?.callsites
        )
        if (!finding) continue
        finding.cwe = 'CWE-918'
        if (TaintOutputStrategy.isNewFinding(this.resultManager, finding)) {
          this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
        }
      }
    }
  }

  // This checker performs destination selection and guard checks exactly once above.
  checkByFieldMatch(
    _node: BaseNode,
    _fclos: unknown,
    _callInfo: CallInfo | undefined,
    _scope: unknown,
    _state?: unknown
  ): void {}
}

module.exports = JsSsrfGuardChecker
module.exports.SINK_NAMES = SINK_NAMES
module.exports.SOURCE_PATHS = SOURCE_PATHS
