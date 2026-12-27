import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import { goQualifiedCall, isGoSinkGuarded, type GoGuardKind, type GoGuardNode } from './go-ssrf-path-guards'

const GoDefaultTaintChecker = require('./go-default-taint-checker')
const HttpSources = require('../../../engine/analyzer/golang/common/entrypoint-collector/go-http-default-entrypoint')
const GinSources = require('../../../engine/analyzer/golang/gin/entrypoint-collector/gin-default-entrypoint')
const IntroduceTaint = require('../common-kit/source-util')
const BasicRuleHandler = require('../../common/rules-basic-handler')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const { matchSinkAtFuncCallWithCalleeType } = require('../common-kit/sink-util')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const AstUtil = require('../../../util/ast-util')
const Config = require('../../../config')

interface SinkRule {
  fsig: string
  calleeType: string
  args: string[]
  attribute: string
}

interface CallHookInfo {
  fclos?: any
  callInfo?: CallInfo
  ret?: any
}

const CHECKER_ID = 'taint_flow_go_ssrf_path_guard'
const TAG = 'GO_INPUT'

/** Also available when --ruleConfig does not include this opt-in checker. */
const DEFAULT_SINKS: SinkRule[] = [
  ...['Get', 'Head', 'Post', 'PostForm', 'NewRequest', 'NewRequestWithContext'].map((method) => ({
    fsig: `http.${method}`,
    calleeType: '',
    args: [method === 'NewRequestWithContext' ? '2' : method === 'NewRequest' ? '1' : '0'],
    attribute: 'CWE-918',
  })),
  ...['Get', 'Post', 'Do'].map((method) => ({
    fsig: method,
    calleeType: '*http.Client',
    args: ['0'],
    attribute: 'CWE-918',
  })),
  ...['Open', 'OpenFile', 'ReadFile', 'WriteFile', 'Create', 'Remove', 'RemoveAll'].map((method) => ({
    fsig: `os.${method}`,
    calleeType: '',
    args: ['0'],
    attribute: 'CWE-22',
  })),
  ...['ReadFile', 'WriteFile'].map((method) => ({
    fsig: `ioutil.${method}`,
    calleeType: '',
    args: ['0'],
    attribute: 'CWE-22',
  })),
]

function enclosingFunction(node: GoGuardNode, scope: any, state: any): GoGuardNode | undefined {
  const seen = new Set<GoGuardNode>()
  let current: GoGuardNode | undefined = node
  while (current && !seen.has(current)) {
    if (current.type === 'FunctionDefinition') return current
    seen.add(current)
    current = current.parent
  }
  for (const frame of [...(state?.callstack || [])].reverse()) {
    if (frame?.ast?.node?.type === 'FunctionDefinition') return frame.ast.node
    if (frame?.ast?.fdef?.type === 'FunctionDefinition') return frame.ast.fdef
  }
  return scope?.ast?.node?.type === 'FunctionDefinition' ? scope.ast.node : undefined
}

class GoSsrfPathGuardChecker extends GoDefaultTaintChecker {
  private defaultsInitialized = false

  constructor(resultManager: unknown) {
    super(resultManager, CHECKER_ID)
    this.desc = 'Go SSRF and path traversal with sink-local guard validation'
  }

  private ensureDefaults(): void {
    const config = this.checkerRuleConfigContent
    if (!config.sinks?.FuncCallTaintSink?.length) {
      config.sinks = {
        ...config.sinks,
        FuncCallTaintSink: DEFAULT_SINKS.map((rule) => ({ ...rule, args: [...rule.args] })),
      }
    }
    if (this.defaultsInitialized || Config.entryPointMode === 'ONLY_CUSTOM') return
    this.defaultsInitialized = true
    config.sources = config.sources || {}
    for (const defaults of [
      HttpSources.getGoHttpEntryPointAndSource(),
      GinSources.getGinEntryPointAndSource(undefined),
    ]) {
      for (const [key, rules] of Object.entries(defaults)) {
        const existing = config.sources[key]
        config.sources[key] = [
          ...(Array.isArray(existing) ? existing : existing ? [existing] : []),
          ...(rules as unknown[]),
        ]
      }
    }
    this.addSourceTagForcheckerRuleConfigContent(TAG, config)
  }

  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any): void {
    this.ensureDefaults()
    super.triggerAtStartOfAnalyze(analyzer, scope, node, state, info)
  }

  triggerAtMemberAccess(analyzer: any, scope: any, node: GoGuardNode, state: any, info: any): void {
    this.ensureDefaults()
    if (info.res) super.triggerAtMemberAccess(analyzer, scope || {}, node, state, info)
    if (
      info.res &&
      Config.entryPointMode !== 'ONLY_CUSTOM' &&
      goQualifiedCall({ callee: node, parent: node.parent }) === 'os.Args'
    )
      IntroduceTaint.markTaintSource(info.res, { path: node, kind: TAG })
  }

  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: GoGuardNode, state: any, info: CallHookInfo): void {
    this.ensureDefaults()
    const { fclos, callInfo } = info
    if (!fclos || !callInfo) return
    const rules: SinkRule[] = this.checkerRuleConfigContent.sinks.FuncCallTaintSink
    const matched: SinkRule[] = matchSinkAtFuncCallWithCalleeType(node, fclos, rules, scope, callInfo, analyzer)
    // Resolve explicit import aliases when the shared matcher has only a call-site spelling.
    const qualified = goQualifiedCall(node)
    for (const rule of rules) {
      const canonical = rule.fsig.replace(/^http\./, 'net/http.').replace(/^ioutil\./, 'io/ioutil.')
      if (!rule.calleeType && qualified === canonical && !matched.includes(rule)) matched.push(rule)
    }
    const root = enclosingFunction(node, scope, state)
    for (const rule of matched) {
      const kind: GoGuardKind = rule.attribute?.includes('CWE-22') ? 'path' : 'ssrf'
      for (const index of rule.args) {
        const argumentIndex = Number(index)
        if (!Number.isInteger(argumentIndex) || argumentIndex < 0 || isGoSinkGuarded(node, argumentIndex, kind, root))
          continue
        let args = BasicRuleHandler.prepareArgs(callInfo, fclos, { ...rule, args: [index] })
        // A request's Body is not an SSRF destination. Prefer URL when modeled.
        if (rule.fsig === 'Do') args = args.map((arg: any) => arg?.getFieldValue?.('URL') || arg?._field?.URL || arg)
        const tainted = SanitizerChecker.findTagAndMatchedSanitizer(node, fclos, args, scope, TAG, true, [])
        for (const { nd } of tainted || []) {
          const finding = this.buildTaintFinding(
            CHECKER_ID,
            this.desc,
            node,
            nd,
            fclos,
            TAG,
            `${rule.fsig}\nSINK Attribute: ${rule.attribute}`,
            [],
            state?.callstack,
            state?.callsites
          )
          if (finding && TaintOutputStrategy.isNewFinding(this.resultManager, finding))
            this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
        }
      }
    }
    IntroduceTaint.introduceFuncArgTaintByRuleConfig(
      fclos.object,
      node,
      callInfo,
      this.checkerRuleConfigContent.sources?.FuncCallArgTaintSource,
      fclos
    )
  }

  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: GoGuardNode, state: any, info: CallHookInfo): void {
    this.ensureDefaults()
    super.triggerAtFunctionCallAfter(analyzer, scope, node, state, info)
    if (!info.ret) return
    const receiverType = AstUtil.prettyPrint(info.fclos?.rtype?.definiteType)
    if (
      Config.entryPointMode !== 'ONLY_CUSTOM' &&
      node.callee?.object?.type === 'CallExpression' &&
      receiverType === '*http.Request' &&
      node.callee?.property?.name === 'Get'
    )
      IntroduceTaint.markTaintSource(info.ret, { path: node, kind: TAG })

    // Preserve the original source trace through standard-library transforms,
    // including NewRequest -> Client.Do, without turning escapes into sanitizers.
    const qualified = goQualifiedCall(node)
    const indices: Record<string, number[]> = {
      'net/url.Parse': [0],
      'net/url.PathEscape': [0],
      'net/url.QueryEscape': [0],
      'path/filepath.Clean': [0],
      'path/filepath.Abs': [0],
      'path/filepath.Join': (node.arguments || []).map((_: unknown, index: number) => index),
      'path/filepath.Base': [0],
      'path/filepath.Rel': [1],
      'strings.ReplaceAll': [0],
      'net/http.NewRequest': [1],
      'net/http.NewRequestWithContext': [2],
    }
    for (const index of indices[qualified || ''] || []) {
      const source = info.callInfo?.callArgs?.args.find((arg) => arg.index === index)?.value
      if (source?.taint?.isTaintedRec && info.ret.taint) {
        info.ret.taint.propagateFrom(source)
        info.ret.taint.propagateTraceFrom(source.taint)
      }
    }
  }
}

module.exports = GoSsrfPathGuardChecker
module.exports.DEFAULT_SINKS = DEFAULT_SINKS
