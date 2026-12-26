import * as fs from 'fs'
import { JsPathTraversalGuards, PATH_TRAVERSAL_SINKS } from './js-path-traversal-guards'
import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import type { CallExpression, MemberAccess } from '../../../types/uast'

const JsTaintChecker = require('./js-taint-checker')
const Config = require('../../../config')
const AstUtil = require('../../../util/ast-util')
const Rules = require('../../common/rules-basic-handler')
const Sources = require('../common-kit/source-util')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const { matchSinkAtFuncCall } = require('../common-kit/sink-util')

export const PATH_TRAVERSAL_CHECKER_ID = 'taint_flow_js_path_traversal_guard'

export function pathTraversalSinkRules(): Array<{ fsig: string; args: string[]; attribute: string }> {
  return PATH_TRAVERSAL_SINKS.map((fsig) => ({ fsig, args: ['0'], attribute: 'CWE-22' }))
}

type HookInfo = { res?: unknown; ret?: unknown; fclos?: unknown; callInfo?: CallInfo }
type AnalyzerSource = { sourceCodeCache?: Map<string, string[] | string> }

/** Opt-in CWE-22 checker. Guard evidence remains local; engine taint is never removed. */
class JsPathTraversalGuardChecker extends JsTaintChecker {
  private readonly guards = new JsPathTraversalGuards()
  private readonly sources = new Map<string, string>()

  constructor(resultManager: unknown) {
    super(resultManager, PATH_TRAVERSAL_CHECKER_ID)
    this.checkerRuleConfigContent.sinks ??= {}
    const configured = this.checkerRuleConfigContent.sinks.FuncCallTaintSink ?? []
    this.checkerRuleConfigContent.sinks.FuncCallTaintSink = [
      ...configured,
      ...pathTraversalSinkRules().filter(
        (rule) => !configured.some((item: { fsig?: string }) => item.fsig === rule.fsig)
      ),
    ]
  }

  triggerAtStartOfAnalyze(
    analyzer: AnalyzerSource,
    scope: unknown,
    node: unknown,
    state: unknown,
    info: unknown
  ): void {
    this.guards.clear()
    this.sources.clear()
    this.entryPoints = []
    super.triggerAtStartOfAnalyze(analyzer, scope, node, state, info)
  }

  private source(analyzer: AnalyzerSource | undefined, filename: string): string | undefined {
    const cached = analyzer?.sourceCodeCache?.get(filename)
    if (cached !== undefined) return Array.isArray(cached) ? cached.join('\n') : cached
    if (!this.sources.has(filename)) {
      try {
        this.sources.set(filename, fs.readFileSync(filename, 'utf8'))
      } catch {
        return undefined
      }
    }
    return this.sources.get(filename)
  }

  triggerAtMemberAccess(
    analyzer: AnalyzerSource,
    scope: unknown,
    node: MemberAccess,
    state: unknown,
    info: HookInfo
  ): void {
    if (Config.analyzer !== 'JavaScriptAnalyzer') return
    super.triggerAtMemberAccess(analyzer, scope, node, state, info)
    if (Config.entryPointMode === 'ONLY_CUSTOM' || !info.res) return
    const name = AstUtil.prettyPrintAST(node)
    if (
      /^(?:req|request)\.(?:query|params|body|headers)(?:\.|\[|$)/.test(name) ||
      /^(?:ctx|this\.ctx)\.(?:request\.)?(?:query|params|body|headers)(?:\.|\[|$)/.test(name) ||
      /^process\.(?:argv|env)(?:\.|\[|$)/.test(name) ||
      /^(?:entry|zipEntry|archiveEntry)\.(?:path|name|fileName)$/.test(name)
    ) {
      Sources.markTaintSource(info.res, { path: node, kind: 'JS_INPUT' })
    }
  }

  triggerAtFunctionCallBefore(
    analyzer: AnalyzerSource,
    scope: unknown,
    node: CallExpression,
    state: unknown,
    info: HookInfo
  ): void {
    if (Config.analyzer !== 'JavaScriptAnalyzer') return
    const rules = this.checkerRuleConfigContent.sources?.FuncCallArgTaintSource
    Sources.introduceFuncArgTaintByRuleConfig(
      (info.fclos as { object?: unknown } | undefined)?.object,
      node,
      info.callInfo,
      rules
    )
    this.checkPathSink(analyzer, node, info.fclos, info.callInfo, state)
  }

  private checkPathSink(
    analyzer: AnalyzerSource,
    node: CallExpression,
    fclos: unknown,
    callInfo: CallInfo | undefined,
    state: unknown
  ): void {
    if (!callInfo) return
    const rules = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink ?? []
    const matched = matchSinkAtFuncCall(node, fclos, rules, callInfo)
    const location = node.loc
    const filename = location?.sourcefile
    const source = filename ? this.source(analyzer, filename) : undefined
    const inspection =
      source !== undefined && filename && location?.start?.line !== undefined && location.start.column !== undefined
        ? // The JavaScript UAST parser exposes one-based columns; TypeScript uses zero-based offsets.
          this.guards.inspect(filename, source, location.start.line, Math.max(0, location.start.column - 1))
        : undefined
    if (inspection?.sink && !matched.length) {
      const rule = rules.find((candidate: { fsig?: string }) => candidate.fsig === inspection.sink)
      if (rule) matched.push(rule)
    }
    const rule = matched[0]
    if (!rule) return
    if (
      inspection?.guarded &&
      PATH_TRAVERSAL_SINKS.includes(rule.fsig) &&
      rule.args?.length === 1 &&
      String(rule.args[0]) === '0'
    )
      return
    const args = Rules.prepareArgs(callInfo, fclos, rule)
    const sanitizers = SanitizerChecker.findSanitizerByIds(rule.sanitizerIds)
    const candidates = SanitizerChecker.findTagAndMatchedSanitizer(
      node,
      fclos,
      args,
      null,
      'JS_INPUT',
      true,
      sanitizers
    )
    for (const candidate of candidates ?? []) {
      const runtime = state as { callstack?: unknown; callsites?: unknown } | undefined
      // File entrypoints have no function frames. Preserve their real SOURCE/SINK trace
      // without asking the shared function-callstack renderer to invent a frame.
      const callstack =
        Array.isArray(runtime?.callstack) && runtime.callstack.length === 0 ? undefined : runtime?.callstack
      const attribute = Array.isArray(rule.attribute) ? rule.attribute.join(',') : (rule.attribute ?? 'CWE-22')
      const finding = this.buildTaintFinding(
        this.getCheckerId(),
        this.desc,
        node,
        candidate.nd,
        fclos,
        'JS_INPUT',
        `${rule.fsig}\nSINK Attribute: ${attribute}`,
        candidate.matchedSanitizerTags,
        callstack,
        runtime?.callsites
      )
      if (TaintOutputStrategy.isNewFinding(this.resultManager, finding))
        this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
    }
  }

  // Constructors are not file-path sinks. Avoid the inherited unguarded sink hook.
  triggerAtNewExprAfter(): void {}

  filterTraceToCallstackOrder(finding: { callstack?: unknown; trace?: unknown[] }, traceSource?: unknown[]): unknown {
    if (!Array.isArray(finding.callstack)) return traceSource ?? finding.trace
    return super.filterTraceToCallstackOrder(finding, traceSource)
  }
}

module.exports = JsPathTraversalGuardChecker
module.exports.PATH_TRAVERSAL_CHECKER_ID = PATH_TRAVERSAL_CHECKER_ID
module.exports.pathTraversalSinkRules = pathTraversalSinkRules
