import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import { getLegacyArgValues } from '../../../engine/analyzer/common/call-args'
import { GoWebTlsGuards, type GoWebNode, type GoWebSink, type GoWebSinkRule } from './go-web-tls-guards'

const GoDefaultTaintChecker = require('./go-default-taint-checker')
const BasicRuleHandler = require('../../common/rules-basic-handler')
const IntroduceTaint = require('../common-kit/source-util')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const AstUtil = require('../../../util/ast-util')

export const GO_WEB_TLS_CHECKER_ID = 'taint_flow_go_web_tls_guard'

/** Kept byte-for-byte structurally equal to the standalone example (tested below). */
export const DEFAULT_GO_WEB_TLS_RULE = {
  checkerIds: [GO_WEB_TLS_CHECKER_ID],
  sources: {
    FuncCallReturnValueTaintSource: [
      { fsig: 'FormValue', calleeType: '*http.Request', values: [0], kind: 'GO_INPUT' },
      { fsig: 'PostFormValue', calleeType: '*http.Request', values: [0], kind: 'GO_INPUT' },
      { fsig: 'Query', calleeType: '*url.URL', values: [0], kind: 'GO_INPUT' },
      { fsig: 'Get', calleeType: 'url.Values', values: [0], kind: 'GO_INPUT' },
    ],
  },
  sinks: {
    FuncCallTaintSink: [
      { fsig: 'Redirect', calleeType: 'net/http', args: ['2'], attribute: 'CWE-601' },
      { fsig: 'Redirect', calleeType: 'github.com/gin-gonic/gin.Context', args: ['1'], attribute: 'CWE-601' },
      { fsig: 'Redirect', calleeType: 'github.com/labstack/echo/v4.Context', args: ['1'], attribute: 'CWE-601' },
      { fsig: 'Redirect', calleeType: 'github.com/gofiber/fiber/v2.Ctx', args: ['0'], attribute: 'CWE-601' },
      { fsig: 'Set', calleeType: 'net/http.Header', args: ['1'], attribute: 'CWE-601', header: 'Location' },
      { fsig: 'Add', calleeType: 'net/http.Header', args: ['1'], attribute: 'CWE-601', header: 'Location' },
      { fsig: 'HTML', calleeType: 'html/template', args: ['0'], attribute: 'CWE-79' },
      { fsig: 'JS', calleeType: 'html/template', args: ['0'], attribute: 'CWE-79' },
      { fsig: 'URL', calleeType: 'html/template', args: ['0'], attribute: 'CWE-79' },
      { fsig: 'HTMLAttr', calleeType: 'html/template', args: ['0'], attribute: 'CWE-79' },
      { fsig: 'WriteString', calleeType: 'io', args: ['1'], attribute: 'CWE-79', responseWriter: true },
      { fsig: 'Fprintf', calleeType: 'fmt', args: ['*'], attribute: 'CWE-79', responseWriter: true },
    ] as GoWebSinkRule[],
    FieldTaintSink: [
      { fsig: 'InsecureSkipVerify', calleeType: 'crypto/tls.Config', args: ['-1'], attribute: 'CWE-295' },
    ] as GoWebSinkRule[],
  },
}

class GoWebTlsGuardChecker extends GoDefaultTaintChecker {
  private guards?: GoWebTlsGuards
  private pending = new Map<string, { sink: GoWebSink; finding?: any }>()

  constructor(resultManager: unknown) {
    super(resultManager, GO_WEB_TLS_CHECKER_ID)
    // Explicit empty sink arrays are respected. No file-system dependency for fallback rules.
    if (!this.checkerRuleConfigContent.sinks) {
      const configured = this.checkerRuleConfigContent
      this.checkerRuleConfigContent = {
        ...JSON.parse(JSON.stringify(DEFAULT_GO_WEB_TLS_RULE)),
        ...configured,
        sources: { ...DEFAULT_GO_WEB_TLS_RULE.sources, ...configured.sources },
      }
    }
  }

  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any): void {
    const rules = this.checkerRuleConfigContent.sinks || {}
    this.guards = new GoWebTlsGuards([...(rules.FuncCallTaintSink || []), ...(rules.FieldTaintSink || [])])
    this.pending.clear()
    const visitPackage = (pkg: any) => {
      for (const file of Object.values(pkg?.files || {}) as any[]) {
        if (file.node?.type === 'CompileUnit') this.guards!.analyze(file.node)
      }
      for (const child of Object.values(pkg?.subs || {})) visitPackage(child)
    }
    visitPackage(analyzer.topScope.context.modules?.packageInfo)
    for (const sinks of this.guards.sinks.values()) {
      for (const sink of sinks) if (!sink.safe && (sink.source || sink.staticTrue)) this.remember(sink)
    }
    super.triggerAtStartOfAnalyze(analyzer, scope, node, state, info)
  }

  private key(sink: GoWebSink): string {
    const loc = sink.node.loc
    return `${loc?.sourcefile}:${loc?.start?.line}:${loc?.start?.column}:${sink.rule.attribute}`
  }

  private remember(sink: GoWebSink, finding?: any): void {
    const key = this.key(sink)
    if (finding || !this.pending.has(key)) this.pending.set(key, { sink, finding })
  }

  /** Keep ordinary Go interprocedural taint propagation; apply checker-local path proofs at sinks. */
  checkByNameAndClassMatch(node: GoWebNode, fclos: any, callInfo: CallInfo | undefined, scope: any, state?: any): void {
    const values = getLegacyArgValues(callInfo)
    for (const sink of this.guards?.sinks.get(node) || []) {
      if (sink.safe || sink.index < 0) continue
      const value = values[sink.index]
      if (!value?.taint?.isTaintedRec) continue
      const finding = this.buildTaintFinding(
        this.getCheckerId(),
        `${sink.rule.attribute}: unsafe Go web/TLS flow`,
        node,
        value,
        fclos,
        'GO_INPUT',
        `${sink.rule.calleeType}.${sink.rule.fsig}\nSINK Attribute: ${sink.rule.attribute}`,
        [],
        state?.callstack,
        state?.callsites
      )
      if (finding || sink.source) this.remember(sink, finding)
    }
  }

  triggerAtAssignment(analyzer: any, scope: any, node: GoWebNode, state: any, info: any): void {
    if (!info.rvalue?.taint?.isTaintedRec) return
    for (const sink of this.guards?.sinks.get(node) || [])
      if (!sink.safe && sink.rule.attribute === 'CWE-295') this.remember(sink)
  }

  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: GoWebNode, state: any, info: any): void {
    super.triggerAtFunctionCallAfter(analyzer, scope, node, state, info)
    // Go's unresolved library return model can retain a tuple. The guard index retains precise local sources.
    if (this.guards?.sources.has(node) && info.ret)
      IntroduceTaint.markTaintSource(info.ret, { path: node, kind: 'GO_INPUT' })
  }

  triggerAtMemberAccess(analyzer: any, scope: any, node: GoWebNode, state: any, info: any): void {
    super.triggerAtMemberAccess(analyzer, scope, node, state, info)
    if (this.guards?.sources.has(node) && info.res)
      IntroduceTaint.markTaintSource(info.res, { path: node, kind: 'GO_INPUT' })
  }

  triggerAtEndOfAnalyze(): void {
    for (const { sink, finding: engineFinding } of this.pending.values()) {
      const cwe = sink.rule.attribute
      const source = sink.source || sink.argument
      const traceItem = (item: GoWebNode, tag: string) => ({
        node: item,
        file: item.loc?.sourcefile,
        line: item.loc?.start?.line,
        tag,
        affectedNodeName: AstUtil.prettyPrint(item),
      })
      const finding =
        engineFinding || BasicRuleHandler.getFinding(this.getCheckerId(), `${cwe}: unsafe Go web/TLS flow`, sink.node)
      finding.severity = 8
      finding.ruleName = `${sink.rule.calleeType}.${sink.rule.fsig}`
      finding.sinkRule = finding.ruleName
      finding.sinkAttribute = [cwe]
      finding.sinkInfo = { sinkRule: finding.sinkRule, sinkAttribute: [cwe] }
      finding.trace ||= [traceItem(source, sink.staticTrue ? 'CONFIG: ' : 'SOURCE: '), traceItem(sink.node, 'SINK: ')]
      finding.callstack ||= []
      finding.entrypoint ||= {
        filePath: sink.functionNode?.loc?.sourcefile || sink.node.loc?.sourcefile,
        functionName: sink.functionNode?.id?.name || '<global>',
        attribute: 'GoWebTLS',
      }
      if (TaintOutputStrategy.isNewFinding(this.resultManager, finding))
        this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
    }
    this.pending.clear()
  }
}

module.exports = GoWebTlsGuardChecker
module.exports.DEFAULT_GO_WEB_TLS_RULE = DEFAULT_GO_WEB_TLS_RULE
module.exports.GO_WEB_TLS_CHECKER_ID = GO_WEB_TLS_CHECKER_ID
