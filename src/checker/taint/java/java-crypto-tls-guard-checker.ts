import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import { getLegacyArgValues } from '../../../engine/analyzer/common/call-args'
import {
  DEFAULT_JAVA_CRYPTO_TLS_RULE,
  JAVA_CRYPTO_TLS_CHECKER_ID,
  JavaCryptoTlsGuardAnalysis,
  cryptoName,
  walkCryptoAst,
  type CryptoDecision,
  type CryptoNode,
} from './java-crypto-tls-guards'

const JavaTaintAbstractChecker = require('./java-taint-abstract-checker')
const JavaDefaultTaintChecker = require('./java-default-taint-checker')
const Rules = require('../../common/rules-basic-handler')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const AstUtil = require('../../../util/ast-util')
const CommonUtil = require('../../../util/common-util')

/** Opt-in checks for unsafe configuration and tainted algorithms, sharing Java's taint/SARIF pipeline. */
class JavaCryptoTlsGuardChecker extends JavaTaintAbstractChecker {
  private readonly decisions = new Map<CryptoNode, CryptoDecision[]>()
  private readonly pending = new Map<string, { decision: CryptoDecision; finding?: any }>()

  constructor(resultManager: unknown) {
    super(resultManager, JAVA_CRYPTO_TLS_CHECKER_ID)
    this.entryPoints = []
    const fallback = JSON.parse(JSON.stringify(DEFAULT_JAVA_CRYPTO_TLS_RULE))
    const configured = JSON.parse(JSON.stringify(this.checkerRuleConfigContent))
    this.checkerRuleConfigContent = {
      ...fallback,
      ...configured,
      sources: { ...fallback.sources, ...configured.sources },
      cryptoTls: { ...fallback.cryptoTls, ...configured.cryptoTls },
    }
    CommonUtil.initSourceScope(this.sourceScope, this.checkerRuleConfigContent.sources?.TaintSource)
  }

  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any): void {
    this.decisions.clear()
    this.pending.clear()
    for (const file of Object.values(analyzer.fileManager || {}) as any[]) {
      const ast = file.astNode || analyzer.symbolTable?.get(file.uuid)?.ast?.node
      if (!ast) continue
      const analysis = new JavaCryptoTlsGuardAnalysis(this.checkerRuleConfigContent).analyze(ast)
      for (const [call, decisions] of analysis.decisions) {
        this.decisions.set(call, decisions)
        for (const decision of decisions) if (decision.report) this.remember(decision)
      }
    }
    super.triggerAtStartOfAnalyze(analyzer, scope, node, state, info)
  }

  prepareEntryPoints(analyzer: any, topScope: any): void {
    JavaDefaultTaintChecker.prototype.prepareEntryPoints.call(this, analyzer, topScope)
    const sinkMethods = new Set<CryptoNode>()
    for (const decisions of this.decisions.values())
      for (const decision of decisions) if (decision.functionNode) sinkMethods.add(decision.functionNode)
    for (const file of Object.values(analyzer.fileManager || {}) as any[]) {
      const ast = file.astNode || analyzer.symbolTable?.get(file.uuid)?.ast?.node
      if (!ast) continue
      walkCryptoAst(ast, (fn) => {
        if (fn.type !== 'FunctionDefinition') return
        walkCryptoAst(
          fn,
          (child) => {
            if (
              child.type === 'NewExpression' &&
              /(^|\.)(Random|IvParameterSpec|GCMParameterSpec|PBEParameterSpec|PBEKeySpec|SecretKeySpec)$/.test(
                cryptoName(child.callee)
              )
            )
              sinkMethods.add(fn)
          },
          true
        )
      })
    }
    const cache = analyzer.pruneInfoMap?.matchSinkCacheMap
    if (!(cache instanceof Map) || !sinkMethods.size) return
    const matches = (closure: any): boolean =>
      [closure?.ast?.node, closure?.ast?.fdef, closure?.ast, ...(closure?.overloaded || [])].some((fn) =>
        sinkMethods.has(fn)
      )
    // JavaAnalyzer uses tmpTableCopyUnit to clone entrypoints. Closure keys alone do not survive it.
    const originalHas = cache.has.bind(cache)
    const originalGet = cache.get.bind(cache)
    cache.has = (key: any): boolean => originalHas(key) || matches(key)
    cache.get = (key: any): any => (matches(key) ? true : originalGet(key))
    for (const entry of this.entryPoints) if (matches(entry.entryPointSymVal)) cache.set(entry.entryPointSymVal, true)
  }

  private key(decision: CryptoDecision): string {
    const loc = decision.node.loc
    return `${loc?.sourcefile}:${loc?.start?.line}:${loc?.start?.column}:${decision.cwe}:${decision.rule.cryptoKind}`
  }

  private remember(decision: CryptoDecision, finding?: any): void {
    const key = this.key(decision)
    if (finding || !this.pending.has(key)) this.pending.set(key, { decision, finding })
  }

  checkByNameAndClassMatch(
    node: CryptoNode,
    fclos: any,
    callInfo: CallInfo | undefined,
    scope: any,
    state: any
  ): boolean {
    const values = getLegacyArgValues(callInfo)
    for (const decision of this.decisions.get(node) || []) {
      if (decision.safe || !['cipher', 'digest', 'tls'].includes(decision.rule.cryptoKind)) continue
      const value = values[decision.index]
      if (!value?.taint?.isTaintedRec) continue
      const finding = this.buildTaintFinding(
        this.getCheckerId(),
        decision.message,
        node,
        value,
        fclos,
        'JAVA_INPUT',
        `${decision.rule.calleeType}.${decision.rule.fsig}\nSINK Attribute: ${decision.cwe}`,
        [],
        state?.callstack,
        state?.callsites
      )
      if (finding) this.remember(decision, finding)
    }
    return true
  }

  triggerAtEndOfAnalyze(): void {
    for (const { decision, finding: engineFinding } of this.pending.values()) {
      const finding = engineFinding || Rules.getFinding(this.getCheckerId(), decision.message, decision.node)
      const attributes = decision.cwe.split(',')
      const traceItem = (node: CryptoNode, tag: string) => ({
        node,
        tag,
        file: node.loc?.sourcefile,
        line: node.loc?.start?.line,
        affectedNodeName: AstUtil.prettyPrint(node),
      })
      finding.severity = 8
      finding.ruleName = `${decision.rule.calleeType}.${decision.rule.fsig}`
      finding.sinkRule = finding.ruleName
      finding.sinkAttribute = attributes
      finding.sinkInfo = { sinkRule: finding.sinkRule, sinkAttribute: attributes }
      finding.trace ||= [
        traceItem(decision.source || decision.argument || decision.node, 'SOURCE: '),
        traceItem(decision.node, 'SINK: '),
      ]
      finding.callstack ||= []
      finding.entrypoint ||= {
        filePath: decision.functionNode?.loc?.sourcefile || decision.node.loc?.sourcefile,
        functionName: cryptoName(decision.functionNode?.id) || (decision.functionNode ? '<lambda>' : '<initializer>'),
        attribute: 'JavaCryptoTLS',
      }
      if (TaintOutputStrategy.isNewFinding(this.resultManager, finding))
        this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
    }
    this.pending.clear()
  }
}

module.exports = JavaCryptoTlsGuardChecker
