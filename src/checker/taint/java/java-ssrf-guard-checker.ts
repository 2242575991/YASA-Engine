import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import {
  JavaSsrfGuardAnalysis,
  canonicalJavaSsrfType,
  javaSsrfName,
  walkJavaSsrfAst,
  type JavaSsrfNode,
} from './java-ssrf-guards'

const JavaTaintAbstractChecker = require('./java-taint-abstract-checker')
const JavaDefaultTaintChecker = require('./java-default-taint-checker')
const CommonUtil = require('../../../util/common-util')
const AstUtil = require('../../../util/ast-util')
const defaults = require('../../../../resource/example-rule-config/rule_config_java_ssrf_guard.json')[0]

/** Opt-in CWE-918 checker; source collection and findings retain the standard Java taint engine. */
class JavaSsrfGuardChecker extends JavaTaintAbstractChecker {
  private readonly guards = new JavaSsrfGuardAnalysis()

  constructor(resultManager: unknown) {
    super(resultManager, 'taint_flow_java_ssrf_guard')
    this.entryPoints = []
    // Use the exact example rules for fallback too; configured rules remain owned by this instance.
    const fallback = JSON.parse(JSON.stringify(defaults))
    if (!this.checkerRuleConfigContent.sinks) this.checkerRuleConfigContent.sinks = fallback.sinks
    if (!this.checkerRuleConfigContent.sources) this.checkerRuleConfigContent.sources = fallback.sources
    else if (!this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource) {
      this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource =
        fallback.sources.FuncCallReturnValueTaintSource
    }
    CommonUtil.initSourceScope(this.sourceScope, this.checkerRuleConfigContent.sources?.TaintSource)
  }

  prepareEntryPoints(analyzer: any, topScope: any): void {
    JavaDefaultTaintChecker.prototype.prepareEntryPoints.call(this, analyzer, topScope)
    // Java's invocation-map pruning omits some constructors. Preserve only matching methods,
    // using AST identity to handle overloads and cloned closures without shared-engine changes.
    const sinkMethods = new Set<JavaSsrfNode>()
    const sinkNames = new Set(defaults.sinks.FuncCallTaintSink.map((rule: { fsig: string }) => rule.fsig))
    for (const file of Object.values(analyzer.fileManager || {}) as any[]) {
      const ast = file.astNode || analyzer.symbolTable?.get(file.uuid)?.ast?.node
      if (!ast) continue
      walkJavaSsrfAst(ast, (node) => {
        if (node.type !== 'FunctionDefinition') return
        walkJavaSsrfAst(
          node,
          (child) => {
            if (
              child.type === 'NewExpression' &&
              /(^|\.)(URL|HttpGet|HttpPost|HttpUriRequestBase)$/.test(javaSsrfName(child.callee))
            ) {
              sinkMethods.add(node)
            }
            if (child.type === 'CallExpression' && sinkNames.has(child.callee?.property?.name)) sinkMethods.add(node)
          },
          true
        )
      })
    }
    const cache = analyzer.pruneInfoMap?.matchSinkCacheMap
    if (!(cache instanceof Map) || sinkMethods.size === 0) return
    const fdefNodes = (closure: any): JavaSsrfNode[] =>
      [closure?.ast?.node, closure?.ast?.fdef, closure?.ast, ...(closure?.overloaded || [])].filter(Boolean)
    const matchesPreserved = (closure: any): boolean =>
      Boolean(closure && typeof closure === 'object' && fdefNodes(closure).some((node) => sinkMethods.has(node)))
    const seen = new Set<object>()
    const preserve = (closure: any): void => {
      if (!closure || typeof closure !== 'object' || seen.has(closure)) return
      seen.add(closure)
      if (closure.vtype === 'fclos' && matchesPreserved(closure)) cache.set(closure, true)
      // EntityValue uses ValueRefMap rather than a native Map.
      closure.members?.forEach?.((member: unknown) => preserve(member))
      if (closure.vtype === 'union' && Array.isArray(closure.value)) closure.value.forEach(preserve)
    }
    for (const entry of this.entryPoints) preserve(entry.entryPointSymVal)
    for (const uuid of analyzer.classMap?.values() || []) preserve(analyzer.symbolTable?.get(uuid))
    for (const symbol of analyzer.symbolTable?.getMap?.().values() || []) preserve(symbol)
    // JavaAnalyzer clones entryPointSymVal via tmpTableCopyUnit before checkFclosCanPrune,
    // so also resolve preserved methods by AST FunctionDefinition identity on lookup.
    const origHas = cache.has.bind(cache)
    const origGet = cache.get.bind(cache)
    cache.has = (key: any): boolean => origHas(key) || matchesPreserved(key)
    cache.get = (key: any): any => (matchesPreserved(key) ? true : origGet(key))
  }

  checkByNameAndClassMatch(
    node: JavaSsrfNode,
    fclos: unknown,
    callInfo: CallInfo | undefined,
    scope: unknown,
    state: unknown,
    info: unknown,
    analyzer: unknown
  ): unknown {
    if (this.guards.isGuarded(node)) return true
    const closure = fclos as any
    if (!closure) return true
    const constructorType = node.type === 'NewExpression' ? canonicalJavaSsrfType(node, javaSsrfName(node.callee)) : ''
    const runtimeType = AstUtil.prettyPrint(closure.rtype?.definiteType)
    const canonical = constructorType || canonicalJavaSsrfType(node, runtimeType)
    let normalized = closure
    if (canonical && (constructorType || canonical !== runtimeType)) {
      normalized = Object.create(closure)
      normalized.rtype = {
        ...closure.rtype,
        definiteType: { type: 'Identifier', name: canonical },
        ...(constructorType ? { vagueType: canonical.split('.').pop() } : {}),
      }
      if (closure.object && !constructorType) {
        normalized.object = Object.create(closure.object)
        normalized.object.rtype = { ...closure.object.rtype, definiteType: { type: 'Identifier', name: canonical } }
      }
    }
    return super.checkByNameAndClassMatch(node, normalized, callInfo, scope, state, info, analyzer)
  }
}

module.exports = JavaSsrfGuardChecker
