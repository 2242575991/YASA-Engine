import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import { JavaPathGuardIndex, walkJavaPathAst, type JavaPathNode } from './java-path-traversal-guards'

const JavaTaintAbstractChecker = require('./java-taint-abstract-checker')
const JavaDefaultTaintChecker = require('./java-default-taint-checker')

const JAVA_PATH_TRAVERSAL_CHECKER_ID = 'taint_flow_java_path_traversal_guard'
const JAVA_PATH_TRAVERSAL_DEFAULT_RULES =
  require('../../../../resource/example-rule-config/rule_config_java_path_traversal_guard.json')[0]

/** Opt-in Java input-to-file-I/O checker with local confinement proofs. */
class JavaPathTraversalGuardChecker extends JavaTaintAbstractChecker {
  private guardByNode = new WeakMap<JavaPathNode, JavaPathGuardIndex>()

  constructor(resultManager: any) {
    super(resultManager, JAVA_PATH_TRAVERSAL_CHECKER_ID)
    this.entryPoints = []
    this.desc = 'CWE-22: untrusted Java path reaches file I/O without proven root confinement'
    const defaults = JSON.parse(JSON.stringify(JAVA_PATH_TRAVERSAL_DEFAULT_RULES))
    this.checkerRuleConfigContent.sources = { ...defaults.sources, ...this.checkerRuleConfigContent.sources }
    this.checkerRuleConfigContent.sinks = { ...defaults.sinks, ...this.checkerRuleConfigContent.sinks }
  }

  prepareEntryPoints(analyzer: any, topScope: any): void {
    JavaDefaultTaintChecker.prototype.prepareEntryPoints.call(this, analyzer, topScope)
    this.guardByNode = new WeakMap()
    const constructorMethods = new Set<JavaPathNode>()
    for (const file of Object.values(analyzer.fileManager || {}) as any[]) {
      if (!file?.astNode) continue
      const index = new JavaPathGuardIndex(file.astNode)
      walkJavaPathAst(file.astNode, (node) => {
        if (node.type === 'CallExpression' || node.type === 'NewExpression') this.guardByNode.set(node, index)
      })
      index.constructorMethods.forEach((method) => constructorMethods.add(method))
      index.sinkMethods.forEach((method) => constructorMethods.add(method))
    }
    // Invocation pruning does not reliably match constructor fsigs. Preserve the
    // actual closures by AST identity, including overloaded method definitions.
    const symbols: Iterable<any> = analyzer.symbolTable?.getMap?.().values() || []
    for (const symbol of symbols) {
      if (symbol?.vtype !== 'fclos') continue
      const nodes = [symbol.ast?.node, symbol.ast?.fdef, symbol.ast, ...(symbol.overloaded || [])]
      if (nodes.some((node) => constructorMethods.has(node)))
        analyzer.pruneInfoMap?.matchSinkCacheMap?.set(symbol, true)
    }
  }

  checkByNameAndClassMatch(
    node: JavaPathNode,
    fclos: any,
    callInfo: CallInfo | undefined,
    scope: any,
    state: any,
    info: any,
    analyzer: any
  ): any {
    const index = this.guardByNode.get(node)
    const safe = index?.safeArguments(node)
    const resolvedType = index?.sinkType(node)
    // The engine leaves wildcard-imported JDK types unresolved. Supply only a
    // locally proven import type, without changing global symbols or core rules.
    if (fclos && resolvedType) {
      const typed = Object.create(fclos)
      typed.rtype = { ...fclos.rtype, definiteType: { type: 'Identifier', name: resolvedType } }
      typed.property = node.callee?.property || node.callee
      fclos = typed
    }
    if (!safe?.size || !callInfo?.callArgs)
      return super.checkByNameAndClassMatch(node, fclos, callInfo, scope, state, info, analyzer)
    // Filter only this invocation's proven operands. Never remove taint from a
    // shared value: the original may flow to a later unguarded access.
    const filtered: CallInfo = {
      ...callInfo,
      callArgs: { ...callInfo.callArgs, args: callInfo.callArgs.args.filter((arg) => !safe.has(arg.index)) },
    }
    return super.checkByNameAndClassMatch(node, fclos, filtered, scope, state, info, analyzer)
  }
}

module.exports = JavaPathTraversalGuardChecker
