import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import {
  analyzeJavaDeserGuards,
  javaDeserName,
  javaDeserRuleConfig,
  type DeserDecision,
  type DeserNode,
} from './java-deser-guards'

const JavaTaintAbstractChecker = require('./java-taint-abstract-checker')
const JavaDefaultTaintChecker = require('./java-default-taint-checker')
const AstUtil = require('../../../util/ast-util')

/** Opt-in Java unsafe deserialization analysis, retaining the existing taint/finding pipeline. */
class JavaDeserGuardChecker extends JavaTaintAbstractChecker {
  private readonly guardCache = new WeakMap<DeserNode, Map<DeserNode, DeserDecision>>()

  constructor(resultManager: unknown) {
    super(resultManager, 'taint_flow_java_deser_guard')
    this.entryPoints = []
    const fallback = javaDeserRuleConfig()
    // Explicit sink configuration replaces defaults; source rules are additive and remain checker-local.
    if (!this.checkerRuleConfigContent.sinks) this.checkerRuleConfigContent.sinks = fallback.sinks
    const configured = this.checkerRuleConfigContent.sources?.FuncCallReturnValueTaintSource || []
    this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
    this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource = [
      ...fallback.sources.FuncCallReturnValueTaintSource,
      ...(Array.isArray(configured) ? configured : [configured]),
    ]
  }

  prepareEntryPoints(analyzer: unknown, topScope: unknown): void {
    JavaDefaultTaintChecker.prototype.prepareEntryPoints.call(this, analyzer, topScope)
  }

  private decision(node: DeserNode, scope: any): DeserDecision | undefined {
    let fn = node.parent
    const visited = new Set<DeserNode>()
    while (fn && fn.type !== 'FunctionDefinition' && !visited.has(fn)) {
      visited.add(fn)
      fn = fn.parent
    }
    fn = fn?.type === 'FunctionDefinition' ? fn : scope?.ast?.fdef || scope?.ast?.node
    if (!fn) return undefined
    let cached = this.guardCache.get(fn)
    if (!cached) {
      let root = fn
      while (root.parent && !visited.has(root.parent)) {
        visited.add(root)
        root = root.parent
      }
      cached = analyzeJavaDeserGuards(fn, root)
      this.guardCache.set(fn, cached)
    }
    return cached.get(node)
  }

  checkByNameAndClassMatch(
    node: DeserNode,
    fclos: any,
    callInfo: CallInfo | undefined,
    scope: any,
    state: any,
    info: any,
    analyzer: any
  ): unknown {
    if (node.type !== 'CallExpression') return undefined
    const method = javaDeserName(node.callee?.property)
    const decision = [
      'readObject',
      'readUnshared',
      'load',
      'loadAll',
      'loadAs',
      'fromXML',
      'parse',
      'parseObject',
      'readClassAndObject',
      'readObjectOrNull',
    ].includes(method)
      ? this.decision(node, scope)
      : undefined
    if (decision?.guarded && ['readObject', 'readUnshared', 'load', 'loadAll', 'loadAs', 'fromXML'].includes(method))
      return undefined
    const runtimeType = AstUtil.prettyPrint(fclos?.object?.rtype?.definiteType || fclos?.rtype?.definiteType)
    if (
      ['parse', 'parseObject'].includes(method) &&
      /(?:^|\.)JSON$/.test(decision?.receiverType || runtimeType) &&
      !decision?.unsafeFastjson
    )
      return undefined
    // Local allocation/parameter evidence also handles anonymous streams and inherited resolveClass overrides.
    // Bind methods to the real closure so object-taint sinks still inspect the original receiver.
    let matchedClosure = fclos
    if (
      fclos &&
      decision?.receiverType &&
      ['ObjectInputStream', 'XMLDecoder', 'Yaml', 'XStream', 'Kryo', 'HessianInput', 'Hessian2Input', 'JSON'].some(
        (name) => decision.receiverType === name || decision.receiverType.endsWith(`.${name}`)
      )
    ) {
      matchedClosure = Object.create(fclos)
      matchedClosure.rtype = { definiteType: { type: 'Identifier', name: decision.receiverType }, vagueType: method }
      matchedClosure.property = node.callee.property
      if (typeof fclos.getThisObj === 'function') matchedClosure.getThisObj = fclos.getThisObj.bind(fclos)
    }
    return super.checkByNameAndClassMatch(node, matchedClosure, callInfo, scope, state, info, analyzer)
  }
}

module.exports = JavaDeserGuardChecker
