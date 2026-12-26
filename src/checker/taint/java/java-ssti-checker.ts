import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import {
  asSstiNode,
  isSstiFreemarkerSandboxed,
  isSstiLoaderSandboxed,
  isSstiTemplateNameGuarded,
  sstiArguments,
  sstiConfigurationIdentity,
  sstiName,
} from './java-ssti-guards'

const JavaTaintAbstractChecker = require('./java-taint-abstract-checker')
const JavaDefaultTaintChecker = require('./java-default-taint-checker')
const Config = require('../../../config')
const { getOrBuildCallInfo } = require('../common-kit/call-info-util')
const { matchSinkAtFuncCallWithCalleeType } = require('../common-kit/sink-util')

export type JavaSstiSinkKind = 'inline' | 'name' | 'freemarker-source' | 'loader-source' | 'freemarker-process'

export interface JavaSstiSinkRule {
  fsig: string
  calleeType: string
  args: string[]
  attribute: string
  sstiKind?: JavaSstiSinkKind
  _sinkType?: string
  [key: string]: unknown
}

function sink(calleeType: string, fsig: string, index: number, sstiKind: JavaSstiSinkKind): JavaSstiSinkRule {
  return { calleeType, fsig, args: [String(index)], attribute: 'JavaSSTI:CWE-1336', sstiKind }
}

/** Independent of the example JSON: enabling the pack is sufficient. */
export const JAVA_SSTI_SINKS: readonly JavaSstiSinkRule[] = [
  sink('freemarker.template.Template', 'Template', 1, 'freemarker-source'),
  sink('freemarker.cache.StringTemplateLoader', 'putTemplate', 1, 'loader-source'),
  sink('freemarker.template.Template', 'process', -1, 'freemarker-process'),
  sink('org.apache.velocity.app.Velocity', 'evaluate', 3, 'inline'),
  sink('org.apache.velocity.app.VelocityEngine', 'evaluate', 3, 'inline'),
  sink('org.apache.velocity.app.Velocity', 'mergeTemplate', 0, 'name'),
  sink('org.apache.velocity.app.VelocityEngine', 'mergeTemplate', 0, 'name'),
  sink('org.thymeleaf.TemplateEngine', 'process', 0, 'name'),
  sink('org.thymeleaf.spring5.SpringTemplateEngine', 'process', 0, 'name'),
  sink('org.thymeleaf.spring6.SpringTemplateEngine', 'process', 0, 'name'),
  sink('org.thymeleaf.ITemplateEngine', 'process', 0, 'name'),
  sink('io.pebbletemplates.pebble.PebbleEngine', 'getLiteralTemplate', 0, 'inline'),
  sink('com.mitchellbosecke.pebble.PebbleEngine', 'getLiteralTemplate', 0, 'inline'),
  sink('com.hubspot.jinjava.Jinjava', 'render', 0, 'inline'),
  sink('com.github.mustachejava.MustacheFactory', 'compile', 0, 'inline'),
  sink('com.github.mustachejava.DefaultMustacheFactory', 'compile', 0, 'inline'),
]

export const JAVA_SSTI_SOURCES = [
  'javax.servlet.http.HttpServletRequest',
  'jakarta.servlet.http.HttpServletRequest',
].flatMap((calleeType) =>
  ['getParameter', 'getParameterValues', 'getHeader', 'getQueryString', 'getReader'].map((fsig) => ({
    calleeType,
    fsig,
    kind: 'JAVA_INPUT',
  }))
)

type RuntimeValue = {
  getMisc?: (key: string) => unknown
  setMisc?: (key: string, value: unknown) => void
}

type TemplateOrigin = { value: unknown; configuration?: string; configurationIdentity?: string; scopeId?: number }
type LoaderEntry = { name: string | undefined; origin: TemplateOrigin }
type Provenance = { reader?: unknown; template?: TemplateOrigin; entries?: LoaderEntry[]; loader?: unknown }

type CallHookInfo = {
  fclos?: {
    getThisObj?: () => unknown
    object?: unknown
    [key: string]: unknown
  }
  callInfo?: CallInfo
  ret?: unknown
  [key: string]: unknown
}

type RuleInventory = {
  loadAllSink?: () => unknown[]
  loadAllSource?: () => [unknown[], unknown[]]
}

const PROVENANCE_KEY = 'taint_flow_java_ssti.provenance'

export class JavaSstiChecker extends JavaTaintAbstractChecker {
  private readonly provenance = new WeakMap<object, Provenance>()

  private activeRules: JavaSstiSinkRule[] | undefined

  private readonly restoreInventories = new WeakMap<object, () => void>()

  private readonly scopeIds = new WeakMap<object, number>()

  private nextScopeId = 1

  constructor(resultManager: unknown) {
    super(resultManager, 'taint_flow_java_ssti')
    this.entryPoints = []
    const sources = (this.checkerRuleConfigContent.sources ??= {})
    sources.FuncCallReturnValueTaintSource = [
      ...JAVA_SSTI_SOURCES.map((rule) => ({ ...rule })),
      ...(sources.FuncCallReturnValueTaintSource ?? []),
    ]
  }

  prepareEntryPoints(analyzer: unknown, topScope: unknown): void {
    JavaDefaultTaintChecker.prototype.prepareEntryPoints.call(this, analyzer, topScope)
  }

  triggerAtStartOfAnalyze(analyzer: unknown, scope: unknown, node: unknown, state: unknown, info: unknown): void {
    if (Config.analyzer !== 'JavaAnalyzer') return
    this.exposeRuleInventory(analyzer as RuleInventory)
    super.triggerAtStartOfAnalyze(analyzer, scope, node, state, info)
  }

  private exposeRuleInventory(analyzer: RuleInventory): void {
    if (this.restoreInventories.has(analyzer)) return
    const originalSinks = analyzer.loadAllSink
    const originalSources = analyzer.loadAllSource
    const sinks = this.assembleFunctionCallSinkRule()
    // Pruning reads the analyzer inventory rather than individual checker rules.
    // Extend only this analyzer instance; do not change the shared rule registry.
    if (originalSinks) analyzer.loadAllSink = () => [...originalSinks.call(analyzer), ...sinks]
    if (originalSources)
      analyzer.loadAllSource = () => {
        const [calls, other] = originalSources.call(analyzer)
        return [[...calls, ...this.checkerRuleConfigContent.sources.FuncCallReturnValueTaintSource], other]
      }
    this.restoreInventories.set(analyzer, () => {
      if (originalSinks) analyzer.loadAllSink = originalSinks
      if (originalSources) analyzer.loadAllSource = originalSources
    })
  }

  triggerAtEndOfAnalyze(analyzer: object): void {
    this.restoreInventories.get(analyzer)?.()
    this.restoreInventories.delete(analyzer)
  }

  assembleFunctionCallSinkRule(): JavaSstiSinkRule[] {
    if (this.activeRules) return this.activeRules
    const configured = super.assembleFunctionCallSinkRule() as JavaSstiSinkRule[]
    const rules = new Map<string, JavaSstiSinkRule>()
    for (const rule of [...JAVA_SSTI_SINKS, ...configured]) {
      const key = `${rule.calleeType}:${rule.fsig}:${rule.args?.join(',')}`
      const existing = rules.get(key)
      rules.set(key, { ...existing, ...rule, _sinkType: rule._sinkType ?? 'FuncCallTaintSink' })
    }
    return [...rules.values()]
  }

  private metadata(value: unknown): Provenance {
    if (!value || typeof value !== 'object') return {}
    return this.provenance.get(value) ?? ((value as RuntimeValue).getMisc?.(PROVENANCE_KEY) as Provenance) ?? {}
  }

  private remember(value: unknown, facts: Provenance): void {
    if (!value || typeof value !== 'object') return
    const updated = { ...this.metadata(value), ...facts }
    this.provenance.set(value, updated)
    // Engine value clones preserve misc; aliases must retain source provenance too.
    ;(value as RuntimeValue).setMisc?.(PROVENANCE_KEY, updated)
  }

  private receiver(info: CallHookInfo): unknown {
    return info.callInfo?.callArgs?.receiver ?? info.fclos?.getThisObj?.() ?? info.fclos?.object
  }

  private argument(info: CallHookInfo, index: number): unknown {
    return getOrBuildCallInfo(info)?.callArgs?.args.find((arg: { index: number }) => arg.index === index)?.value
  }

  private source(value: unknown): unknown {
    return this.metadata(value).reader ?? value
  }

  private scopeId(scope: unknown): number | undefined {
    if (!scope || typeof scope !== 'object') return undefined
    let id = this.scopeIds.get(scope)
    if (id === undefined) {
      id = this.nextScopeId++
      this.scopeIds.set(scope, id)
    }
    return id
  }

  private guardRoot(scope: unknown): unknown {
    const current = scope as { ast?: { node?: unknown; fdef?: unknown }; parent?: unknown } | undefined
    const method = current?.ast?.node ?? current?.ast?.fdef ?? current?.ast
    let parent = current?.parent as typeof current
    const seen = new Set<unknown>()
    while (parent && !seen.has(parent)) {
      seen.add(parent)
      const ast = asSstiNode(parent.ast?.node ?? parent.ast)
      if (ast?.type === 'ClassDefinition') {
        // Some entrypoint closures hold a cloned method AST. Include that exact method.
        return { ...ast, body: [...(Array.isArray(ast.body) ? ast.body : []), method] }
      }
      parent = parent.parent as typeof current
    }
    return method
  }

  /** Reuse native finding construction, sanitizer handling and output policy. */
  checkByNameAndClassMatch(
    nodeValue: unknown,
    fclos: unknown,
    callInfo: CallInfo | undefined,
    scope: unknown,
    state: unknown,
    info: CallHookInfo,
    analyzer: unknown
  ): unknown {
    if (Config.analyzer !== 'JavaAnalyzer') return
    const node = asSstiNode(nodeValue)
    if (!node || !fclos) return
    const allRules = this.assembleFunctionCallSinkRule()
    const matched = matchSinkAtFuncCallWithCalleeType(node, fclos, allRules, scope, callInfo) as JavaSstiSinkRule[]
    this.appendCgRules(matched, node, scope, allRules, analyzer)
    if (!matched.length) return
    const root = this.guardRoot(scope)
    const args = sstiArguments(node)
    const receiverNode = asSstiNode(node.callee)?.object
    const origin = this.metadata(this.receiver({ ...info, callInfo })).template
    const rules = matched.filter((rule) => {
      if (rule.sstiKind === 'name') return !isSstiTemplateNameGuarded(root, node, args[0])
      if (rule.sstiKind === 'freemarker-source') return !isSstiFreemarkerSandboxed(root, node, args[2])
      if (rule.sstiKind === 'loader-source') return !isSstiLoaderSandboxed(root, node, receiverNode)
      if (rule.sstiKind === 'freemarker-process') {
        const configuration = { type: 'Identifier', name: origin?.configuration }
        return (
          !!origin &&
          !(
            origin.scopeId === this.scopeId(scope) &&
            origin.scopeId !== undefined &&
            origin.configurationIdentity !== undefined &&
            origin.configurationIdentity === sstiConfigurationIdentity(root, node, configuration) &&
            isSstiFreemarkerSandboxed(root, node, configuration)
          )
        )
      }
      return true
    })
    const normal = rules.filter((rule) => rule.sstiKind !== 'freemarker-process')
    const process = rules
      .filter((rule) => rule.sstiKind === 'freemarker-process')
      .map((rule) => ({ ...rule, args: ['0'] }))
    // Never cache guard decisions by nodehash: the same call can run with different state.
    const previousRules = this.sinkRuleArray
    const previousCache = this.matchSinkRuleResultMap
    try {
      for (const group of [normal, process]) {
        if (!group.length) continue
        const prepared: CallInfo = {
          ...callInfo,
          callArgs: {
            ...callInfo?.callArgs,
            args: (callInfo?.callArgs?.args ?? []).map((arg) => ({
              ...arg,
              value: group === process && arg.index === 0 ? origin?.value : this.source(arg.value),
            })),
          },
        }
        this.activeRules = group
        this.sinkRuleArray = group
        this.matchSinkRuleResultMap = new Map()
        super.checkByNameAndClassMatch(node, fclos, prepared, scope, state, info, analyzer)
      }
      return true
    } finally {
      this.activeRules = undefined
      this.sinkRuleArray = previousRules
      this.matchSinkRuleResultMap = previousCache
    }
  }

  triggerAtFunctionCallBefore(
    analyzer: unknown,
    scope: unknown,
    node: unknown,
    state: unknown,
    info: CallHookInfo
  ): void {
    if (Config.analyzer !== 'JavaAnalyzer') return
    super.triggerAtFunctionCallBefore(analyzer, scope, node, state, info)
  }

  triggerAtNewExprAfter(
    analyzer: unknown,
    scope: unknown,
    nodeValue: unknown,
    state: unknown,
    info: CallHookInfo
  ): void {
    if (Config.analyzer !== 'JavaAnalyzer') return
    const node = asSstiNode(nodeValue)
    const type = sstiName(node?.callee)
    if (['StringReader', 'java.io.StringReader'].includes(type)) {
      this.remember(info.ret, { reader: this.argument(info, 0) })
    }
    // Require the same typed sink matcher used by the engine before recording a template.
    const constructor = JAVA_SSTI_SINKS[0]
    if (
      info.fclos &&
      node &&
      matchSinkAtFuncCallWithCalleeType(node, info.fclos, [constructor], scope, getOrBuildCallInfo(info)).length
    ) {
      this.remember(info.ret, {
        template: {
          value: this.source(this.argument(info, 1)),
          configuration: sstiName(sstiArguments(node)[2]),
          configurationIdentity: sstiConfigurationIdentity(this.guardRoot(scope), node, sstiArguments(node)[2]),
          scopeId: this.scopeId(scope),
        },
      })
    }
    super.triggerAtNewExprAfter(analyzer, scope, nodeValue, state, info)
  }

  triggerAtFunctionCallAfter(
    analyzer: unknown,
    scope: unknown,
    nodeValue: unknown,
    state: unknown,
    info: CallHookInfo
  ): void {
    if (Config.analyzer !== 'JavaAnalyzer') return
    super.triggerAtFunctionCallAfter(analyzer, scope, nodeValue, state, info)
    const node = asSstiNode(nodeValue)
    if (!node || !info.fclos) return
    const method = sstiName(asSstiNode(node.callee)?.property)
    const receiver = this.receiver(info)
    const matches = (calleeType: string, fsig: string): boolean =>
      !!matchSinkAtFuncCallWithCalleeType(node, info.fclos, [{ calleeType, fsig }], scope, info.callInfo).length
    if (method === 'putTemplate' && matches('freemarker.cache.StringTemplateLoader', method)) {
      const nameNode = sstiArguments(node)[0]
      const name = nameNode?.type === 'Literal' ? String(nameNode.value) : undefined
      const entries = (this.metadata(receiver).entries ?? []).filter((entry) => entry.name !== name)
      entries.push({ name, origin: { value: this.source(this.argument(info, 1)) } })
      this.remember(receiver, { entries })
    } else if (method === 'setTemplateLoader' && matches('freemarker.template.Configuration', method)) {
      this.remember(receiver, { loader: this.argument(info, 0) })
    } else if (method === 'getTemplate' && matches('freemarker.template.Configuration', method)) {
      const nameNode = sstiArguments(node)[0]
      const name = nameNode?.type === 'Literal' ? String(nameNode.value) : undefined
      const entries = this.metadata(this.metadata(receiver).loader).entries ?? []
      const selected = entries.filter((entry) => name === undefined || entry.name === undefined || entry.name === name)
      if (selected.length) {
        const value = selected.length === 1 ? selected[0].origin.value : selected.map((entry) => entry.origin.value)
        this.remember(info.ret, {
          template: {
            value,
            configuration: sstiName(asSstiNode(node.callee)?.object),
            configurationIdentity: sstiConfigurationIdentity(
              this.guardRoot(scope),
              node,
              asSstiNode(node.callee)?.object
            ),
            scopeId: this.scopeId(scope),
          },
        })
      }
    }
  }
}

module.exports = JavaSstiChecker
module.exports.JAVA_SSTI_SINKS = JAVA_SSTI_SINKS
module.exports.JAVA_SSTI_SOURCES = JAVA_SSTI_SOURCES
