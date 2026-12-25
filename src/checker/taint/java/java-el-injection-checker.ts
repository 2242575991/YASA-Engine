import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import { EL_TYPES, ElNode, JavaElGuardProof, javaMethod } from './java-el-guards'

const JavaTaintAbstractChecker = require('./java-taint-abstract-checker')
const JavaDefaultTaintChecker = require('./java-default-taint-checker')
const SourceUtil = require('../common-kit/source-util')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const OutputStrategy = require('../../common/output/taint-output-strategy')
const AstUtil = require('../../../util/ast-util')
const { getOrBuildCallInfo } = require('../common-kit/call-info-util')
const { getEntryPointOwnerKey } = require('../../../engine/analyzer/common/entrypoint/current-entrypoint')
const { getJavaFindingSignature, isJavaCandidateFinding } = require('./java-finding-candidate')
const { getJavaEntrypointFindingCollector } = require('./java-entrypoint-finding-collector')

export const JAVA_EL_CHECKER_ID = 'taint_flow_java_el_injection'
type Family = 'SpEL' | 'OGNL' | 'MVEL' | 'JEXL' | 'EL'
type Phase = 'parse' | 'direct' | 'evaluate'

interface ElRule {
  fsig: string
  calleeType: string
  args?: string[]
  attribute: string
  elFamily: Family
  elPhase: Phase
}

function rules(owner: string, family: Family, phase: Phase, methods: string[], arg?: number): ElRule[] {
  return methods.map((fsig) => ({
    fsig,
    calleeType: owner,
    ...(arg === undefined ? {} : { args: [String(arg)] }),
    attribute: 'JavaELInjection:CWE-917',
    elFamily: family,
    elPhase: phase,
  }))
}

/** The example rule file mirrors these defaults; callers need no external rule file. */
export const JAVA_EL_RULES: ElRule[] = [
  ...rules('org.springframework.expression.ExpressionParser', 'SpEL', 'parse', ['parseExpression'], 0),
  ...rules(
    'org.springframework.expression.spel.standard.SpelExpressionParser',
    'SpEL',
    'parse',
    ['parseExpression'],
    0
  ),
  ...rules('org.springframework.expression.Expression', 'SpEL', 'evaluate', ['getValue', 'setValue']),
  ...rules('org.springframework.expression.spel.standard.SpelExpression', 'SpEL', 'evaluate', ['getValue', 'setValue']),
  ...rules('ognl.Ognl', 'OGNL', 'direct', ['getValue', 'setValue', 'parseExpression'], 0),
  ...rules('org.mvel2.MVEL', 'MVEL', 'direct', ['eval', 'evalToBoolean', 'evalToString'], 0),
  ...rules('org.mvel2.MVEL', 'MVEL', 'parse', ['compileExpression'], 0),
  ...rules('org.mvel2.MVEL', 'MVEL', 'evaluate', ['executeExpression'], 0),
  ...rules('org.apache.commons.jexl3.JexlEngine', 'JEXL', 'parse', ['createExpression', 'createScript'], 0),
  ...rules('org.apache.commons.jexl3.JexlExpression', 'JEXL', 'evaluate', ['evaluate']),
  ...rules('org.apache.commons.jexl3.JexlScript', 'JEXL', 'evaluate', ['execute']),
  ...['jakarta', 'javax'].flatMap((prefix) => [
    ...rules(`${prefix}.el.ExpressionFactory`, 'EL', 'parse', ['createValueExpression'], 1),
    ...rules(`${prefix}.el.ValueExpression`, 'EL', 'evaluate', ['getValue']),
    ...rules(`${prefix}.el.ELProcessor`, 'EL', 'direct', ['eval'], 0),
  ]),
]

const DEFAULT_SOURCES = ['jakarta', 'javax'].flatMap((prefix) =>
  ['getParameter', 'getHeader', 'getQueryString'].map((fsig) => ({
    fsig,
    calleeType: `${prefix}.servlet.http.HttpServletRequest`,
    kind: 'JAVA_INPUT',
  }))
)

interface ValueLike {
  qid?: string
  sid?: string
  rtype?: { definiteType?: unknown }
  _this?: ValueLike
  object?: ValueLike
  getThisObj?: () => ValueLike
  getMisc?: (key: string) => unknown
  setMisc?: (key: string, value: unknown) => void
}

interface Origin {
  family: Family
  donor?: ValueLike
  validated: boolean
  sandboxed: boolean
}

interface HookInfo {
  fclos?: ValueLike
  ret?: ValueLike
  callInfo?: CallInfo
  argvalues?: ValueLike[]
}

const ORIGINS_KEY = 'javaElExpressionOrigins'
const EL_METHODS = new Set(JAVA_EL_RULES.map((rule) => rule.fsig))

class JavaElInjectionChecker extends JavaTaintAbstractChecker {
  private readonly origins = new WeakMap<object, Origin[]>()

  constructor(resultManager: unknown) {
    super(resultManager, JAVA_EL_CHECKER_ID)
    this.entryPoints = []
    this.desc = 'Untrusted Java expression evaluation (CWE-917)'
    // Preserve explicit entrypoints/sources while adding checker-local built-in coverage.
    const config = this.checkerRuleConfigContent
    config.sources = config.sources ?? {}
    const configuredSources = config.sources.FuncCallReturnValueTaintSource ?? []
    config.sources.FuncCallReturnValueTaintSource = [...DEFAULT_SOURCES, ...configuredSources]
    config.sinks = config.sinks ?? {}
    const configured = config.sinks.FuncCallTaintSink ?? []
    const configuredObjects = config.sinks.ObjectTaintFuncCallSink ?? []
    const key = (rule: ElRule): string => `${rule.calleeType}:${rule.fsig}`
    const supplied = new Set([...configured, ...configuredObjects].map(key))
    config.sinks.FuncCallTaintSink = [
      ...JAVA_EL_RULES.filter((rule) => rule.args && !supplied.has(key(rule))).map((rule) => ({
        ...rule,
        args: [...rule.args!],
      })),
      ...configured,
    ]
    config.sinks.ObjectTaintFuncCallSink = [
      ...JAVA_EL_RULES.filter((rule) => !rule.args && !supplied.has(key(rule))).map((rule) => ({ ...rule })),
      ...configuredObjects,
    ]
  }

  prepareEntryPoints(analyzer: unknown, topScope: unknown): void {
    JavaDefaultTaintChecker.prototype.prepareEntryPoints.call(this, analyzer, topScope)
  }

  private receiver(info: HookInfo, callInfo: CallInfo | undefined): ValueLike | undefined {
    return callInfo?.callArgs?.receiver ?? info.fclos?.getThisObj?.() ?? info.fclos?._this ?? info.fclos?.object
  }

  private match(
    node: ElNode,
    scope: unknown,
    info: HookInfo,
    analyzer: any,
    proof: JavaElGuardProof
  ): ElRule | undefined {
    const method = javaMethod(node)
    const owners = new Set<string>()
    const add = (name: unknown): void => {
      if (typeof name !== 'string') return
      for (const owner of EL_TYPES) {
        if (name === owner || name === `${owner}.${method}` || name.startsWith(`${owner}.${method}(`)) owners.add(owner)
      }
    }
    add(proof.owner(node.callee?.object))
    const callInfo = getOrBuildCallInfo(info) as CallInfo | undefined
    const receiver = this.receiver(info, callInfo)
    for (const value of [info.fclos, receiver, info.fclos?.object, info.fclos?._this]) {
      add(value?.qid)
      add(value?.sid)
      if (value?.rtype?.definiteType) add(AstUtil.prettyPrint(value.rtype.definiteType))
    }
    const invocations = analyzer?.findNodeInvocations?.(scope, node)
    if (Array.isArray(invocations)) for (const invocation of invocations) add(invocation.calleeType)
    // Known semantics are mandatory even when a user supplies only ordinary sink fields.
    return JAVA_EL_RULES.find((rule) => rule.fsig === method && owners.has(rule.calleeType))
  }

  private readOrigins(value: ValueLike | undefined): Origin[] | undefined {
    if (!value || typeof value !== 'object') return undefined
    const saved = value.getMisc?.(ORIGINS_KEY) ?? this.origins.get(value)
    return Array.isArray(saved) ? (saved as Origin[]) : undefined
  }

  private writeOrigins(value: ValueLike, origins: Origin[]): void {
    this.origins.set(value, origins)
    value.setMisc?.(ORIGINS_KEY, origins)
  }

  private emit(
    node: ElNode,
    scope: unknown,
    state: any,
    info: HookInfo,
    rule: ElRule,
    donor: ValueLike | undefined
  ): void {
    if (!donor) return
    const matches = SanitizerChecker.findTagAndMatchedSanitizer(
      node,
      info.fclos,
      [donor],
      scope,
      'JAVA_INPUT',
      true,
      []
    )
    for (const match of matches ?? []) {
      const finding = this.buildTaintFinding(
        JAVA_EL_CHECKER_ID,
        this.desc,
        node,
        match.nd,
        info.fclos,
        'JAVA_INPUT',
        `${rule.calleeType}.${rule.fsig}\nSINK Attribute: ${rule.attribute}`,
        match.matchedSanitizerTags,
        state?.callstack ?? [],
        state?.callsites
      )
      if (!finding) continue
      const signature = getJavaFindingSignature(finding)
      const entrypoint = getEntryPointOwnerKey()
      const collector = entrypoint ? getJavaEntrypointFindingCollector(entrypoint) : undefined
      if (isJavaCandidateFinding(finding)) {
        if (collector && signature) collector.registerCandidate(signature, finding)
        continue
      }
      if (collector && signature) collector.registerNormal(signature)
      if (OutputStrategy.isNewFinding(this.resultManager, finding))
        this.resultManager.newFinding(finding, OutputStrategy.outputStrategyId)
    }
  }

  triggerAtFunctionCallBefore(analyzer: unknown, scope: unknown, node: ElNode, state: unknown, info: HookInfo): void {
    const callInfo = getOrBuildCallInfo(info) as CallInfo | undefined
    SourceUtil.introduceFuncArgTaintByRuleConfig(
      info.fclos?.object,
      node,
      callInfo,
      this.checkerRuleConfigContent.sources?.FuncCallArgTaintSource
    )
    if (!EL_METHODS.has(javaMethod(node))) return
    const proof = new JavaElGuardProof(node, scope)
    const rule = this.match(node, scope, info, analyzer, proof)
    if (!rule || rule.elPhase === 'parse') return
    const argIndex = rule.args ? Number(rule.args[0]) : undefined
    const argument =
      argIndex === undefined ? undefined : callInfo?.callArgs?.args.find((arg) => arg.index === argIndex)?.value
    const carrier = argIndex === undefined ? this.receiver(info, callInfo) : argument
    if (rule.elFamily === 'SpEL' && proof.isSimpleContext(node.arguments?.[0])) return
    const origins = this.readOrigins(carrier)
    if (origins) {
      for (const origin of origins) {
        if (origin.family !== rule.elFamily || origin.validated || (rule.elFamily === 'JEXL' && origin.sandboxed))
          continue
        this.emit(node, scope, state, info, rule, origin.donor ?? carrier)
      }
      return
    }
    if (argIndex !== undefined && proof.isValidated(node.arguments?.[argIndex])) return
    this.emit(node, scope, state, info, rule, carrier)
  }

  triggerAtFunctionCallAfter(analyzer: unknown, scope: unknown, node: ElNode, state: unknown, info: HookInfo): void {
    super.triggerAtFunctionCallAfter(analyzer, scope, node, state, info)
    if (!info.ret || !EL_METHODS.has(javaMethod(node))) return
    const proof = new JavaElGuardProof(node, scope)
    const rule = this.match(node, scope, info, analyzer, proof)
    if (!rule || (rule.elPhase !== 'parse' && !(rule.elFamily === 'OGNL' && javaMethod(node) === 'parseExpression')))
      return
    // createValueExpression(Object, Class) binds a literal value; only the 3-argument overload parses text.
    if (rule.elFamily === 'EL' && node.arguments?.length !== 3) {
      if (node.arguments?.length === 2)
        this.writeOrigins(info.ret, [{ family: 'EL', validated: true, sandboxed: false }])
      return
    }
    const index = Number(rule.args?.[0] ?? 0)
    const callInfo = getOrBuildCallInfo(info) as CallInfo | undefined
    const donor = callInfo?.callArgs?.args.find((arg) => arg.index === index)?.value as ValueLike | undefined
    if (!donor) return
    this.writeOrigins(info.ret, [
      {
        family: rule.elFamily,
        donor: donor === info.ret ? undefined : donor,
        validated: proof.isValidated(node.arguments?.[index]),
        sandboxed: rule.elFamily === 'JEXL' && proof.isSandboxedEngine(node.callee?.object),
      },
    ])
  }

  // Constructors are not EL sinks; do not inherit the generic Java sink dispatch.
  triggerAtNewExprAfter(): void {}
}

module.exports = JavaElInjectionChecker
module.exports.JAVA_EL_CHECKER_ID = JAVA_EL_CHECKER_ID
module.exports.JAVA_EL_RULES = JAVA_EL_RULES
