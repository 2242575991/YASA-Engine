import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import {
  builtinJndiLdapRule,
  javaGuardName,
  LDAP_CONTEXT_TYPES,
  LDAP_TEMPLATE_TYPE,
  safeJndiLdapArguments,
  type JavaGuardNode,
  type JndiLdapSinkFamily,
  type JndiLdapSinkRule,
} from './java-jndi-ldap-guards'

const JavaTaintAbstractChecker = require('./java-taint-abstract-checker')
const JavaDefaultTaintChecker = require('./java-default-taint-checker')
const { matchSinkAtFuncCallWithCalleeType } = require('../common-kit/sink-util')
const Rules = require('../../common/rules-basic-handler')
const SourceLine = require('../../../engine/analyzer/common/source-line')

/** Guard proofs are local to this checker and never remove taint from shared values. */
class JavaJndiLdapGuardChecker extends JavaTaintAbstractChecker {
  private runtimeRule: any

  private readonly runtimeRuleArrays: any[][] = []

  constructor(resultManager: unknown) {
    super(resultManager, 'taint_flow_java_jndi_ldap_guard')
    this.entryPoints = []
    this.desc = 'Untrusted Java JNDI lookup or LDAP filter/DN (CWE-74 / CWE-90)'
  }

  loadRuleConfig(checker: any): void {
    super.loadRuleConfig(checker)
    const defaults = builtinJndiLdapRule()
    const config = checker.checkerRuleConfigContent
    config.sources = { ...config.sources }
    config.sinks = { ...config.sinks }
    for (const section of ['sources', 'sinks'] as const) {
      for (const [kind, rules] of Object.entries(defaults[section])) {
        const existing = config[section][kind] ?? []
        const combined = [...rules, ...(Array.isArray(existing) ? existing : [existing])]
        config[section][kind] = [...new Map(combined.map((rule) => [JSON.stringify(rule), rule])).values()]
      }
    }
  }

  prepareEntryPoints(analyzer: unknown, topScope: unknown): void {
    JavaDefaultTaintChecker.prototype.prepareEntryPoints.call(this, analyzer, topScope)
  }

  private installRuntimeRules(): void {
    // Java pruning reads the rule registry rather than individual checker configurations.
    // Register only for this opt-in analysis and remove this exact object on completion.
    this.runtimeRule ??= { ...this.checkerRuleConfigContent, checkerIds: [this.getCheckerId()] }
    const rules = Rules.getRules()
    if (!rules.includes(this.runtimeRule)) {
      rules.push(this.runtimeRule)
      this.runtimeRuleArrays.push(rules)
    }
  }

  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any): void {
    this.installRuntimeRules()
    try {
      super.triggerAtStartOfAnalyze(analyzer, scope, node, state, info)
    } catch (error) {
      this.triggerAtEndOfAnalyze()
      throw error
    }
    // Building the call graph can reload a supplied rule file.
    this.installRuntimeRules()
  }

  triggerAtEndOfAnalyze(): void {
    for (const rules of this.runtimeRuleArrays.splice(0)) {
      const index = rules.indexOf(this.runtimeRule)
      if (index >= 0) rules.splice(index, 1)
    }
    this.runtimeRule = undefined
  }

  checkByNameAndClassMatch(
    node: JavaGuardNode,
    fclos: any,
    callInfo: CallInfo | undefined,
    scope: any,
    state: any,
    info: any,
    analyzer: any
  ): unknown {
    const name = javaGuardName(node.callee?.property)
    if (!callInfo?.callArgs || !['lookup', 'search', 'authenticate'].includes(name) || !fclos) {
      return super.checkByNameAndClassMatch(node, fclos, callInfo, scope, state, info, analyzer)
    }
    const builtinSinks = builtinJndiLdapRule().sinks.FuncCallTaintSink
    const matched: JndiLdapSinkRule[] = matchSinkAtFuncCallWithCalleeType(node, fclos, builtinSinks, scope, callInfo)
    this.appendCgRules(matched, node, scope, builtinSinks, analyzer)
    const families = new Set<JndiLdapSinkFamily>()
    for (const rule of matched) {
      if (rule.fsig === 'lookup') families.add('jndi')
      else if (LDAP_CONTEXT_TYPES.includes(rule.calleeType)) families.add('ldap-context')
      else if (rule.calleeType === LDAP_TEMPLATE_TYPE) families.add('ldap-template')
    }
    // A union receiver must satisfy every applicable sink family's proof.
    let safe: Set<number> | undefined
    for (const family of families) {
      const positions = safeJndiLdapArguments(
        node,
        family,
        scope?.ast?.node,
        SourceLine.getCodeBySourceFile(node.loc?.sourcefile)
      )
      safe = safe ? new Set([...safe].filter((index) => positions.has(index))) : positions
    }
    if (!safe?.size) return super.checkByNameAndClassMatch(node, fclos, callInfo, scope, state, info, analyzer)
    const safePositions = safe
    const filtered: CallInfo = {
      ...callInfo,
      callArgs: {
        ...callInfo.callArgs,
        args: callInfo.callArgs.args.map((arg) => (safePositions.has(arg.index) ? { ...arg, value: undefined } : arg)),
      },
      boundCall: callInfo.boundCall
        ? {
            ...callInfo.boundCall,
            params: callInfo.boundCall.params.map((param) =>
              param.argIndexes.length && param.argIndexes.every((index) => safePositions.has(index))
                ? { ...param, value: undefined }
                : param
            ),
          }
        : undefined,
    }
    return super.checkByNameAndClassMatch(node, fclos, filtered, scope, state, info, analyzer)
  }
}

module.exports = JavaJndiLdapGuardChecker
