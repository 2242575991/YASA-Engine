import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import { isSafeJavaSqlCall } from './java-sqli-guards'

const JavaTaintAbstractChecker = require('./java-taint-abstract-checker')
const JavaDefaultTaintChecker = require('./java-default-taint-checker')
const Config = require('../../../config')

export const JAVA_SQLI_GUARD_ID = 'taint_flow_java_sqli_guard'

/** All built-in rules inspect SQL text only; bind arguments and receiver taint are not sinks. */
export function javaSqliGuardDefaults() {
  const families: [string, string[]][] = [
    ['java.sql.Statement', ['executeQuery', 'executeUpdate', 'execute', 'addBatch']],
    ['java.sql.Connection', ['prepareStatement', 'prepareCall']],
    ['org.springframework.jdbc.core.JdbcTemplate', ['query', 'queryForObject', 'queryForList', 'update', 'execute']],
    ['javax.persistence.EntityManager', ['createNativeQuery', 'createQuery']],
    ['jakarta.persistence.EntityManager', ['createNativeQuery', 'createQuery']],
    ['org.hibernate.Session', ['createSQLQuery', 'createNativeQuery', 'createQuery']],
  ]
  return {
    sources: {
      FuncCallReturnValueTaintSource: [
        'javax.servlet.http.HttpServletRequest',
        'jakarta.servlet.http.HttpServletRequest',
      ].flatMap((calleeType) => ['getParameter', 'getHeader', 'getQueryString'].map((fsig) => ({ calleeType, fsig }))),
    },
    sinks: {
      FuncCallTaintSink: families.flatMap(([calleeType, methods]) =>
        methods.map((fsig) => ({ calleeType, fsig, args: ['0'], attribute: 'CWE-89' }))
      ),
    },
  }
}

/** Opt-in Java SQL injection checker with local, sink-specific guard proofs. */
class JavaSqliGuardChecker extends JavaTaintAbstractChecker {
  constructor(resultManager: any) {
    super(resultManager, JAVA_SQLI_GUARD_ID)
    this.entryPoints = []
    this.desc = 'Untrusted input reaches Java SQL text (CWE-89)'
    const defaults = javaSqliGuardDefaults()
    // Preserve explicit rules and append missing fallback rules, without sharing
    // mutable rule objects with another checker instance or the example JSON.
    for (const section of ['sources', 'sinks'] as const) {
      this.checkerRuleConfigContent[section] ||= {}
      for (const [kind, rules] of Object.entries(defaults[section])) {
        const configured = this.checkerRuleConfigContent[section][kind] || []
        const array = Array.isArray(configured) ? configured : [configured]
        const keys = new Set(array.map((rule: any) => `${rule.calleeType}:${rule.fsig}`))
        this.checkerRuleConfigContent[section][kind] = [
          ...array,
          ...rules.filter((rule) => !keys.has(`${rule.calleeType}:${rule.fsig}`)),
        ]
      }
    }
  }

  prepareEntryPoints(analyzer: any, topScope: any) {
    return JavaDefaultTaintChecker.prototype.prepareEntryPoints.call(this, analyzer, topScope)
  }

  normalizeAstSourceFilePath(astPath: string | undefined): string | null {
    if (!astPath || !Config.maindirPrefix) return null
    const source = astPath.replace(/\\/g, '/')
    const prefix = Config.maindirPrefix.replace(/\\/g, '/').replace(/\/$/, '')
    return source.startsWith(`${prefix}/`) ? source.slice(prefix.length) : null
  }

  triggerAtFunctionDefinition(analyzer: any, scope: any, node: any, state: any, info: any) {
    super.triggerAtFunctionDefinition(analyzer, scope, node, state, info)
    const ast = info.fclos?.ast?.node
    const file = ast?.loc?.sourcefile
    const relative = this.normalizeAstSourceFilePath(file)
    if (!relative) return
    // The shared source matcher compares native sourcefile strings. Resolve only
    // this checker's relative rules to that spelling, including on Windows.
    for (const item of [...this.sourceScope.value]) {
      if ((item.sqlScopeFile ?? item.scopeFile) !== relative || ![ast.id?.name, 'all'].includes(item.scopeFunc))
        continue
      const start = item.scopeFunc === 'all' ? 'all' : (ast.parameters?.[0]?.loc?.start?.line ?? ast.loc?.start?.line)
      const end = item.scopeFunc === 'all' ? 'all' : ast.loc?.end?.line
      if (start === undefined || end === undefined) continue
      const filled = { ...item, sqlScopeFile: relative, scopeFile: file, locStart: start, locEnd: end }
      if (
        item.locStart === undefined ||
        item.locEnd === undefined ||
        (item.locStart === start && item.locEnd === end)
      ) {
        Object.assign(item, filled)
      } else if (
        !this.sourceScope.value.some(
          (other: any) =>
            other.path === filled.path &&
            other.scopeFile === file &&
            other.scopeFunc === filled.scopeFunc &&
            other.locStart === start &&
            other.locEnd === end
        )
      ) {
        this.sourceScope.value.push(filled)
      }
    }
  }

  checkByNameAndClassMatch(
    node: any,
    fclos: any,
    callInfo: CallInfo | undefined,
    scope: any,
    state: any,
    info: any,
    analyzer: any
  ) {
    const functionNode = scope?.ast?.fdef ?? scope?.ast?.node
    const sinks = this.checkerRuleConfigContent.sinks
    const method = node.callee?.property?.name ?? node.callee?.name
    const sqlMethod =
      method && sinks?.FuncCallTaintSink?.some((rule: any) => rule.fsig === method || rule.fsig?.endsWith(`.${method}`))
    const sqlOnly =
      !sinks?.ObjectTaintFuncCallSink?.length &&
      sinks?.FuncCallTaintSink?.every((rule: any) => rule.args?.length === 1 && rule.args[0] === '0')
    if (sqlMethod && sqlOnly && isSafeJavaSqlCall(node, functionNode)) return true
    return super.checkByNameAndClassMatch(node, fclos, callInfo, scope, state, info, analyzer)
  }
}

export default JavaSqliGuardChecker
// The checker loader uses CommonJS constructors.
module.exports = JavaSqliGuardChecker
module.exports.javaSqliGuardDefaults = javaSqliGuardDefaults
module.exports.JAVA_SQLI_GUARD_ID = JAVA_SQLI_GUARD_ID
