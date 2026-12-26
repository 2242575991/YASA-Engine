import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import {
  builtInPhpSqlSinks,
  isSafePhpSqlTemplate,
  matchPhpSqlSink,
  type PhpSqlNode,
  type PhpSqlSinkRule,
} from './php-sqli-guards'

const PhpDefaultTaintChecker = require('./php-default-taint-checker')
const CommonUtil = require('../../../util/common-util')
const AstUtil = require('../../../util/ast-util')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const Config = require('../../../config')
const FullCallGraphFileEntryPoint = require('../../common/full-callgraph-file-entrypoint')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../util/constant')
const { addMatchedSinkCount } = require('../common-kit/sink-util')
const path = require('path')

const CHECKER_ID = 'taint_flow_php_sql_injection_guard'
const TAINT_TAG = 'PHP_INPUT'

class PhpSqliGuardChecker extends PhpDefaultTaintChecker {
  sourceCodeCache?: Map<string, string[]>

  constructor(resultManager: any) {
    super(resultManager)
    // Reload only this opt-in checker's rules; do not inherit default sanitizers.
    this.checkerId = CHECKER_ID
    this.checkerRuleConfigContent = {}
    this.loadRuleConfig(this)
    this.sourceScope = { complete: false, value: [], fillLineValues: [] }
    CommonUtil.initSourceScope(this.sourceScope, this.checkerRuleConfigContent.sources?.TaintSource)
    this.checkerRuleConfigContent.sinks ||= {}
    this.checkerRuleConfigContent.sinks.FuncCallTaintSink ??= builtInPhpSqlSinks()
  }

  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any): void {
    this.sourceCodeCache = analyzer.sourceCodeCache
    super.triggerAtStartOfAnalyze(analyzer, scope, node, state, info)
  }

  prepareEntryPoints(analyzer: any): void {
    super.prepareEntryPoints(analyzer)
    if (Config.entryPointMode === 'ONLY_CUSTOM') return
    if (this.entryPoints.length === 0) {
      FullCallGraphFileEntryPoint.makeFullCallGraph(analyzer)
      this.entryPoints.push(
        ...FullCallGraphFileEntryPoint.getAllEntryPointsUsingCallGraph(analyzer.ainfo?.callgraph, analyzer)
      )
    }
    // The shared file collector currently admits only JS/Python. Add PHP files
    // locally instead of changing the behavior of any existing checker pack.
    for (const [filePath, record] of Object.entries(analyzer.fileManager || {})) {
      const entry = new EntryPoint(Constant.ENGIN_START_FILE_BEGIN)
      const file = analyzer.symbolTable.get((record as { uuid: string }).uuid)
      if (file?.ast?.node?.type !== 'CompileUnit') continue
      const fileScope = file.parent?.ast?.node?.type === 'CompileUnit' ? file.parent : file
      entry.filePath = filePath
      entry.scopeVal = fileScope
      entry.entryPointSymVal = fileScope
      entry.attribute = 'PhpSqlFile'
      this.entryPoints.push(entry)
    }
  }

  prepareRuleConfigEntryPoints(analyzer: any): void {
    const context = analyzer.topScope?.context
    const project = Config.maindirPrefix || Config.maindir
    if (!context || !project) return
    const registered = new Set()
    for (const rule of this.checkerRuleConfigContent.entrypoints || []) {
      const matches = Object.values(context.funcs || {}).filter((value: any) => {
        const node = value.ast?.fdef || value.ast?.node
        const file = node?.loc?.sourcefile
        return (
          value.vtype === 'fclos' &&
          file &&
          node.id?.name === rule.functionName &&
          path.relative(project, file).replace(/\\/g, '/') === String(rule.filePath).replace(/\\/g, '/')
        )
      })
      for (const value of matches as any[]) {
        const definition = value.ast?.fdef || value.ast?.node
        if (registered.has(definition)) continue
        registered.add(definition)
        const entry = new EntryPoint(Constant.ENGIN_START_FUNCALL)
        entry.scopeVal = value.parent
        entry.entryPointSymVal = value
        entry.functionName = rule.functionName
        entry.filePath = rule.filePath
        entry.attribute = rule.attribute || 'PhpSqlCustom'
        this.entryPoints.push(entry)
      }
    }
  }

  checkByNameAndClassMatch(
    node: PhpSqlNode,
    fclos: any,
    callInfo: CallInfo | undefined,
    scope: any,
    state?: any
  ): boolean | undefined {
    if (!callInfo?.callArgs) return
    const rules: PhpSqlSinkRule[] = this.checkerRuleConfigContent.sinks.FuncCallTaintSink
    const types: string[] = []
    const visited = new Set()
    const collectTypes = (value: any): void => {
      if (!value || visited.has(value)) return
      visited.add(value)
      if (value.vtype === 'union' && Array.isArray(value.value)) {
        value.value.forEach(collectTypes)
      }
      for (const rtype of [value.object?.rtype, value.rtype]) {
        for (const type of [rtype?.definiteType, rtype?.vagueType]) {
          if (type) types.push(typeof type === 'string' ? type : AstUtil.prettyPrint(type))
        }
      }
    }
    collectTypes(fclos)
    collectTypes({ rtype: callInfo.callArgs.receiver?.rtype })
    const rule = matchPhpSqlSink(node, rules, types, this.sourceCodeCache?.get(node.loc?.sourcefile))
    if (!rule) return
    addMatchedSinkCount(1)

    for (const position of rule.args) {
      const index = Number(position)
      if (!Number.isInteger(index) || index < 0) continue
      const arg = callInfo.callArgs.args.find((item) => item.index === index && item.kind === 'positional')
      const sql = node.arguments?.[index]
      if (!arg || !sql || isSafePhpSqlTemplate(sql, node)) continue
      // Binding calls are never sinks. Escaping functions are not sanitizers here.
      const tainted = SanitizerChecker.findTagAndMatchedSanitizer(node, fclos, [arg.value], scope, TAINT_TAG, true, [])
      for (const { nd } of tainted || []) {
        const finding = this.buildTaintFinding(
          CHECKER_ID,
          this.desc || 'PHP SQL injection in a dynamic SQL template (CWE-89)',
          node,
          nd,
          fclos,
          TAINT_TAG,
          `${rule.calleeType ? `${rule.calleeType}::` : ''}${rule.fsig}\nSINK Attribute: CWE-89`,
          [],
          // File interpretation has no frame; supply its actual module scope.
          state?.callstack?.length
            ? state.callstack
            : scope?.vtype === 'scope' && scope.ast?.node?.type === 'CompileUnit'
              ? [scope]
              : state?.callstack,
          state?.callsites
        )
        if (finding && TaintOutputStrategy.isNewFinding(this.resultManager, finding)) {
          this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
        }
      }
    }
    return true
  }
}

module.exports = PhpSqliGuardChecker
