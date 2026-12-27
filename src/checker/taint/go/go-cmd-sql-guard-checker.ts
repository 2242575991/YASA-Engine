import type { CallInfo } from '../../../engine/analyzer/common/call-args'
import {
  goExecutableLiterals,
  goGuardCallName,
  goGuardContextAt,
  isGoGuardedExpression,
  isGoShellExecutable,
  type GoGuardNode,
} from './go-cmd-sql-guards'

const GoDefaultTaintChecker = require('./go-default-taint-checker')
const GoHttpTaintChecker = require('./go-http-taint-checker')
const {
  getGoHttpEntryPointAndSource,
} = require('../../../engine/analyzer/golang/common/entrypoint-collector/go-http-default-entrypoint')
const { matchSinkAtFuncCallWithCalleeType } = require('../common-kit/sink-util')
const IntroduceTaint = require('../common-kit/source-util')
const SanitizerChecker = require('../../sanitizer/sanitizer-checker')
const TaintOutputStrategy = require('../../common/output/taint-output-strategy')
const Config = require('../../../config')

interface SinkRule {
  fsig: string
  calleeType: string
  args: string[]
  attribute: string[]
}

interface CallState {
  callstack?: Array<{ ast?: { node?: GoGuardNode } }>
  callsites?: unknown
}

const COMMANDS = ['exec.Command', 'exec.CommandContext', 'syscall.Exec', 'syscall.ForkExec']
const DB_METHODS = ['Query', 'QueryRow', 'Exec', 'QueryContext', 'QueryRowContext', 'ExecContext']
const TX_METHODS = ['Query', 'QueryRow', 'Exec']

/** Kept in code so direct --checkerIds invocation needs no separate rule configuration. */
const BUILTIN_GO_CMD_SQL_SINKS: SinkRule[] = [
  ...COMMANDS.map((fsig) => ({ fsig, calleeType: '', args: ['*'], attribute: ['GoCommandInjection', 'CWE-78'] })),
  ...[
    ['*sql.DB', DB_METHODS],
    ['*sql.Tx', TX_METHODS],
    ['*gorm.DB', ['Raw', 'Exec', 'Where']],
    ['*DB', DB_METHODS],
    ['*Tx', TX_METHODS],
  ].flatMap(([calleeType, methods]) =>
    (methods as string[]).map((fsig) => ({
      fsig,
      calleeType: calleeType as string,
      args: [fsig.endsWith('Context') ? '1' : '0'],
      attribute: ['GoSqlInjection', 'CWE-89'],
    }))
  ),
]

class GoCmdSqlGuardChecker extends GoDefaultTaintChecker {
  constructor(resultManager: unknown) {
    super(resultManager, 'taint_flow_go_cmd_sql_guard')
    this.desc = 'Go command and SQL injection (CWE-78 / CWE-89)'
    const sinks = this.checkerRuleConfigContent.sinks || {}
    const configured: SinkRule[] = sinks.FuncCallTaintSink || []
    this.checkerRuleConfigContent.sinks = {
      ...sinks,
      FuncCallTaintSink: [
        ...configured,
        ...BUILTIN_GO_CMD_SQL_SINKS.filter(
          (rule) =>
            !configured.some((existing) => existing.fsig === rule.fsig && existing.calleeType === rule.calleeType)
        ).map((rule) => ({ ...rule, args: [...rule.args], attribute: [...rule.attribute] })),
      ],
    }
    if (Config.entryPointMode !== 'ONLY_CUSTOM') {
      const defaults = getGoHttpEntryPointAndSource()
      const sources = this.checkerRuleConfigContent.sources || {}
      for (const key of Object.keys(defaults)) sources[key] = [...(sources[key] || []), ...defaults[key]]
      this.checkerRuleConfigContent.sources = sources
    }
  }

  checkByNameAndClassMatch(
    node: GoGuardNode,
    fclos: unknown,
    callInfo: CallInfo | undefined,
    scope: unknown,
    state?: CallState,
    analyzer?: unknown
  ): boolean {
    if (!callInfo?.callArgs) return false
    const rules: SinkRule[] = this.checkerRuleConfigContent.sinks.FuncCallTaintSink
    const context = goGuardContextAt(node, state?.callstack?.slice(-1)[0]?.ast?.node)
    const canonical = goGuardCallName(node, context).replace(/^os\/exec\./, 'exec.')
    const matched: SinkRule[] = fclos
      ? matchSinkAtFuncCallWithCalleeType(node, fclos, rules, scope, callInfo, analyzer)
      : []
    const rule = matched[0] || rules.find((candidate) => !candidate.calleeType && candidate.fsig === canonical)
    if (!rule) return false
    const attributes: string[] = Array.isArray(rule.attribute)
      ? [...rule.attribute]
      : typeof rule.attribute === 'string'
        ? [rule.attribute]
        : []
    const command =
      COMMANDS.includes(rule.fsig) || attributes.includes('CWE-78') || ['os/exec', 'syscall'].includes(rule.calleeType)
    const cwe = command ? 'CWE-78' : 'CWE-89'
    if (!attributes.includes(cwe)) attributes.push(cwe)
    const method = rule.fsig.split('.').pop()!
    const queryIndex = method.endsWith('Context') ? 1 : 0
    const executableIndex = method === 'CommandContext' ? 1 : 0
    const astArgs = (node.arguments || []) as GoGuardNode[]
    const executable = goExecutableLiterals(astArgs[executableIndex], context)
    const fixedNonShell = !!executable?.length && executable.every((value) => !isGoShellExecutable(value))
    const dangerous = callInfo.callArgs.args.filter((arg) => {
      if (command ? arg.index < executableIndex : arg.index !== queryIndex) return false
      const expression = (arg.node || astArgs[arg.index]) as GoGuardNode | undefined
      // Even guarded arguments remain unsafe when the executable can be a shell.
      return command
        ? !fixedNonShell || !isGoGuardedExpression(expression, context, 'command')
        : !isGoGuardedExpression(expression, context, 'sql')
    })
    if (!dangerous.length) return false

    // Generic sanitizer tags cannot replace these local proofs (e.g. quote removal is insufficient).
    const matches = SanitizerChecker.findTagAndMatchedSanitizer(
      node,
      fclos,
      dangerous.map((arg) => arg.value),
      scope,
      'GO_INPUT',
      true,
      []
    )
    let reported = false
    for (const { nd, matchedSanitizerTags } of matches || []) {
      const finding = this.buildTaintFinding(
        this.getCheckerId(),
        this.desc,
        node,
        nd,
        fclos,
        'GO_INPUT',
        `${rule.fsig}\nSINK Attribute: ${attributes.join(',')}`,
        matchedSanitizerTags,
        state?.callstack,
        state?.callsites
      )
      if (!finding || !TaintOutputStrategy.isNewFinding(this.resultManager, finding)) continue
      this.resultManager.newFinding(finding, TaintOutputStrategy.outputStrategyId)
      reported = true
    }
    return reported
  }

  triggerAtFunctionCallAfter(
    analyzer: unknown,
    scope: unknown,
    node: GoGuardNode,
    state: unknown,
    info: { fclos?: unknown; ret?: unknown }
  ): void {
    if (Config.entryPointMode === 'ONLY_CUSTOM') {
      super.triggerAtFunctionCallAfter(analyzer, scope, node, state, info)
      return
    }
    GoHttpTaintChecker.prototype.triggerAtFunctionCallAfter.call(this, analyzer, scope, node, state, info)
  }

  triggerAtFunctionDefinition(
    analyzer: unknown,
    scope: unknown,
    node: GoGuardNode,
    state: unknown,
    info: unknown
  ): void {
    GoHttpTaintChecker.prototype.triggerAtFunctionDefinition.call(this, analyzer, scope, node, state, info)
  }

  triggerAtMemberAccess(
    analyzer: unknown,
    scope: unknown,
    node: GoGuardNode,
    state: unknown,
    info: { res?: unknown }
  ): void {
    if (scope) super.triggerAtMemberAccess(analyzer, scope, node, state, info)
    if (Config.entryPointMode === 'ONLY_CUSTOM' || !info.res) return
    if (goGuardCallName({ callee: node }, goGuardContextAt(node)) === 'os.Args') {
      IntroduceTaint.markTaintSource(info.res, { path: node, kind: 'GO_INPUT' })
    }
  }
}

module.exports = GoCmdSqlGuardChecker
module.exports.BUILTIN_GO_CMD_SQL_SINKS = BUILTIN_GO_CMD_SQL_SINKS
