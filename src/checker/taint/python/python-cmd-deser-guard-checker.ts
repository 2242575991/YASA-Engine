import type { CallInfo, FunctionCallInfo } from '../../../engine/analyzer/common/call-args'
import {
  isProvenSafePythonCmdDeserCall,
  PYTHON_CMD_DESER_SINKS,
  pythonCmdDeserSink,
  pythonDottedName,
  type PythonGuardNode,
} from './python-cmd-deser-guards'

const ScriptTaintChecker = require('./script-taint-checker')
const { introduceFuncArgTaintByRuleConfig } = require('../common-kit/source-util')

/** Opt-in Python command/deserialization analysis using the existing taint/SARIF pipeline. */
class PythonCmdDeserGuardChecker extends ScriptTaintChecker {
  constructor(resultManager: unknown) {
    super(resultManager, 'taint_flow_python_cmd_deser_guard')
    this.desc = 'Untrusted Python command, deserialization, or dynamic code input'
    this.checkerRuleConfigContent.sinks = {
      ...this.checkerRuleConfigContent.sinks,
      FuncCallTaintSink: PYTHON_CMD_DESER_SINKS.map((rule) => ({ ...rule, args: [...rule.args] })),
    }
  }

  triggerAtFunctionCallBefore(
    analyzer: unknown,
    scope: unknown,
    node: PythonGuardNode,
    state: unknown,
    info: FunctionCallInfo
  ): void {
    introduceFuncArgTaintByRuleConfig(
      info.fclos?.object,
      node,
      info.callInfo,
      this.checkerRuleConfigContent.sources?.FuncCallArgTaintSource
    )
    const resolved = this.getObj(info.fclos)
    const rule = pythonCmdDeserSink(typeof resolved === 'string' ? resolved : pythonDottedName(node.callee))
    if (!rule || isProvenSafePythonCmdDeserCall(node, rule.fsig)) return
    const args = info.callInfo?.callArgs?.args || []
    const names =
      rule.attribute === 'CWE-78'
        ? ['args', 'command', 'cmd']
        : rule.fsig === 'yaml.load' || rule.fsig === 'yaml.unsafe_load'
          ? ['stream']
          : rule.fsig.endsWith('.load')
            ? ['file']
            : rule.fsig === 'eval' || rule.fsig === 'exec'
              ? ['source', 'object']
              : ['data', 's']
    const positional = args.filter((arg) => arg.kind === 'positional')
    const command = args.find((arg) => arg.kind === 'keyword' && names.includes(arg.name || '')) || positional[0]
    const positionalExecutable = /^subprocess\.(run|Popen|call|check_call|check_output)$/.test(rule.fsig)
      ? positional[2]
      : undefined
    const selected = args.filter(
      (arg) =>
        arg === command ||
        arg === positionalExecutable ||
        arg.name === 'executable' ||
        ['spread', 'kwspread'].includes(arg.kind)
    )
    if (!selected.length) return
    const callInfo: CallInfo = {
      callArgs: { ...info.callInfo?.callArgs, args: selected.map((arg, index) => ({ ...arg, index })) },
    }
    this.findArgsAndAddNewFinding(node, callInfo, info.fclos, { ...rule, args: ['*'] }, state)
  }
}

module.exports = PythonCmdDeserGuardChecker
