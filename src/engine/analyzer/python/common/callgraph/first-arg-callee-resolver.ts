/**
 * 通用 first-arg-is-callee callgraph 解析
 */
import type { CallExpression } from '../../../../../types/uast'
import type { CallArg, CallInfo } from '../../../common/call-args'

// eslint-disable-next-line @typescript-eslint/no-var-requires
const config = require('../../../../../config')

interface FirstArgCalleeMatch {
  calleeArgIndex: number
}

const DEFAULT_FIRST_ARG_CALLEE_PATTERNS: Array<{ qualifier: string | null; method: string; argIndex: number }> = [
  { qualifier: 'asyncio', method: 'to_thread', argIndex: 0 },
  { qualifier: 'functools', method: 'partial', argIndex: 0 },
  { qualifier: null, method: 'run_in_executor', argIndex: 1 },
]

interface ResolverConfig {
  patterns: Array<{ qualifier: string | null; method: string; argIndex: number }>
  enabled: boolean
}

function loadResolverConfig(): ResolverConfig {
  const enabled = config.pythonFirstArgCalleeResolverEnabled !== false
  const configured = config.pythonFirstArgCalleePatterns
  if (Array.isArray(configured) && configured.length > 0) {
    const patterns = configured.map((entry: any) => ({
      qualifier: entry.qualifier ?? null,
      method: String(entry.method),
      argIndex: Number(entry.argIndex) || 0,
    }))
    return { patterns, enabled }
  }
  return { patterns: DEFAULT_FIRST_ARG_CALLEE_PATTERNS, enabled }
}

function extractCalleeQualifierMethod(callee: any): { qualifier: string | null; method: string | null } {
  if (!callee) return { qualifier: null, method: null }
  if (callee.type === 'MemberAccess') {
    const objectName = callee.object?.type === 'Identifier' ? callee.object.name : null
    const propertyName = callee.property?.type === 'Identifier' ? callee.property.name : null
    return { qualifier: objectName, method: propertyName }
  }
  if (callee.type === 'Identifier') {
    return { qualifier: null, method: callee.name }
  }
  return { qualifier: null, method: null }
}

function fclosMatchesQualifiedPattern(fclos: any, qualifier: string, method: string): boolean {
  const target = `${qualifier}.${method}`
  for (const field of [fclos?.qid, fclos?.sid]) {
    if (typeof field === 'string' && (field === target || field.endsWith(`.${target}`))) {
      return true
    }
  }
  return false
}

function matchFirstArgCalleePattern(
  callee: any,
  patterns: Array<{ qualifier: string | null; method: string; argIndex: number }>,
  fclos?: any
): FirstArgCalleeMatch | null {
  const { qualifier, method } = extractCalleeQualifierMethod(callee)
  if (!method) return null
  for (const pattern of patterns) {
    if (pattern.method !== method) continue
    if (pattern.qualifier === null) return { calleeArgIndex: pattern.argIndex }
    if (pattern.qualifier === qualifier) return { calleeArgIndex: pattern.argIndex }
    if (qualifier === null && fclosMatchesQualifiedPattern(fclos, pattern.qualifier, pattern.method)) {
      return { calleeArgIndex: pattern.argIndex }
    }
  }
  return null
}

function buildCalleeCallInfo(
  originalCallInfo: CallInfo | undefined,
  argvalues: any[],
  calleeArgIndex: number,
  node: CallExpression
): CallInfo {
  const originalArgs = originalCallInfo?.callArgs?.args || []
  const remainingArgvalues = argvalues.slice(0, calleeArgIndex).concat(argvalues.slice(calleeArgIndex + 1))

  const remainingArgs: CallArg[] =
    originalArgs.length > 0
      ? originalArgs
          .filter((arg: any) => arg && arg.index !== calleeArgIndex)
          .map((arg: any, idx: number) => ({
            ...arg,
            index: idx,
          }))
      : remainingArgvalues.map((val: any, idx: number) => ({
          index: idx,
          value: val,
          kind: 'positional',
        }))

  return {
    callArgs: {
      args: remainingArgs,
      receiver: originalCallInfo?.callArgs?.receiver,
      node,
    },
    callsiteNode: node,
    boundCall: undefined,
  }
}

export function tryExecuteFirstArgCallee(
  analyzer: any,
  scope: any,
  node: CallExpression,
  state: any,
  fclos: any,
  argvalues: any[],
  callInfo: CallInfo
): boolean {
  const { patterns, enabled } = loadResolverConfig()
  if (!enabled || !Array.isArray(argvalues)) return false

  const match = matchFirstArgCalleePattern(node?.callee, patterns, fclos)
  if (!match) return false

  const calleeArg = argvalues[match.calleeArgIndex]
  if (!calleeArg || calleeArg.vtype !== 'fclos') return false

  if (!calleeArg.ast?.fdef && !calleeArg.fdef) return false

  const calleeFclos = calleeArg
  const calleeCallInfo = buildCalleeCallInfo(callInfo, argvalues, match.calleeArgIndex, node)

  try {
    analyzer?.executeCall?.(node, calleeFclos, state, scope, calleeCallInfo)
  } catch {
    // 调用失败不阻塞分析
  }
  return true
}
