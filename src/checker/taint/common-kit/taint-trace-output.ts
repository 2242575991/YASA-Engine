import type { TaintFinding } from '../../../engine/analyzer/common/common-types'
import type { TraceItem } from '../../../util/finding-util'

const Config = require('../../../config')
const AstUtil = require('../../../util/ast-util')
function normalizeTraceStrategy(strategy: string | undefined): string {
  if (strategy === 'folded') return 'callstack-only'
  return strategy || 'callstack-only'
}

function normalizeTraceFilePath(rawPath: unknown): string {
  if (typeof rawPath !== 'string' || rawPath.length === 0) return ''
  let normalized = rawPath.trim().replace(/\\/g, '/').replace(/\/+/g, '/')
  normalized = normalized.replace(/^file:\/\/\/+/i, '')
  normalized = normalized.replace(/^([A-Z]):\//, (_m, drive: string) => `${drive.toLowerCase()}:/`)
  if (normalized.startsWith('./')) {
    normalized = normalized.slice(2)
  }
  return normalized
}

function isSameTraceFile(fileA: unknown, fileB: unknown): boolean {
  const normA = normalizeTraceFilePath(fileA)
  const normB = normalizeTraceFilePath(fileB)
  if (!normA || !normB) return false
  if (normA === normB) return true
  const aIsAbs = normA.startsWith('/') || /^[a-z]:\//.test(normA)
  const bIsAbs = normB.startsWith('/') || /^[a-z]:\//.test(normB)
  if (aIsAbs !== bIsAbs) {
    const absPath = aIsAbs ? normA : normB
    const relPath = (aIsAbs ? normB : normA).replace(/^\/+/, '')
    if (relPath.length > 0 && absPath.endsWith(`/${relPath}`)) {
      return true
    }
  }
  return false
}

function isTrimmedTraceTag(rawTag: unknown, expectedTrimmed: string): boolean {
  return typeof rawTag === 'string' && rawTag.trim() === expectedTrimmed
}

function toFiniteLineNumber(val: unknown): number | null {
  if (typeof val === 'number' && Number.isFinite(val)) return val
  if (typeof val === 'string' && val.trim() !== '') {
    const parsed = Number(val)
    if (Number.isFinite(parsed)) return parsed
  }
  return null
}

function isLineInScope(line: any, scope: { startLine: number; endLine: number }): boolean {
  const minLine = Math.min(scope.startLine, scope.endLine)
  const maxLine = Math.max(scope.startLine, scope.endLine)
  if (Array.isArray(line)) {
    return line.some((singleLine) => {
      const n = toFiniteLineNumber(singleLine)
      return n !== null && n >= minLine && n <= maxLine
    })
  }
  const n = toFiniteLineNumber(line)
  return n !== null && n >= minLine && n <= maxLine
}

function getTraceLineKey(item: any): string {
  const line = item?.line ?? item?.node?.loc?.start?.line
  return Array.isArray(line) ? line.join(',') : String(line ?? '')
}

function getTraceFileKey(item: any): string {
  return normalizeTraceFilePath(item?.node?.loc?.sourcefile || item?.file || '')
}

function isTerminalStringValueOfVarPass(item: any, sink: any): boolean {
  if (!isTrimmedTraceTag(item?.tag, 'Var Pass:')) return false
  if (item?.affectedNodeName !== 'String' && item?.affectedNodeName !== 'Runtime.getRuntime()') return false
  if (!isSameTraceFile(item?.node?.loc?.sourcefile || item?.file, sink?.node?.loc?.sourcefile || sink?.file)) {
    return false
  }
  if (getTraceLineKey(item) !== getTraceLineKey(sink)) return false
  const nodeText = item?.node?._prettyPrint ?? AstUtil.prettyPrint(item?.node)
  return (
    typeof nodeText === 'string' &&
    nodeText.includes('String.valueOf') &&
    !nodeText.includes('Runtime.getRuntime().exec')
  )
}

function normalizeTerminalStringValueOfTrace(trace: any[] | undefined): any[] | undefined {
  if (!Array.isArray(trace) || trace.length < 3) return trace
  const sinkIdx = trace.length - 1
  const sink = trace[sinkIdx]
  if (!isTrimmedTraceTag(sink?.tag, 'SINK:')) return trace
  const terminalIdx = sinkIdx - 1
  if (!isTerminalStringValueOfVarPass(trace[terminalIdx], sink)) return trace
  return [...trace.slice(0, terminalIdx), sink]
}

function getTerminalStringValueOfNormalizedTrace(finding: TaintFinding): TraceItem[] | undefined {
  return normalizeTerminalStringValueOfTrace(getOutputTrace(finding))
}

function getSarifTrace(finding: TaintFinding): TraceItem[] | undefined {
  return finding.trace
}

function filterOutSyntheticSteps(trace: TraceItem[] | undefined): TraceItem[] | undefined {
  return Array.isArray(trace) ? trace.filter((step) => !step?._synthetic) : trace
}

function getDedupTrace(finding: TaintFinding): TraceItem[] | undefined {
  return filterOutSyntheticSteps(finding.trace)
}

function isTemporaryAffectedNodeName(name: unknown): boolean {
  return typeof name === 'string' && /^__tmp\d+__$/.test(name)
}

function getCanonicalStepKey(item: TraceItem): string {
  const file = getTraceFileKey(item)
  const line = getTraceLineKey(item)
  const tag = typeof item?.tag === 'string' ? item.tag.trim() : ''
  return `${tag}|${file}|${line}`
}

function filterTemporaryAliasSteps(trace: TraceItem[]): TraceItem[] {
  const out: TraceItem[] = []
  for (let i = 0; i < trace.length; i++) {
    const step = trace[i]
    if (isTemporaryAffectedNodeName(step?.affectedNodeName)) {
      const next = trace[i + 1]
      if (
        next &&
        isSameTraceFile(next?.node?.loc?.sourcefile || next?.file, step?.node?.loc?.sourcefile || step?.file) &&
        getTraceLineKey(next) === getTraceLineKey(step) &&
        (typeof next?.tag === 'string' ? next.tag.trim() : '') ===
          (typeof step?.tag === 'string' ? step.tag.trim() : '')
      ) {
        continue
      }
    }
    out.push(step)
  }
  return out
}

function filterRedundantBuiltinCallSteps(trace: TraceItem[]): TraceItem[] {
  const out: TraceItem[] = []
  for (let i = 0; i < trace.length; i++) {
    const step = trace[i]
    if (isTrimmedTraceTag(step?.tag, 'CALL:')) {
      const next = trace[i + 1]
      if (
        isTrimmedTraceTag(next?.tag, 'CALL:') &&
        isSameTraceFile(next?.node?.loc?.sourcefile || next?.file, step?.node?.loc?.sourcefile || step?.file) &&
        getTraceLineKey(next) === getTraceLineKey(step)
      ) {
        continue
      }
    }
    out.push(step)
  }
  return out
}

function deriveDisplayTrace(trace: TraceItem[]): TraceItem[] {
  return filterRedundantBuiltinCallSteps(filterTemporaryAliasSteps(trace))
}

function getOutputTrace(finding: TaintFinding): TraceItem[] | undefined {
  const strategy = normalizeTraceStrategy(Config.taintTraceOutputStrategy)
  const rawTrace = finding.trace
  if (!Array.isArray(rawTrace)) return rawTrace
  if (strategy !== 'callstack-only') return rawTrace
  if (rawTrace.length === 0) return rawTrace
  const displayTrace = deriveDisplayTrace(rawTrace)

  const scopes: Array<{ file: string; startLine: number; endLine: number }> = []

  if (Array.isArray(finding.callstack)) {
    for (const fclos of finding.callstack) {
      const loc = fclos?.ast?.node?.loc || fclos?.ast?.fdef?.loc
      const startLine = toFiniteLineNumber(loc?.start?.line)
      const endLine = toFiniteLineNumber(loc?.end?.line)
      if (loc?.sourcefile && startLine !== null && endLine !== null) {
        scopes.push({
          file: loc.sourcefile,
          startLine,
          endLine,
        })
      }
    }
  }

  const entryLoc = finding.entrypointLoc
  const entryStart = toFiniteLineNumber(entryLoc?.start?.line)
  const entryEnd = toFiniteLineNumber(entryLoc?.end?.line)
  if (entryLoc?.sourcefile && entryStart !== null && entryEnd !== null) {
    scopes.push({
      file: entryLoc.sourcefile,
      startLine: entryStart,
      endLine: entryEnd,
    })
  }

  if (scopes.length === 0) return rawTrace

  const filtered = displayTrace.filter((step: TraceItem) => {
    if (isTrimmedTraceTag(step?.tag, 'SOURCE:') || isTrimmedTraceTag(step?.tag, 'SINK:')) return true
    const stepFile = step?.node?.loc?.sourcefile || step?.file
    const stepLine = step?.node?.loc?.start?.line ?? step?.line
    return scopes.some((scope) => isSameTraceFile(stepFile, scope.file) && isLineInScope(stepLine, scope))
  })

  return filtered.length > 0 ? filtered : displayTrace
}

export {
  getDedupTrace,
  getOutputTrace,
  getSarifTrace,
  getTerminalStringValueOfNormalizedTrace,
  normalizeTerminalStringValueOfTrace,
}
