import type { EntryPoint } from '../../../engine/analyzer/common/entrypoint/entrypoint'

const Constant = require('../../../util/constant')

/**
 * 合并entryPoints和analyzerEntryPoints，返回合并后的Map
 * @param entryPoints
 * @param analyzerEntryPoints
 */
function mergeEntryPoints(entryPoints: EntryPoint[], analyzerEntryPoints: EntryPoint[]): Map<string, EntryPoint> {
  const uniqueEntries = new Map<string, EntryPoint>()

  if (Array.isArray(analyzerEntryPoints)) {
    analyzerEntryPoints.forEach((entryPoint: EntryPoint) => {
      if (!entryPoint) return
      const key = getEntryPointUniqueKey(entryPoint)
      uniqueEntries.set(key, entryPoint)
    })
  }

  if (Array.isArray(entryPoints)) {
    entryPoints.forEach((entryPoint: EntryPoint) => {
      if (!entryPoint) return
      const key = getEntryPointUniqueKey(entryPoint)
      uniqueEntries.set(key, entryPoint)
    })
  }

  return uniqueEntries
}

/**
 * 获取entrypoint的唯一键
 * @param entryPoint
 */
function getEntryPointUniqueKey(entryPoint: EntryPoint): string {
  if (!entryPoint || typeof entryPoint !== 'object') {
    return ''
  }
  const symAst = entryPoint?.entryPointSymVal?.ast as { node?: { loc?: any }; fdef?: { loc?: any } } | undefined
  const loc = symAst?.node?.loc ?? symAst?.fdef?.loc
  if (loc && (loc.sourcefile || loc.start?.line !== undefined)) {
    return `${loc?.sourcefile}:${loc?.start?.line}:${loc?.start?.column}:${loc?.end?.line}:${loc?.end?.column}`
  }

  const normalizedFile = typeof entryPoint.filePath === 'string' ? entryPoint.filePath.replace(/\\/g, '/') : ''
  if (entryPoint.type === Constant.ENGIN_START_FUNCALL) {
    return `${normalizedFile}.${entryPoint.functionName ?? ''}`
  }
  return `${entryPoint.type ?? 'entrypoint'}:${normalizedFile}:${entryPoint.functionName ?? ''}:${(entryPoint as any).attribute ?? ''}`
}

module.exports = {
  mergeEntryPoints,
  getEntryPointUniqueKey,
}
