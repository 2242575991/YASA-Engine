const path = require('path')

interface UastLocation {
  sourcefile?: string
  start?: {
    line?: number
    column?: number
  }
  end?: {
    line?: number
    column?: number
  }
  [key: string]: any
}

const QL_LOCATION_TAIL_REGEX = /^(.*):(-?\d+):(-?\d+):(-?\d+):(-?\d+)$/

function normalizePathForCompare(filePath: string): string {
  return filePath.replace(/\\/g, '/').replace(/^([a-z]):/, (_match: string, drive: string) => `${drive.toUpperCase()}:`)
}

function stripPrefixPath(sourceFile: string | undefined, prefixPath: string = '.'): string | undefined {
  if (typeof sourceFile !== 'string' || !prefixPath || prefixPath === '.') {
    return sourceFile
  }
  const normSource = normalizePathForCompare(sourceFile)
  const normPrefix = normalizePathForCompare(prefixPath).replace(/\/+$/, '')
  if (!normPrefix) {
    return sourceFile
  }
  if (normSource === normPrefix) {
    return ''
  }
  if (normSource.startsWith(`${normPrefix}/`)) {
    // Slice from original sourceFile preserving relative subpath after prefix + separator
    let idx = prefixPath.replace(/[\\/]+$/, '').length
    while (idx < sourceFile.length && (sourceFile[idx] === '/' || sourceFile[idx] === '\\')) {
      idx += 1
    }
    return sourceFile.substring(idx)
  }
  return sourceFile
}

function parseQLLocationString(qlLocationString: string): {
  sourceFile: string
  startLine: number
  startColumn: number
  endLine: number
  endColumn: number
} {
  if (typeof qlLocationString !== 'string') {
    return {
      sourceFile: '',
      startLine: Number.NaN,
      startColumn: Number.NaN,
      endLine: Number.NaN,
      endColumn: Number.NaN,
    }
  }
  const match = QL_LOCATION_TAIL_REGEX.exec(qlLocationString)
  if (match) {
    return {
      sourceFile: match[1],
      startLine: parseInt(match[2], 10),
      startColumn: parseInt(match[3], 10),
      endLine: parseInt(match[4], 10),
      endColumn: parseInt(match[5], 10),
    }
  }
  const qllocs = qlLocationString.split(':')
  return {
    sourceFile: qllocs[0] ?? '',
    startLine: parseInt(qllocs[1], 10),
    startColumn: parseInt(qllocs[2], 10),
    endLine: parseInt(qllocs[3], 10),
    endColumn: parseInt(qllocs[4], 10),
  }
}

/**
 * 将uast的location转换成string格式
 * @param uastLocation
 * @param prefixPath
 */
function convertUastLocationToString(uastLocation: UastLocation | null | undefined, prefixPath: string = '.'): string {
  if (!uastLocation) {
    return ''
  }
  const sourceFile = stripPrefixPath(uastLocation?.sourcefile, prefixPath)
  const startLine = uastLocation?.start?.line
  const startColumn = uastLocation?.start?.column
  const endLine = uastLocation?.end?.line
  let endColumn = uastLocation?.end?.column
  // uast的column会比ql多1
  if (endColumn !== undefined) {
    if (endColumn <= 0) {
      endColumn = 0
    } else {
      endColumn -= 1
    }
  } else {
    endColumn = 0
  }
  return `${sourceFile}:${startLine}:${startColumn}:${endLine}:${endColumn}`
}

/**
 *
 * @param qlLocationStringList
 * @param prefixPath
 */
function convertQLLocationStringListToUastLocation(
  qlLocationStringList: string[],
  prefixPath: string = '.'
): UastLocation[] {
  const result: UastLocation[] = []
  if (!Array.isArray(qlLocationStringList)) {
    return result
  }
  for (const qlLocationString of qlLocationStringList) {
    result.push(convertQLLocationStringToUastLocation(qlLocationString, prefixPath))
  }
  return result
}

/**
 *
 * @param qlLocationString
 * @param prefixPath
 */
function convertQLLocationStringToUastLocation(qlLocationString: string, prefixPath: string = '.'): UastLocation {
  const {
    sourceFile: qlSourceFile,
    startLine: qlStartLine,
    startColumn: qlStartColumn,
    endLine: qlEndLine,
    endColumn: qlEndColumn,
  } = parseQLLocationString(qlLocationString)

  const isAbsoluteSource = path.isAbsolute(qlSourceFile) || /^[A-Za-z]:[\\/]/.test(qlSourceFile)
  return {
    sourcefile:
      !prefixPath || prefixPath === '.' || isAbsoluteSource ? qlSourceFile : path.join(prefixPath, qlSourceFile),
    start: {
      line: qlStartLine,
      column: qlStartColumn,
    },
    end: {
      line: qlEndLine,
      column: qlEndColumn,
    },
  }
}

/**
 *
 * @param uastLocation
 * @param qlLocationList
 * @param prefixPath
 */
function findUastLocationInList(
  uastLocation: UastLocation | null | undefined,
  qlLocationList: string[],
  prefixPath: string = '.'
): string | null {
  if (!uastLocation || !Array.isArray(qlLocationList)) {
    return null
  }
  for (const qlLocation of qlLocationList) {
    if (compareLocation(uastLocation, qlLocation, prefixPath)) {
      return qlLocation
    }
  }
  return null
}

/**
 *
 * @param uastLocation
 * @param qlLocation
 * @param prefixPath
 */
function compareLocation(uastLocation: UastLocation, qlLocation: string, prefixPath: string = '.'): boolean {
  if (!uastLocation || typeof qlLocation !== 'string') {
    return false
  }
  const {
    sourceFile: qlSourceFile,
    startLine: qlStartLine,
    startColumn: qlStartColumn,
    endLine: qlEndLine,
    endColumn: qlEndColumn,
  } = parseQLLocationString(qlLocation)

  const uastSourceFile = stripPrefixPath(uastLocation?.sourcefile, prefixPath)
  const uastStartLine = uastLocation?.start?.line
  const uastStartColumn = uastLocation?.start?.column
  const uastEndLine = uastLocation?.end?.line
  const uastEndColumn = uastLocation?.end?.column

  if (typeof uastSourceFile !== 'string') {
    return false
  }

  // 硬性要求：文件路径及行号必须一致（跨平台统一分隔符与盘符大小写）
  if (
    normalizePathForCompare(qlSourceFile) !== normalizePathForCompare(uastSourceFile) ||
    qlStartLine !== uastStartLine ||
    qlEndLine !== uastEndLine
  ) {
    return false
  }

  if (uastStartColumn !== qlStartColumn) {
    if (uastStartColumn !== undefined && Math.abs(uastStartColumn - qlStartColumn) > 1) {
      return false
    }
  }

  if (uastEndColumn !== qlEndColumn) {
    if (uastEndColumn !== undefined && Math.abs(uastEndColumn - qlEndColumn) > 1) {
      return false
    }
  }

  return true
}

module.exports = {
  convertUastLocationToString,
  findUastLocationInList,
  convertQLLocationStringListToUastLocation,
  convertQLLocationStringToUastLocation,
}
