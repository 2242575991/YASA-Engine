const _ = require('lodash')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const constValue = require('../../../util/constant')
const Rules = require('../../common/rules-basic-handler')
const config = require('../../../config')

interface EntryPointConfig {
  [key: string]: any
}

interface MainFunction {
  parent?: any
  ast?: {
    node?: {
      loc?: {
        sourcefile?: string
      }
      id?: {
        name?: string
      }
    }
  }
  filePath?: string
  functionName?: string
  funcReceiverType?: string
}

const entrypoints: EntryPointConfig[] = []
if (Array.isArray(Rules.getRules()) && Rules.getRules().length > 0) {
  for (const rule of Rules.getRules()) {
    if (Array.isArray(rule.entrypoints)) {
      entrypoints.push(...rule.entrypoints)
    }
  }
}

function stripMainDirectoryPrefix(sourcefile: string | undefined, prefix: unknown): string | undefined {
  if (typeof sourcefile !== 'string' || typeof prefix !== 'string' || prefix.length === 0) {
    return sourcefile
  }

  // Normalize only for comparison so the returned suffix keeps its original spelling.
  const normalize = (value: string): string =>
    value.replace(/\\/g, '/').replace(/^[A-Z]:\//, (drive) => drive.toLowerCase())
  const source = normalize(sourcefile)
  const directory = normalize(prefix)
  if (
    source.startsWith(directory) &&
    (directory.endsWith('/') || source.length === directory.length || source[directory.length] === '/')
  ) {
    return sourcefile.substring(prefix.length)
  }
  return sourcefile
}

/**
 * 填充entryPoint信息
 * @param main
 * @param isPreProcess 是否是为了模拟服务上下文而必须执行的操作，并非真实的api
 * @returns {EntryPoint}
 */
function completeEntryPoint(main: MainFunction | null | undefined, isPreProcess = false): typeof EntryPoint {
  const target = main ?? {}
  const entryPoint = new EntryPoint(constValue.ENGIN_START_FUNCALL)
  entryPoint.scopeVal = target.parent
  entryPoint.argValues = []
  entryPoint.entryPointSymVal = target
  entryPoint.filePath =
    target.filePath || stripMainDirectoryPrefix(target.ast?.node?.loc?.sourcefile, config.maindirPrefix)
  entryPoint.functionName = target.functionName || target.ast?.node?.id?.name
  entryPoint.attribute = 'HTTP'
  entryPoint.parent ??= target.parent
  // TODO
  entryPoint.funcReceiverType = target.funcReceiverType
  entryPoint.isPreProcess = isPreProcess
  return entryPoint
}

module.exports = completeEntryPoint
