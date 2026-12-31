const { extractRelativePath } = require('../../../../../util/file-util')
const EntryPoint = require('../../../common/entrypoint/entrypoint')
const Constant = require('../../../../../util/constant')
const config = require('../../../../../config')
const { findSourceOfFuncParam } = require('../../common/entrypoint-collector/python-entrypoint-source')

function unwrapClassBody(classObj: any): any[] {
  if (!classObj?.body) return []
  if (Array.isArray(classObj.body)) return classObj.body
  if (Array.isArray(classObj.body.body)) return classObj.body.body
  return []
}

function matchesSuperClassName(supers: any, targetName: string): boolean {
  if (!Array.isArray(supers)) return false
  for (const superCls of supers) {
    if (!superCls) continue
    if (superCls.name === targetName || superCls.property?.name === targetName) {
      return true
    }
  }
  return false
}

/**
 *
 * @param filenameAstObj
 * @param dir
 * @returns {{inferenceAiStudioTplEntryPointArray: *[], inferenceAiStudioTplEntryPointSourceArray: *[]}}
 */
function findInferenceAiStudioTplEntryPointAndSource(filenameAstObj: Record<string, any>, dir: string) {
  const inferenceAiStudioTplEntryPointArray: any[] = []
  const inferenceAiStudioTplEntryPointSourceArray: any[] = []
  if (!filenameAstObj || typeof filenameAstObj !== 'object') {
    return { inferenceAiStudioTplEntryPointArray, inferenceAiStudioTplEntryPointSourceArray }
  }

  const paramIndexArray: number[] = [0]

  for (const filename of Object.keys(filenameAstObj)) {
    const body = filenameAstObj[filename]?.body
    if (!Array.isArray(body)) {
      continue
    }
    for (const obj of body) {
      if (!obj || obj.type !== 'ClassDefinition' || !obj.body) {
        continue
      }

      const classMatch = obj.id?.name === 'UserHandler' || matchesSuperClassName(obj.supers, 'MayaBaseHandler')
      if (!classMatch) {
        continue
      }

      const classMembers = unwrapClassBody(obj)
      for (const bodyObj of classMembers) {
        if (bodyObj?.type !== 'FunctionDefinition') {
          continue
        }
        if (bodyObj.id?.name === 'predict_np') {
          const shortFileName = extractRelativePath(filename, dir) || filename
          const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
          entryPoint.filePath = shortFileName
          entryPoint.functionName = 'predict_np'
          entryPoint.attribute = 'inference'
          entryPoint.funcLocStart = bodyObj.loc?.start?.line as number | undefined
          entryPoint.funcLocEnd = bodyObj.loc?.end?.line as number | undefined
          inferenceAiStudioTplEntryPointArray.push(entryPoint)

          if (config.entryPointAndSourceAtSameTime) {
            const paramSourceArray = findSourceOfFuncParam(filename, 'predict_np', bodyObj, paramIndexArray)
            if (Array.isArray(paramSourceArray) && paramSourceArray.length > 0) {
              inferenceAiStudioTplEntryPointSourceArray.push(...paramSourceArray)
            }
          }
        }
      }
    }
  }

  return { inferenceAiStudioTplEntryPointArray, inferenceAiStudioTplEntryPointSourceArray }
}

/**
 *
 * @param filenameAstObj
 * @param dir
 */
function findInferenceTritonEntryPointAndSource(filenameAstObj: Record<string, any>, dir: string) {
  const inferenceTritonEntryPointArray: any[] = []
  const inferenceTritonEntryPointSourceArray: any[] = []
  if (!filenameAstObj || typeof filenameAstObj !== 'object') {
    return { inferenceTritonEntryPointArray, inferenceTritonEntryPointSourceArray }
  }

  const paramIndexArray: number[] = [0]

  for (const filename of Object.keys(filenameAstObj)) {
    const body = filenameAstObj[filename]?.body
    if (!Array.isArray(body)) {
      continue
    }
    for (const obj of body) {
      if (!obj || obj.type !== 'ClassDefinition' || !obj.body) {
        continue
      }

      const classMatch = obj.id?.name === 'TritonPythonModel' || matchesSuperClassName(obj.supers, 'TritonPythonModel')
      if (!classMatch) {
        continue
      }

      const classMembers = unwrapClassBody(obj)
      for (const bodyObj of classMembers) {
        if (bodyObj?.type !== 'FunctionDefinition') {
          continue
        }
        if (bodyObj.id?.name === 'execute') {
          const shortFileName = extractRelativePath(filename, dir) || filename
          const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
          entryPoint.filePath = shortFileName
          entryPoint.functionName = 'execute'
          entryPoint.attribute = 'inference'
          entryPoint.funcLocStart = bodyObj.loc?.start?.line as number | undefined
          entryPoint.funcLocEnd = bodyObj.loc?.end?.line as number | undefined
          inferenceTritonEntryPointArray.push(entryPoint)

          if (config.entryPointAndSourceAtSameTime) {
            const paramSourceArray = findSourceOfFuncParam(filename, 'execute', bodyObj, paramIndexArray)
            if (Array.isArray(paramSourceArray) && paramSourceArray.length > 0) {
              inferenceTritonEntryPointSourceArray.push(...paramSourceArray)
            }
          }
        }
      }
    }
  }

  return { inferenceTritonEntryPointArray, inferenceTritonEntryPointSourceArray }
}

export = {
  findInferenceAiStudioTplEntryPointAndSource,
  findInferenceTritonEntryPointAndSource,
}
