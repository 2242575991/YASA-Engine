const { extractRelativePath } = require('../../../../../util/file-util')
const EntryPoint = require('../../../common/entrypoint/entrypoint')
const Constant = require('../../../../../util/constant')
const config = require('../../../../../config')
const { findSourceOfFuncParam } = require('../../common/entrypoint-collector/python-entrypoint-source')

const MCP_TOOL_DECORATOR_METHODS = new Set(['tool', 'call_tool'])
const MAX_AST_DEPTH = 64

function isMcpToolDecorator(decoratorObj: any): boolean {
  if (!decoratorObj || typeof decoratorObj !== 'object') return false
  const target = decoratorObj.type === 'CallExpression' ? decoratorObj.callee : decoratorObj
  if (!target || target.type !== 'MemberAccess') return false
  const propName = target.property?.name
  return typeof propName === 'string' && MCP_TOOL_DECORATOR_METHODS.has(propName)
}

function collectMcpNodes(
  node: any,
  filename: string,
  shortFileName: string,
  mcpEntryPointArray: any[],
  mcpEntryPointSourceArray: any[],
  depth: number
): void {
  if (!node || depth > MAX_AST_DEPTH) return
  if (Array.isArray(node)) {
    for (const child of node) {
      collectMcpNodes(child, filename, shortFileName, mcpEntryPointArray, mcpEntryPointSourceArray, depth + 1)
    }
    return
  }
  if (typeof node !== 'object') return

  if (
    node.type === 'FunctionDefinition' &&
    Array.isArray(node.parameters) &&
    Array.isArray(node._meta?.decorators) &&
    typeof node.id?.name === 'string' &&
    node.id.name.length > 0
  ) {
    const funcName = node.id.name
    for (const decoratorObj of node._meta.decorators) {
      if (isMcpToolDecorator(decoratorObj)) {
        const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
        entryPoint.filePath = shortFileName
        entryPoint.functionName = funcName
        entryPoint.attribute = 'MCPTool'
        entryPoint.funcLocStart = node.loc?.start?.line as number | undefined
        entryPoint.funcLocEnd = node.loc?.end?.line as number | undefined
        mcpEntryPointArray.push(entryPoint)

        if (config.entryPointAndSourceAtSameTime) {
          const paramSourceArray = findSourceOfFuncParam(filename, funcName, node, null)
          if (Array.isArray(paramSourceArray) && paramSourceArray.length > 0) {
            mcpEntryPointSourceArray.push(...paramSourceArray)
          }
        }
        break
      }
    }
  }

  if (Array.isArray(node.body)) {
    collectMcpNodes(node.body, filename, shortFileName, mcpEntryPointArray, mcpEntryPointSourceArray, depth + 1)
  } else if (node.body && typeof node.body === 'object') {
    collectMcpNodes(node.body, filename, shortFileName, mcpEntryPointArray, mcpEntryPointSourceArray, depth + 1)
  }
}

/**
 *
 * @param filenameAstObj
 * @param dir
 * @returns {{mcpEntryPointArray: *[], mcpEntryPointSourceArray: *[]}}
 */
function findMcpEntryPointAndSource(filenameAstObj: any, dir: any) {
  const mcpEntryPointArray: any[] = []
  const mcpEntryPointSourceArray: any[] = []
  if (!filenameAstObj || typeof filenameAstObj !== 'object') {
    return { mcpEntryPointArray, mcpEntryPointSourceArray }
  }

  for (const filename of Object.keys(filenameAstObj)) {
    const body = filenameAstObj[filename]?.body
    if (!body) {
      continue
    }
    const shortFileName = extractRelativePath(filename, dir) || filename
    collectMcpNodes(body, filename, shortFileName, mcpEntryPointArray, mcpEntryPointSourceArray, 0)
  }

  return { mcpEntryPointArray, mcpEntryPointSourceArray }
}

export = {
  findMcpEntryPointAndSource,
}
