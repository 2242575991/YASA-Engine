const astUtil = require('../../../../../util/ast-util')

interface UastUrlInfo {
  url?: string
  methodName?: string
  controllerAction?: string
  relativePath?: string
  paramList?: Array<{
    paramName: string
    locStart: number
    locEnd: number
    locColumnStart: number
    locColumnEnd: number
  }>
  [key: string]: any
}

type FileManager = Record<string, any>

const httpMethodList = [
  'head',
  'options',
  'get',
  'post',
  'delete',
  'put',
  'patch',
  'del',
  'redirect',
  'rpcAndGet',
  'rpcAndPost',
]
const defaultEggTaintSource = [
  'ctx.query',
  'ctx.queries',
  'ctx.params',
  'ctx.request',
  'this.ctx.query',
  'this.ctx.queries',
  'this.ctx.params',
  'this.ctx.request',
]

function normalizeEggPath(p: unknown): string {
  if (typeof p !== 'string') return ''
  return p.replace(/\\/g, '/').replace(/\/+/g, '/')
}

function extractParamListFromFunction(node: any): Array<{
  paramName: string
  locStart: number
  locEnd: number
  locColumnStart: number
  locColumnEnd: number
}> {
  const paramList: Array<{
    paramName: string
    locStart: number
    locEnd: number
    locColumnStart: number
    locColumnEnd: number
  }> = []
  if (!Array.isArray(node?.parameters)) {
    return paramList
  }
  for (const uastBaseNode of node.parameters) {
    if (uastBaseNode?.type === 'VariableDeclaration' && uastBaseNode.id?.type === 'Identifier') {
      paramList.push({
        paramName: uastBaseNode.id.name,
        locStart: uastBaseNode.loc?.start?.line,
        locEnd: uastBaseNode.loc?.end?.line,
        locColumnStart: uastBaseNode.loc?.start?.column,
        locColumnEnd: uastBaseNode.loc?.end?.column,
      })
    }
  }
  return paramList
}

/**
 *
 * @param fileManager
 * @param analyzer
 */
function getEggHttpEntryPointsAndSources(fileManager: FileManager, analyzer: any) {
  const entryPoints: any[] = []
  const uastUrlInfoList: UastUrlInfo[] = []
  const TaintSource: any[] = []
  if (!fileManager || typeof fileManager !== 'object') {
    return {
      selfCollectEntryPoints: entryPoints,
      selfCollectTaintSource: TaintSource,
      entryPoints,
      TaintSource,
    }
  }

  const routerFiles = calcRouterFileList(fileManager, analyzer)
  if (routerFiles.length === 0) {
    return {
      selfCollectEntryPoints: entryPoints,
      selfCollectTaintSource: TaintSource,
      entryPoints,
      TaintSource,
    }
  }
  for (const routerFile of routerFiles) {
    const normRouter = normalizeEggPath(routerFile)
    if (normRouter.includes('/app/public') || !fileManager[routerFile]?.astNode) {
      continue
    }
    EggRouterVisitor.routerList = []
    astUtil.visit(fileManager[routerFile].astNode, EggRouterVisitor)
    uastUrlInfoList.push(...EggRouterVisitor.routerList)
  }
  if (uastUrlInfoList.length <= 0) {
    return {
      selfCollectEntryPoints: entryPoints,
      selfCollectTaintSource: TaintSource,
      entryPoints,
      TaintSource,
    }
  }

  const allFiles = Object.getOwnPropertyNames(fileManager)
  for (const uastUrlInfo of uastUrlInfoList) {
    for (const filePath of allFiles) {
      const normFile = normalizeEggPath(filePath)
      if (normFile.includes('/app/public') || !fileManager[filePath]?.astNode) {
        continue
      }
      if (isJsFileWithControllerPathCorrespond(normFile, uastUrlInfo.controllerAction || '')) {
        const appIdx = normFile.indexOf('/app/')
        uastUrlInfo.relativePath = appIdx !== -1 ? normFile.slice(appIdx) : normFile
        EggMethodVisitor.uastUrlInfo = uastUrlInfo
        astUtil.visit(fileManager[filePath].astNode, EggMethodVisitor)
      }
    }
  }
  for (const uastUrlInfo of uastUrlInfoList) {
    if (!uastUrlInfo.relativePath || !uastUrlInfo.methodName) {
      continue
    }
    entryPoints.push({
      attribute: 'HTTP',
      filePath: uastUrlInfo.relativePath,
      functionName: uastUrlInfo.methodName,
    })
    if (uastUrlInfo.paramList) {
      for (const param of uastUrlInfo.paramList) {
        TaintSource.push({
          path: param.paramName,
          scopeFunc: uastUrlInfo.methodName,
          scopeFile: uastUrlInfo.relativePath,
          locStart: param.locStart,
          locEnd: param.locEnd,
          locColumnStart: param.locColumnStart,
          locColumnEnd: param.locColumnEnd,
        })
      }
    }
  }

  // 加载默认source
  for (const d of defaultEggTaintSource) {
    TaintSource.push({
      path: d,
      scopeFile: 'all',
      scopeFunc: 'all',
    })
  }

  return {
    selfCollectEntryPoints: entryPoints,
    selfCollectTaintSource: TaintSource,
    entryPoints,
    TaintSource,
  }
}

/**
 *
 * @param fileManager
 * @param analyzer
 */
function calcRouterFileList(fileManager: FileManager, analyzer: any): string[] {
  void analyzer
  const routerFileList: string[] = []
  if (!fileManager || typeof fileManager !== 'object') {
    return routerFileList
  }

  for (const file of Object.getOwnPropertyNames(fileManager)) {
    const astNode = fileManager[file]?.astNode
    if (!astNode) continue
    const codeContent = astUtil.prettyPrintAST(astNode)
    if (typeof codeContent !== 'string') continue
    for (const method of httpMethodList) {
      if (codeContent.includes(`.${method}(`)) {
        routerFileList.push(file)
        break
      }
    }
  }
  return routerFileList
}

/**
 *
 * @param jsFilePath
 * @param controllerPath
 */
function isJsFileWithControllerPathCorrespond(jsFilePath: string, controllerPath: string): boolean {
  if (typeof jsFilePath !== 'string' || typeof controllerPath !== 'string' || !controllerPath.includes('.')) {
    return false
  }
  const normalizedPath = normalizeEggPath(jsFilePath)
    .replace(/\.[^./]+$/, '')
    .toLowerCase()
  const jsFilePathWithoutSuffixList = normalizedPath.split('/').filter(Boolean)
  if (jsFilePathWithoutSuffixList.length === 0) {
    return false
  }
  jsFilePathWithoutSuffixList.reverse()

  const controllerPathList = controllerPath.split('.').filter(Boolean)
  if (controllerPathList.length < 2) {
    return false
  }
  controllerPathList.reverse()

  for (let i = 0; i < jsFilePathWithoutSuffixList.length; i++) {
    if (controllerPathList.length > i + 1) {
      const segment = jsFilePathWithoutSuffixList[i]
      const controller = controllerPathList[i + 1]
      if (getEggCamelResult(segment).toLowerCase() !== controller.toLowerCase()) {
        return false
      }
    } else {
      break
    }
  }
  return true
}

/**
 *
 * @param str
 */
function getEggCamelResult(str: string): string {
  if (typeof str !== 'string' || str.length === 0) return ''
  const words = str.split(/[_-]+/).filter(Boolean)
  if (words.length === 0) return str.toLowerCase()
  let result = words[0].toLowerCase()

  for (let i = 1; i < words.length; i++) {
    const word = words[i]
    const firstLetter = word.charAt(0).toUpperCase()
    const restOfWord = word.slice(1).toLowerCase()
    result += firstLetter + restOfWord
  }

  return result
}

interface EggRouterVisitorType {
  routerList: UastUrlInfo[]
  CallExpression(node: any): void
}

const EggRouterVisitor: EggRouterVisitorType = {
  routerList: [],

  CallExpression(node: any) {
    if (node == null) {
      return false
    }
    if (!(node.callee?.type === 'MemberAccess') || !(node.callee?.property?.type === 'Identifier')) {
      return false
    }
    let controllerAction = ''
    const uastUrlInfo: UastUrlInfo = {}
    const methodName = node.callee.property.name
    if (httpMethodList.includes(methodName)) {
      const argumentList = node.arguments
      if (!Array.isArray(argumentList) || argumentList.length < 2) {
        return false
      }
      const lastArg = argumentList[argumentList.length - 1]
      if (!lastArg || typeof lastArg.type !== 'string') {
        return false
      }
      if (lastArg.type === 'MemberAccess') {
        controllerAction = astUtil.prettyPrintAST(lastArg)
      } else if (lastArg.type.includes('Literal') && typeof lastArg.value === 'string') {
        controllerAction = lastArg.value
      }
      if (controllerAction && typeof controllerAction.includes === 'function' && controllerAction.includes('.')) {
        const parts = controllerAction.split('.')
        uastUrlInfo.methodName = parts[parts.length - 1]
      } else {
        uastUrlInfo.methodName = methodName
      }
      uastUrlInfo.controllerAction = controllerAction
      if (controllerAction) {
        this.routerList.push(uastUrlInfo)
      }
    }
  },
}

interface EggMethodVisitorType {
  uastUrlInfo: UastUrlInfo | null
  FunctionDefinition(node: any): void
}

const EggMethodVisitor: EggMethodVisitorType = {
  uastUrlInfo: null,
  FunctionDefinition(node: any) {
    if (node == null || !this.uastUrlInfo) {
      return false
    }
    let targetMethodName = ''
    if (node.id?.type === 'Identifier') {
      targetMethodName = node.id.name
    }
    if (targetMethodName === '') {
      if (!node.parent || node.parent.type !== 'AssignmentExpression' || !node.parent.left) {
        return false
      }
      const leftText = astUtil.prettyPrintAST(node.parent.left)
      if (!leftText || !leftText.includes(this.uastUrlInfo.methodName || '')) {
        return false
      }
      this.uastUrlInfo.paramList = extractParamListFromFunction(node)
    } else {
      if (targetMethodName !== (this.uastUrlInfo.methodName || '')) {
        return false
      }
      this.uastUrlInfo.paramList = extractParamListFromFunction(node)
    }
  },
}

export = {
  getEggHttpEntryPointsAndSources,
  isJsFileWithControllerPathCorrespond,
  getEggCamelResult,
}
