import { extractRelativePath } from '../../../../../util/file-util'
import * as Constant from '../../../../../util/constant'
import type { EntryPoint } from '../../../common/entrypoint/entrypoint'

// eslint-disable-next-line @typescript-eslint/no-var-requires
const config = require('../../../../../config')
// eslint-disable-next-line @typescript-eslint/no-var-requires
const PythonEntrypointSource = require('../../common/entrypoint-collector/python-entrypoint-source')
// eslint-disable-next-line @typescript-eslint/no-var-requires
const EntryPointClass = require('../../../common/entrypoint/entrypoint')

const { findSourceOfFuncParam } = PythonEntrypointSource

interface ASTObject {
  body?: any[]
  [key: string]: any
}

interface FilenameAstMap {
  [filename: string]: ASTObject
}

interface ValidInstances {
  validFastApiInstances: Set<string>
  validRouterInstances: Set<string>
}

interface LifespanAssignment {
  filename: string
  assignmentNode: any
}

interface EntryPointResult {
  fastApiEntryPointArray: EntryPoint[]
  fastApiEntryPointSourceArray: any[]
  lifespanGlobalAssignments: LifespanAssignment[]
}

const ROUTE_DECORATORS = new Set([
  'get',
  'post',
  'put',
  'delete',
  'patch',
  'options',
  'head',
  'route',
  'api_route',
  'websocket',
])
const MAX_AST_DEPTH = 64

function extractLiteralString(node: any): string | null {
  if (!node) return null
  if ((node.type === 'Literal' || node.type === 'StringLiteral') && typeof node.value === 'string') {
    return node.value
  }
  return null
}

function extractVarNameAndInit(obj: any): { varName?: string; init?: any } | null {
  if (!obj || typeof obj !== 'object') return null
  if (obj.type === 'AssignmentExpression' && obj.operator === '=' && obj.left?.type === 'Identifier') {
    return { varName: obj.left.name, init: obj.right }
  }
  if (obj.type === 'VariableDeclaration' && obj.id?.type === 'Identifier' && obj.init) {
    return { varName: obj.id.name, init: obj.init }
  }
  return null
}

// eslint-disable-next-line complexity, sonarjs/cognitive-complexity
function analyzeImports(body: any[]): Map<string, string> {
  const map = new Map<string, string>()
  if (!Array.isArray(body)) return map

  for (const obj of body) {
    if (!obj || typeof obj !== 'object') continue

    if (obj.type === 'VariableDeclaration' && obj.init?.type === 'ImportExpression') {
      const importExpr = obj.init
      const localName = obj.id?.name
      if (!localName) continue

      const fromValue = extractLiteralString(importExpr.from)
      const importedName = importExpr.imported?.name

      if (fromValue) {
        if ((fromValue === 'fastapi' || fromValue.startsWith('fastapi.')) && importedName) {
          const canonicalName = fromValue === 'fastapi' ? `fastapi.${importedName}` : `${fromValue}.${importedName}`
          map.set(localName, canonicalName)
        }
      } else if (importedName === 'fastapi') {
        map.set(localName, 'fastapi')
      }
    }
  }
  return map
}

function resolveCanonicalName(node: any, importMap: Map<string, string>): string | null {
  if (!node) return null
  if (node.type === 'Identifier') {
    return importMap.get(node.name) || null
  }
  if (node.type === 'MemberAccess') {
    const objectCanonical = resolveCanonicalName(node.object, importMap)
    const propertyName = node.property?.name
    if (objectCanonical && propertyName) {
      return `${objectCanonical}.${propertyName}`
    }
  }
  return null
}

function collectValidInstancesFromNode(
  node: any,
  importMap: Map<string, string>,
  validFastApiInstances: Set<string>,
  validRouterInstances: Set<string>,
  depth: number
): void {
  if (!node || depth > MAX_AST_DEPTH) return
  if (Array.isArray(node)) {
    for (const child of node) {
      collectValidInstancesFromNode(child, importMap, validFastApiInstances, validRouterInstances, depth + 1)
    }
    return
  }
  if (typeof node !== 'object') return

  const varInfo = extractVarNameAndInit(node)
  if (varInfo?.varName && varInfo.init?.type === 'CallExpression') {
    const canonical = resolveCanonicalName(varInfo.init.callee, importMap)
    if (canonical && canonical.startsWith('fastapi')) {
      if (canonical.endsWith('.FastAPI')) {
        validFastApiInstances.add(varInfo.varName)
      } else if (canonical.endsWith('.APIRouter')) {
        validRouterInstances.add(varInfo.varName)
      }
    }
  }

  if (Array.isArray(node.body)) {
    collectValidInstancesFromNode(node.body, importMap, validFastApiInstances, validRouterInstances, depth + 1)
  } else if (node.body && typeof node.body === 'object') {
    collectValidInstancesFromNode(node.body, importMap, validFastApiInstances, validRouterInstances, depth + 1)
  }
}

function collectValidInstances(body: any[], importMap: Map<string, string>): ValidInstances {
  const validFastApiInstances = new Set<string>()
  const validRouterInstances = new Set<string>()
  collectValidInstancesFromNode(body, importMap, validFastApiInstances, validRouterInstances, 0)
  return { validFastApiInstances, validRouterInstances }
}

function extractIdName(id: any): string | undefined {
  if (typeof id === 'string') return id
  if (id?.name) return id.name
  return undefined
}

// eslint-disable-next-line complexity, sonarjs/cognitive-complexity
function extractLifespanAssignments(
  body: any[],
  importMap: Map<string, string>,
  filename: string,
  result: LifespanAssignment[]
): void {
  const lifespanFuncNames = new Set<string>()
  for (const obj of body) {
    const varInfo = extractVarNameAndInit(obj)
    if (!varInfo?.init || varInfo.init.type !== 'CallExpression') continue
    const canonical = resolveCanonicalName(varInfo.init.callee, importMap)
    if (!canonical || !canonical.endsWith('.FastAPI')) continue
    const args = varInfo.init.arguments
    if (!Array.isArray(args)) continue
    for (const arg of args) {
      if (arg?.type === 'VariableDeclaration' && arg.id?.name === 'lifespan' && arg.init?.type === 'Identifier') {
        lifespanFuncNames.add(arg.init.name)
      }
    }
  }
  if (lifespanFuncNames.size === 0) return

  for (const obj of body) {
    if (obj?.type !== 'FunctionDefinition' || !lifespanFuncNames.has(obj.id?.name)) continue
    const fnBody = Array.isArray(obj.body) ? obj.body : obj.body?.body
    if (!Array.isArray(fnBody)) continue

    const globalVarNames = new Set<string>()
    for (const stmt of fnBody) {
      if (stmt?.type === 'Sequence' && Array.isArray(stmt.expressions)) {
        for (const expr of stmt.expressions) {
          if (expr?.type === 'VariableDeclaration') {
            const name = extractIdName(expr.id)
            if (name) globalVarNames.add(name)
          }
        }
      }
      if (stmt?.type === 'VariableDeclaration') {
        const name = extractIdName(stmt.id)
        if (name) globalVarNames.add(name)
      }
    }
    if (globalVarNames.size === 0) continue

    for (const stmt of fnBody) {
      if (
        stmt?.type === 'AssignmentExpression' &&
        stmt.operator === '=' &&
        stmt.left?.type === 'Identifier' &&
        globalVarNames.has(stmt.left.name)
      ) {
        result.push({ filename, assignmentNode: stmt })
      }
    }
  }
}

// eslint-disable-next-line complexity, sonarjs/cognitive-complexity
function processDecorator(
  deco: any,
  funcName: string,
  obj: any,
  relativeFile: string,
  filename: string,
  validInstances: ValidInstances,
  entryPoints: EntryPoint[],
  entryPointSources: any[]
): boolean {
  if (!deco || deco.type !== 'CallExpression') return false
  const { callee } = deco

  if (!callee || callee.type !== 'MemberAccess') return false

  const methodName = callee.property?.name
  if (!methodName || !ROUTE_DECORATORS.has(methodName)) return false

  let routerName = ''
  if (callee.object?.type === 'Identifier') {
    routerName = callee.object.name
  }

  const { validFastApiInstances, validRouterInstances } = validInstances
  const isValidRouter = validFastApiInstances.has(routerName) || validRouterInstances.has(routerName)

  if (!isValidRouter) return false

  const entryPoint = new EntryPointClass(Constant.ENGIN_START_FUNCALL)
  entryPoint.filePath = relativeFile
  entryPoint.functionName = funcName
  entryPoint.attribute = 'HTTP'
  entryPoint.funcLocStart = obj.loc?.start?.line as number | undefined
  entryPoint.funcLocEnd = obj.loc?.end?.line as number | undefined

  entryPoints.push(entryPoint)

  if (config.entryPointAndSourceAtSameTime) {
    const paramSources = findSourceOfFuncParam(filename, funcName, obj, undefined)
    if (paramSources) {
      entryPointSources.push(...paramSources)
    }
  }
  return true
}

function collectFastApiRoutesFromNode(
  node: any,
  relativeFile: string,
  filename: string,
  validInstances: ValidInstances,
  entryPoints: EntryPoint[],
  entryPointSources: any[],
  depth: number
): void {
  if (!node || depth > MAX_AST_DEPTH) return
  if (Array.isArray(node)) {
    for (const child of node) {
      collectFastApiRoutesFromNode(
        child,
        relativeFile,
        filename,
        validInstances,
        entryPoints,
        entryPointSources,
        depth + 1
      )
    }
    return
  }
  if (typeof node !== 'object') return

  if (node.type === 'FunctionDefinition' && Array.isArray(node._meta?.decorators) && node.id?.name) {
    const funcName = node.id.name
    for (const deco of node._meta.decorators) {
      if (
        processDecorator(deco, funcName, node, relativeFile, filename, validInstances, entryPoints, entryPointSources)
      ) {
        break
      }
    }
  }

  if (Array.isArray(node.body)) {
    collectFastApiRoutesFromNode(
      node.body,
      relativeFile,
      filename,
      validInstances,
      entryPoints,
      entryPointSources,
      depth + 1
    )
  } else if (node.body && typeof node.body === 'object') {
    collectFastApiRoutesFromNode(
      node.body,
      relativeFile,
      filename,
      validInstances,
      entryPoints,
      entryPointSources,
      depth + 1
    )
  }
}

// eslint-disable-next-line complexity, sonarjs/cognitive-complexity
function findFastApiEntryPointAndSource(filenameAstObj: FilenameAstMap, dir: string): EntryPointResult {
  const entryPoints: EntryPoint[] = []
  const entryPointSources: any[] = []
  const lifespanGlobalAssignments: LifespanAssignment[] = []
  if (!filenameAstObj || typeof filenameAstObj !== 'object') {
    return {
      fastApiEntryPointArray: entryPoints,
      fastApiEntryPointSourceArray: entryPointSources,
      lifespanGlobalAssignments,
    }
  }

  for (const filename of Object.keys(filenameAstObj)) {
    const fileObj = filenameAstObj[filename]
    if (!fileObj?.body) continue

    const { body } = fileObj
    const extracted = dir ? extractRelativePath(filename, dir) : null
    const relativeFile = extracted || filename
    if (!relativeFile) continue

    const importMap = analyzeImports(body)

    let hasCoreImport = false
    for (const val of importMap.values()) {
      if (
        val === 'fastapi' ||
        (val.startsWith('fastapi') && (val.endsWith('.FastAPI') || val.endsWith('.APIRouter')))
      ) {
        hasCoreImport = true
        break
      }
    }
    if (!hasCoreImport) continue

    const validInstances = collectValidInstances(body, importMap)
    extractLifespanAssignments(body, importMap, filename, lifespanGlobalAssignments)
    collectFastApiRoutesFromNode(body, relativeFile, filename, validInstances, entryPoints, entryPointSources, 0)
  }

  return {
    fastApiEntryPointArray: entryPoints,
    fastApiEntryPointSourceArray: entryPointSources,
    lifespanGlobalAssignments,
  }
}

export = { findFastApiEntryPointAndSource }
