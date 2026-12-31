const { extractRelativePath } = require('../../../../../util/file-util')
const config = require('../../../../../config')
const { findSourceOfFuncParam } = require('../../common/entrypoint-collector/python-entrypoint-source')
const EntryPoint = require('../../../common/entrypoint/entrypoint')
const Constant = require('../../../../../util/constant')

interface ASTObject {
  body?: any[]
  [key: string]: any
}

interface FilenameAstMap {
  [filename: string]: ASTObject
}

// 类视图基类名：Flask-RESTX Resource、Flask MethodView
const CLASS_VIEW_BASE_NAMES = ['Resource', 'MethodView']
// HTTP 方法名
const HTTP_METHODS = ['get', 'post', 'put', 'delete', 'patch', 'head', 'options']
const FLASK_ROUTE_METHODS = new Set(['route', ...HTTP_METHODS])
const FLASK_LIFECYCLE_HOOK_NAMES = new Set(['before_request', 'before_first_request', 'before_app_request'])

/**
 * 检查装饰器函数是否为 Flask 路由装饰器（@app.route / @app.get 等）
 */
function isFlaskRouteDecorator(decoratorObj: any): boolean {
  if (!decoratorObj || decoratorObj.type !== 'CallExpression' || !decoratorObj.callee) {
    return false
  }
  const { callee } = decoratorObj
  if (callee.type !== 'MemberAccess' || !callee.property?.name) {
    return false
  }
  const methodName = callee.property.name
  if (!FLASK_ROUTE_METHODS.has(methodName)) {
    return false
  }
  if (methodName !== 'patch') {
    return true
  }
  const firstArg = Array.isArray(decoratorObj.arguments) ? decoratorObj.arguments[0] : undefined
  return (
    (firstArg?.type === 'Literal' || firstArg?.type === 'StringLiteral') &&
    typeof firstArg.value === 'string' &&
    firstArg.value.startsWith('/')
  )
}

/**
 * 检查装饰器是否为 Flask 应用级生命周期钩子（@app.before_request 或 @app.before_request()）
 */
function isFlaskLifecycleHookDecorator(decoratorObj: any): boolean {
  if (!decoratorObj) return false
  const target = decoratorObj.type === 'CallExpression' ? decoratorObj.callee : decoratorObj
  if (!target || target.type !== 'MemberAccess') return false
  const propName: string | undefined = target.property?.name
  if (!propName) return false
  return FLASK_LIFECYCLE_HOOK_NAMES.has(propName)
}

function extractSuperClassName(superNode: any): string | undefined {
  if (!superNode || typeof superNode !== 'object') return undefined
  if (superNode.type === 'Identifier' && typeof superNode.name === 'string') {
    return superNode.name
  }
  if (superNode.type === 'MemberAccess' && typeof superNode.property?.name === 'string') {
    return superNode.property.name
  }
  return undefined
}

function collectClassInheritanceFromNode(node: any, inheritanceMap: Map<string, Set<string>>, depth: number): void {
  if (!node || depth > 64) return
  if (Array.isArray(node)) {
    for (const item of node) collectClassInheritanceFromNode(item, inheritanceMap, depth + 1)
    return
  }
  if (typeof node !== 'object') return

  if (node.type === 'ClassDefinition' && node.id?.name && Array.isArray(node.supers)) {
    const className: string = node.id.name
    if (!inheritanceMap.has(className)) {
      inheritanceMap.set(className, new Set())
    }
    const parents = inheritanceMap.get(className)!
    for (const s of node.supers) {
      const parentName = extractSuperClassName(s)
      if (parentName) {
        parents.add(parentName)
      }
    }
  }

  if (Array.isArray(node.body)) {
    collectClassInheritanceFromNode(node.body, inheritanceMap, depth + 1)
  } else if (node.body && typeof node.body === 'object') {
    collectClassInheritanceFromNode(node.body, inheritanceMap, depth + 1)
  }
}

/**
 * 从所有文件的 AST 中收集类继承关系
 */
function buildClassInheritanceMap(filenameAstObj: FilenameAstMap): Map<string, Set<string>> {
  const inheritanceMap = new Map<string, Set<string>>()
  if (!filenameAstObj || typeof filenameAstObj !== 'object') return inheritanceMap
  for (const filename of Object.keys(filenameAstObj)) {
    const body = filenameAstObj[filename]?.body
    if (!body) continue
    collectClassInheritanceFromNode(body, inheritanceMap, 0)
  }
  return inheritanceMap
}

const MAX_INHERITANCE_DEPTH = 10

function isTransitiveClassView(
  className: string,
  inheritanceMap: Map<string, Set<string>>,
  visited?: Set<string>
): boolean {
  if (CLASS_VIEW_BASE_NAMES.includes(className)) return true
  if (!visited) visited = new Set()
  if (visited.has(className) || visited.size >= MAX_INHERITANCE_DEPTH) return false
  visited.add(className)
  const parents = inheritanceMap.get(className)
  if (!parents) return false
  for (const parent of parents) {
    if (isTransitiveClassView(parent, inheritanceMap, visited)) return true
  }
  return false
}

function isClassBasedView(classNode: any, inheritanceMap: Map<string, Set<string>>): boolean {
  const className: string | undefined = classNode.id?.name
  if (!className) return false
  return isTransitiveClassView(className, inheritanceMap)
}

const MAX_AST_TRAVERSAL_DEPTH = 64

interface FlaskLifespanAssignment {
  filename: string
  assignmentNode: any
}

interface FlaskCollectCtx {
  filename: string
  shortFileName: string
  inheritanceMap: Map<string, Set<string>>
  flaskEntryPointArray: (typeof EntryPoint)[]
  flaskEntryPointSourceArray: any[]
  flaskLifespanGlobalAssignments: FlaskLifespanAssignment[]
}

function collectAssignmentsFromBody(body: any, out: any[]): void {
  if (!body) return
  if (Array.isArray(body)) {
    for (const stmt of body) collectAssignmentsFromBody(stmt, out)
    return
  }
  if (typeof body !== 'object') return
  if (body.type === 'AssignmentExpression') {
    out.push(body)
    return
  }
  if (body.type === 'Sequence' && Array.isArray(body.expressions)) {
    for (const expr of body.expressions) collectAssignmentsFromBody(expr, out)
    return
  }
  if (body.type === 'ScopedStatement' && Array.isArray(body.body)) {
    for (const stmt of body.body) collectAssignmentsFromBody(stmt, out)
    return
  }
  if (Array.isArray(body.body)) {
    for (const stmt of body.body) collectAssignmentsFromBody(stmt, out)
  }
}

function tryRegisterLifecycleHook(node: any, ctx: FlaskCollectCtx): void {
  if (!Array.isArray(node._meta?.decorators)) return
  let hooked = false
  for (const decoratorObj of node._meta.decorators) {
    if (isFlaskLifecycleHookDecorator(decoratorObj)) {
      hooked = true
      break
    }
  }
  if (!hooked) return
  const assignments: any[] = []
  collectAssignmentsFromBody(node.body, assignments)
  for (const stmt of assignments) {
    const left = stmt.left
    if (!left) continue
    if (left.type !== 'MemberAccess' && left.type !== 'Identifier') continue
    ctx.flaskLifespanGlobalAssignments.push({
      filename: ctx.filename,
      assignmentNode: stmt,
    })
  }
}

function tryRegisterRouteFunction(node: any, ctx: FlaskCollectCtx): void {
  if (!node.parameters || !Array.isArray(node._meta?.decorators) || !node.id?.name) return
  const funcName: string = node.id.name
  for (const decoratorObj of node._meta.decorators) {
    if (!isFlaskRouteDecorator(decoratorObj)) continue
    const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
    entryPoint.filePath = ctx.shortFileName
    entryPoint.functionName = funcName
    entryPoint.attribute = 'HTTP'
    entryPoint.funcLocStart = node.loc?.start?.line as number | undefined
    entryPoint.funcLocEnd = node.loc?.end?.line as number | undefined
    ctx.flaskEntryPointArray.push(entryPoint)

    if (config.entryPointAndSourceAtSameTime) {
      const paramSourceArray = findSourceOfFuncParam(ctx.filename, funcName, node, null)
      if (paramSourceArray) {
        ctx.flaskEntryPointSourceArray.push(...paramSourceArray)
      }
    }
    return
  }
}

function registerClassViewMethods(classNode: any, ctx: FlaskCollectCtx): void {
  const classBody = Array.isArray(classNode.body)
    ? classNode.body
    : Array.isArray(classNode.body?.body)
      ? classNode.body.body
      : []
  for (const member of classBody) {
    if (member?.type !== 'FunctionDefinition' || !member.id?.name || !member.parameters) {
      continue
    }
    const methodName: string = member.id.name
    if (!HTTP_METHODS.includes(methodName)) continue
    const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
    entryPoint.filePath = ctx.shortFileName
    entryPoint.functionName = methodName
    entryPoint.attribute = 'HTTP'
    entryPoint.funcLocStart = member.loc?.start?.line as number | undefined
    entryPoint.funcLocEnd = member.loc?.end?.line as number | undefined
    ctx.flaskEntryPointArray.push(entryPoint)

    if (config.entryPointAndSourceAtSameTime) {
      const paramSourceArray = findSourceOfFuncParam(ctx.filename, methodName, member, null)
      if (paramSourceArray) {
        ctx.flaskEntryPointSourceArray.push(...paramSourceArray)
      }
    }
  }
}

function collectFlaskFromNode(node: any, ctx: FlaskCollectCtx, depth: number): void {
  if (depth > MAX_AST_TRAVERSAL_DEPTH) return
  if (!node) return
  if (Array.isArray(node)) {
    for (const child of node) collectFlaskFromNode(child, ctx, depth + 1)
    return
  }
  if (typeof node !== 'object') return

  if (node.type === 'FunctionDefinition') {
    tryRegisterRouteFunction(node, ctx)
    tryRegisterLifecycleHook(node, ctx)
    if (Array.isArray(node.body)) {
      collectFlaskFromNode(node.body, ctx, depth + 1)
    } else if (node.body && typeof node.body === 'object') {
      collectFlaskFromNode(node.body, ctx, depth + 1)
    }
    return
  }

  if (node.type === 'ClassDefinition') {
    if (isClassBasedView(node, ctx.inheritanceMap)) {
      registerClassViewMethods(node, ctx)
    }
    if (Array.isArray(node.body)) {
      collectFlaskFromNode(node.body, ctx, depth + 1)
    } else if (node.body && typeof node.body === 'object') {
      collectFlaskFromNode(node.body, ctx, depth + 1)
    }
    return
  }

  if (Array.isArray(node.body)) {
    collectFlaskFromNode(node.body, ctx, depth + 1)
  } else if (node.body && typeof node.body === 'object') {
    collectFlaskFromNode(node.body, ctx, depth + 1)
  }
}

function findFlaskEntryPointAndSource(filenameAstObj: FilenameAstMap, dir: string) {
  const flaskEntryPointArray: (typeof EntryPoint)[] = []
  const flaskEntryPointSourceArray: any[] = []
  const flaskLifespanGlobalAssignments: FlaskLifespanAssignment[] = []
  if (!filenameAstObj || typeof filenameAstObj !== 'object') {
    return { flaskEntryPointArray, flaskEntryPointSourceArray, flaskLifespanGlobalAssignments }
  }
  const inheritanceMap = buildClassInheritanceMap(filenameAstObj)

  for (const filename of Object.keys(filenameAstObj)) {
    const body = filenameAstObj[filename]?.body
    if (!body) {
      continue
    }
    const shortFileName = extractRelativePath(filename, dir) || filename
    const ctx: FlaskCollectCtx = {
      filename,
      shortFileName,
      inheritanceMap,
      flaskEntryPointArray,
      flaskEntryPointSourceArray,
      flaskLifespanGlobalAssignments,
    }
    collectFlaskFromNode(body, ctx, 0)
  }

  return { flaskEntryPointArray, flaskEntryPointSourceArray, flaskLifespanGlobalAssignments }
}

export = {
  findFlaskEntryPointAndSource,
}
