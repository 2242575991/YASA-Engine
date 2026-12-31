const AstUtil = require('../../../../../util/ast-util')
const Config = require('../../../../../config')

export {}

const defaultSpringAnnotations = [
  'RequestMapping',
  'GetMapping',
  'PostMapping',
  'PutMapping',
  'DeleteMapping',
  'PatchMapping',
  'Path',
  'Tool',
  'McpTool',
]

function matchesSpringAnnotation(modifier: unknown, annotationName: string): boolean {
  const text =
    typeof modifier === 'string'
      ? modifier.trim()
      : modifier && typeof modifier === 'object' && typeof (modifier as any).name === 'string'
        ? (modifier as any).name.trim()
        : ''
  if (!text) return false
  const escaped = annotationName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const re = new RegExp(`(?:^|@(?:[\\w$]+\\.)*)${escaped}(?![A-Za-z0-9_$])`)
  return re.test(text)
}

function stripMainDirPrefix(sourcefile: string, mainDirPrefix: unknown): string {
  if (typeof mainDirPrefix !== 'string' || mainDirPrefix.length === 0) {
    return sourcefile
  }
  const directIdx = sourcefile.indexOf(mainDirPrefix)
  if (directIdx !== -1) {
    return sourcefile.substring(directIdx + mainDirPrefix.length)
  }
  const normSource = sourcefile.replace(/\\/g, '/')
  const normPrefix = mainDirPrefix.replace(/\\/g, '/')
  const normIdx = normSource.indexOf(normPrefix)
  if (normIdx !== -1) {
    return normSource.substring(normIdx + normPrefix.length)
  }
  return sourcefile
}

/**
 *
 * @param packageManager
 */
function getSpringEntryPointAndSource(packageManager: any) {
  const TaintSource: any[] = []

  const entryPoints = []
  const visited = new Set()
  let list = []
  list.push(packageManager)
  while (list.length > 0) {
    const newList = []
    for (const item of list) {
      if (!item || visited.has(item)) continue
      visited.add(item)
      if (item.vtype === 'fclos') {
        if (
          !item.ast?.node ||
          item.ast.node.type !== 'FunctionDefinition' ||
          !item.ast.node._meta ||
          !Array.isArray(item.ast.node._meta.modifiers)
        ) {
          continue
        }
        for (const modifier of item.ast.node._meta.modifiers) {
          let found = false
          for (const springAnnotation of defaultSpringAnnotations) {
            if (matchesSpringAnnotation(modifier, springAnnotation)) {
              found = true
              break
            }
          }
          if (found) {
            entryPoints.push(item)
            break
          }
        }
      } else if (item.vtype === 'class' || item.vtype === 'package') {
        if (item.members?.size > 0) {
          for (const key of item.members.keys()) {
            const member = item.members.get(key)
            if (member) newList.push(member)
          }
        }
      }
    }
    list = newList
  }

  for (const entrypoint of entryPoints) {
    if (entrypoint.vtype === 'fclos' && entrypoint.ast?.node?.loc?.sourcefile) {
      entrypoint.filePath = stripMainDirPrefix(entrypoint.ast.node.loc.sourcefile, Config.maindirPrefix)
      entrypoint.functionName = entrypoint.sid
      entrypoint.attribute = 'HTTP'
    }
    if (
      Config.entryPointAndSourceAtSameTime &&
      Array.isArray(entrypoint.ast?.node?.parameters) &&
      entrypoint.ast?.node?.id?.type === 'Identifier'
    ) {
      for (const param of entrypoint.ast.node.parameters) {
        if (param?.type === 'VariableDeclaration' && param.id?.type === 'Identifier') {
          TaintSource.push({
            introPoint: 4,
            path: param.id.name,
            scopeFunc: entrypoint.ast.node.id.name,
            scopeFile: entrypoint.ast.node.loc?.sourcefile,
            locStart: param.id.loc?.start?.line,
            locEnd: param.id.loc?.end?.line,
            locColumnStart: param.id.loc?.start?.column,
            locColumnEnd: param.id.loc?.end?.column,
          })
        }
      }
    }
  }
  return { selfCollectSpringEntryPoints: entryPoints, selfCollectSpringTaintSource: TaintSource }
}

module.exports = {
  getSpringEntryPointAndSource,
}
