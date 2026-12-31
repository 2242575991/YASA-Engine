// eslint-disable-next-line @typescript-eslint/no-var-requires

const _ = require('lodash')
const { AstUtil: AstUtilConverter } = require('../checker-kit')
const logger = require('../../../util/logger')(__filename)

const LOCATION_TAIL_REGEX = /^(.*):(-?\d+):(-?\d+):(-?\d+):(-?\d+)$/

function normalizePathForMatch(p: string): string {
  return p.replace(/\\/g, '/').replace(/^([a-z]):/, (_m: string, drive: string) => `${drive.toUpperCase()}:`)
}

function pathEndsWith(fullPath: string, suffixPath: string): boolean {
  if (typeof fullPath !== 'string' || typeof suffixPath !== 'string' || suffixPath.length === 0) {
    return false
  }
  const normFull = normalizePathForMatch(fullPath)
  const normSuffix = normalizePathForMatch(suffixPath)
  if (normFull === normSuffix) {
    return true
  }
  if (normSuffix.startsWith('/')) {
    return normFull.endsWith(normSuffix)
  }
  return normFull.endsWith(`/${normSuffix}`) || normFull.endsWith(normSuffix)
}

function extractLocationFile(location: string): string {
  if (typeof location !== 'string') return ''
  const match = LOCATION_TAIL_REGEX.exec(location)
  if (match) return match[1]
  return location.split(':')[0] ?? ''
}

/**
 *
 */
class Position {
  line: number

  column: number

  /**
   *
   * @param line
   * @param column
   */
  constructor(line: number, column: number) {
    this.line = line
    this.column = column
  }
}

/**
 *
 */
class SourceLocation {
  filename: string

  start: Position

  end: Position

  /**
   *
   * @param filename
   * @param startLine
   * @param startColumn
   * @param endLine
   * @param endColumn
   */
  constructor(filename: string, startLine: number, startColumn: number, endLine: number, endColumn: number) {
    this.filename = filename
    this.start = new Position(startLine, startColumn)
    this.end = new Position(endLine, endColumn)
  }
}

/**
 *
 * @param pos1
 * @param pos2
 * @param ref
 */
function comparePositions(pos1: SourceLocation, pos2: SourceLocation, ref: SourceLocation): number {
  const p1StartCol = pos1?.start?.column ?? 0
  const p1EndCol = pos1?.end?.column ?? 0
  const p2StartCol = pos2?.start?.column ?? 0
  const p2EndCol = pos2?.end?.column ?? 0
  const refStartCol = ref?.start?.column ?? 0
  const refEndCol = ref?.end?.column ?? 0
  const pos1Dist =
    Math.abs((pos1?.start?.line ?? 0) - (ref?.start?.line ?? 0)) +
    Math.abs((pos1?.end?.line ?? 0) - (ref?.end?.line ?? 0)) +
    Math.abs(p1StartCol - refStartCol) +
    Math.abs(p1EndCol - refEndCol)
  const pos2Dist =
    Math.abs((pos2?.start?.line ?? 0) - (ref?.start?.line ?? 0)) +
    Math.abs((pos2?.end?.line ?? 0) - (ref?.end?.line ?? 0)) +
    Math.abs(p2StartCol - refStartCol) +
    Math.abs(p2EndCol - refEndCol)
  if (pos1Dist < pos2Dist) {
    return -1
  }
  if (pos1Dist > pos2Dist) {
    return 1
  }
  return 0
}

/**
 *
 * @param node
 * @param path
 * @param visited
 */
function buildPath(node: any, path: any[] = [], visited: Set<any> = new Set()): any[] {
  if (!node || typeof node !== 'object' || visited.has(node)) {
    return path
  }
  visited.add(node)
  if (node.parent && !visited.has(node.parent)) {
    return buildPath(node.parent, [node].concat(path), visited)
  }
  return path
}

// 递归遍历AST，找出在目标行范围内的所有节点
/**
 *
 * @param node
 * @param targetStartLine
 * @param targetEndLine
 * @param collectedNodes
 * @param level
 * @param parent
 * @param visited
 */
function traverseAndCollectNodes(
  node: any,
  targetStartLine: number,
  targetEndLine: number,
  collectedNodes: any[],
  level: number = 0,
  parent: any = null,
  visited: Set<any> = new Set()
): void {
  void parent
  if (!node || typeof node !== 'object' || visited.has(node)) return
  visited.add(node)
  const currentNodePath = buildPath(node)
  if (
    node.loc &&
    typeof node.loc.start?.line === 'number' &&
    typeof node.loc.end?.line === 'number' &&
    node.loc.start.line <= targetEndLine &&
    node.loc.end.line >= targetStartLine
  ) {
    collectedNodes.push({ node, level, path: currentNodePath })
  }
  for (const key in node) {
    if (
      [
        'parent',
        'rrefs',
        'trace',
        'updates',
        'type',
        'ast',
        'loc',
        '_tags',
        'uninit',
        'callnode',
        'names',
        '_this',
        'varType',
        '_meta',
      ].indexOf(key) !== -1
    )
      continue
    if (Object.prototype.hasOwnProperty.call(node, key)) {
      const child = node[key]
      if (Array.isArray(child)) {
        child.forEach((c: any) =>
          traverseAndCollectNodes(c, targetStartLine, targetEndLine, collectedNodes, level + 1, node, visited)
        )
      } else if (child && typeof child === 'object') {
        traverseAndCollectNodes(child, targetStartLine, targetEndLine, collectedNodes, level + 1, node, visited)
      }
    }
  }
}

/**
 *
 * @param childPath
 * @param potentialParentPath
 */
function isDirectParent(childPath: any[], potentialParentPath: any[]): boolean {
  return (
    childPath.length + 1 === potentialParentPath.length &&
    potentialParentPath.slice(0, -1).every((val: any, index: number) => val === childPath[index])
  )
}

// 寻找AST中距离给定位置最近的节点
/**
 *
 * @param ast
 * @param loc
 * @param flag
 */
function findClosestNode(ast: any, loc: any, flag: string): any {
  if (!ast || !loc) {
    return null
  }
  const targetStartLine = loc.start?.line
  const targetEndLine = loc.end?.line
  if (typeof targetStartLine !== 'number' || typeof targetEndLine !== 'number') {
    return null
  }
  let closestNode: any = null
  const collectedNodes: any[] = []
  traverseAndCollectNodes(ast, targetStartLine, targetEndLine, collectedNodes)
  collectedNodes.forEach(({ node, path }) => {
    if (
      !closestNode ||
      comparePositions(node.loc, closestNode.loc, loc) < 0 ||
      (comparePositions(node.loc, closestNode.loc, loc) === 0 &&
        !collectedNodes.some(
          ({ node: otherNode, path: otherPath }) =>
            otherNode !== node &&
            otherNode.loc.start?.line <= targetEndLine &&
            otherNode.loc.end?.line >= targetStartLine &&
            isDirectParent(otherPath, path)
        ))
    ) {
      closestNode = node
    }
  })
  if (!closestNode) {
    return null
  }
  closestNode._meta = closestNode._meta || {}
  if (flag === 'source') {
    closestNode._meta.isSource = true
    closestNode._meta.sourcePos = `${loc.filename}:${loc.start?.line}:${loc.start?.column}:${loc.end?.line}:${loc.end?.column}`
  } else if (flag === 'sink') {
    closestNode._meta.isSink = true
    closestNode._meta.sinkPos = `${loc.filename}:${loc.start?.line}:${loc.start?.column}:${loc.end?.line}:${loc.end?.column}`
  }
  return closestNode
}

// location = filename:startLine:startcolomn:endline:endcolumn
/**
 *
 * @param ast
 * @param location
 * @param flag
 */
function convertToUAST(ast: any, location: string, flag: string): any {
  const sourceLoc = convertToSourceLocation(location)
  if (!sourceLoc) {
    return null
  }
  return findClosestNode(ast, sourceLoc, flag)
}

/**
 *
 * @param location
 */
function convertToSourceLocation(location: string): SourceLocation | null {
  if (typeof location !== 'string') {
    return null
  }
  const match = LOCATION_TAIL_REGEX.exec(location)
  if (!match) {
    return null
  }
  return new SourceLocation(
    match[1],
    parseInt(match[2], 10),
    parseInt(match[3], 10),
    parseInt(match[4], 10),
    parseInt(match[5], 10)
  )
}

/**
 *
 * @param options
 * @param ast
 * @param filename
 */
function introduceFlowConfig(options: any, ast: any, filename: string): void {
  if (!options?.FlowConfig || typeof filename !== 'string') {
    return
  }

  // 考虑绝对路径和相对路径,采用跨平台分隔符归一化的endswith判断
  if (Array.isArray(options.FlowConfig.source) && Array.isArray(options.FlowConfig.sink)) {
    for (const sourceLoc of options.FlowConfig.source) {
      const sourcefile = extractLocationFile(sourceLoc)
      if (pathEndsWith(filename, sourcefile)) {
        convertToUAST(ast, sourceLoc, 'source')
      }
    }

    for (const sinkLoc of options.FlowConfig.sink) {
      const sinkfile = extractLocationFile(sinkLoc)
      if (pathEndsWith(filename, sinkfile)) {
        convertToUAST(ast, sinkLoc, 'sink')
      }
    }
  }
}

function getSourceFileList(sourcefiles: unknown): string[] {
  if (Array.isArray(sourcefiles)) {
    return sourcefiles.filter((item): item is string => typeof item === 'string' && item.length > 0)
  }
  if (sourcefiles && typeof sourcefiles === 'object') {
    return Object.keys(sourcefiles as Record<string, unknown>).filter((k) => k.length > 0)
  }
  return []
}

// filemanager = {filename : scope(filescope).uuid }
// 从source的文件出发
/**
 *
 * @param options
 * @param fileManager
 * @param analyzer
 */
function calcEntryPointAndRun(options: any, fileManager: any, analyzer: any): void {
  if (!options?.FlowConfig || !fileManager || typeof fileManager !== 'object' || !analyzer) {
    return
  }

  const sourceFiles = getSourceFileList(options.FlowConfig.sourcefiles)
  if (sourceFiles.length === 0) {
    return
  }

  for (const filename of Object.keys(fileManager)) {
    for (const sourcefile of sourceFiles) {
      if (pathEndsWith(filename, sourcefile)) {
        const fileEntry = fileManager[filename]
        const fileUuid = typeof fileEntry === 'string' ? fileEntry : fileEntry?.uuid
        const filescope = fileUuid ? analyzer.symbolTable?.get?.(fileUuid) : undefined
        if (!filescope) continue
        let entryPoints = AstUtilConverter.satisfy(
          filescope,
          (n: any) => n?.vtype === 'fclos' && Boolean(n?.ast?.node || n?.ast?.fdef),
          null,
          null,
          true
        )
        if (_.isEmpty(entryPoints)) {
          logger.info('entryPoint is not found')
          continue
        }
        if (Array.isArray(entryPoints)) {
          entryPoints = _.uniqBy(entryPoints, (value: any) => value?.ast?.fdef ?? value?.ast?.node ?? value)
        } else {
          entryPoints = [entryPoints]
        }
        const state = analyzer.initState(filescope)
        entryPoints.forEach((main: any) => {
          const fnAst = main?.ast?.node ?? main?.ast?.fdef
          const nd = AstUtilConverter.satisfy(fnAst, (n: any) => n?._meta?.isSource === true)
          if (nd) {
            const argValues: any[] = []
            const params = fnAst?.parameters || []
            for (const key of Object.keys(params)) {
              argValues.push(analyzer.processInstruction(filescope, params[key], state))
            }
            logger.info(`entryPoint ${fnAst?.loc?.sourcefile}:${main.id}`)
            analyzer.executeCall(fnAst, main, state, filescope, {
              callArgs: { args: argValues.map((v, i) => ({ index: i, value: v, kind: 'positional' as const })) },
            })
          }
        })
      }
    }
  }
}

module.exports = {
  convertToUAST,
  introduceFlowConfig,
  calcEntryPointAndRun,
}
