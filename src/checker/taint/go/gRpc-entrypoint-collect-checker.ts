import type { EntryPoint } from '../../../engine/analyzer/common/entrypoint/entrypoint'
import { getLegacyArgValues } from '../../../engine/analyzer/common/call-args'

const completeEntryPoint = require('../common-kit/entry-points-util')
const AstUtil = require('../../../util/ast-util')
const config = require('../../../config')
const IntroduceTaint = require('../common-kit/source-util')
const Checker = require('../../common/checker')

const processedCompileUnit = new Set<string>()
const registerServerPoints: Record<string, string> = {}
const processedRegisterEntryPoints = new Set<string>()

const interfaceEntryPointsMap: Record<string, Set<string>> = {}

function unwrapGrpcImplCandidates(rawVal: any): any[] {
  const out: any[] = []
  const visited = new Set<any>()
  const visit = (item: any): void => {
    if (!item || typeof item !== 'object') return
    if (visited.has(item)) return
    visited.add(item)
    if (item.vtype === 'union') {
      const container = item.value
      if (Array.isArray(container) || container instanceof Set) {
        for (const sub of container) visit(sub)
      } else if (container && typeof container === 'object') {
        for (const sub of Object.values(container)) visit(sub)
      }
      return
    }
    out.push(item)
  }
  visit(rawVal)
  return out
}

function buildGrpcHandlerDedupKey(fnVal: any, methodName: string): string | null {
  const node = fnVal?.ast?.node || fnVal?.ast?.fdef
  const loc = node?.loc
  if (!loc) return null
  const file = typeof loc.sourcefile === 'string' ? loc.sourcefile : ''
  const sl = loc.start?.line ?? ''
  const sc = loc.start?.column ?? ''
  const el = loc.end?.line ?? ''
  const ec = loc.end?.column ?? ''
  const identity =
    (typeof fnVal?.qid === 'string' && fnVal.qid) || (typeof fnVal?.sid === 'string' && fnVal.sid) || methodName
  return `${file}:${sl}:${sc}:${el}:${ec}|${identity}`
}
/**
 * gRpc entrypoint采集以及框架source添加
 */
class GRpcEntrypointCollectChecker extends Checker {
  /**
   * constructor
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'gRpc-entryPoint-collect-checker')
  }

  /**
   *
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtCompileUnit(analyzer: any, scope: any, node: any, state: any, info: any): boolean | undefined {
    const fileName = node?.loc?.sourcefile
    if (!fileName || typeof fileName !== 'string') return
    if (!fileName.endsWith('.pb.go')) return
    if (processedCompileUnit.has(fileName)) return
    if (!Array.isArray(node?.body)) return

    // 只处理类、接口和注册方法
    node.body.forEach((exp: any) => {
      if (!exp || !exp.type || !exp.id?.name) return
      const { name } = exp.id
      switch (exp.type) {
        case 'ClassDefinition':
          if (!exp.body) return
          if (exp._meta?.isInterface) {
            // 只采集非Unsafe的Server端接口
            if (
              !name.endsWith('Server') ||
              (name.indexOf('Unsafe') === name.lastIndexOf('Unsafe') && name.startsWith('Unsafe'))
            )
              break
            this.collectInterfaceEntryPoints(exp, name, scope)
          }
          if (
            name.indexOf('Unimplemented') === name.lastIndexOf('Unimplemented') &&
            name.startsWith('Unimplemented') &&
            name.endsWith('Server')
          )
            break
          // 处理所有接口和类声明
          analyzer.processClassDefinition(scope, exp, state)
          break

        case 'FunctionDefinition':
          const match = name.match(/^Register(.*Server)$/)
          if (match) {
            const serverName = match[1]
            const fClos = analyzer.processFunctionDefinition(scope, exp, state)
            if (fClos?.qid) registerServerPoints[fClos.qid] = serverName
          }
          break

        default:
          break
      }
    })
    processedCompileUnit.add(fileName)
    return true
  }

  /**
   * 扫描到grpc_pb.go中的接口时，记录其中声明的方法(实现类的entryPoints名)
   * @param interfaceExp
   * @param interfaceName
   * @param scope
   */
  collectInterfaceEntryPoints(interfaceExp: any, interfaceName: string, scope: any): void {
    if (config.entryPointMode === 'ONLY_CUSTOM') return // 不路由自采集
    if (!Array.isArray(interfaceExp?.body)) return
    interfaceExp.body.forEach((funcType: any) => {
      if (
        !funcType ||
        funcType.type !== 'FuncType' ||
        !funcType.id?.name ||
        funcType.id.name === `mustEmbedUnimplemented${interfaceName}`
      )
        return
      interfaceEntryPointsMap[interfaceName] = (interfaceEntryPointsMap[interfaceName] ||= new Set()).add(
        funcType.id.name
      )
    })
  }

  /**
   * call Register_xxx_Server时，添加具体实现类的entryPoints
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (!info) return
    const { fclos, callInfo } = info
    if (config.entryPointMode === 'ONLY_CUSTOM') return // 不路由自采集
    const qid = fclos?.qid
    if (typeof qid !== 'string' || !Object.prototype.hasOwnProperty.call(registerServerPoints, qid)) return
    const argvalues = getLegacyArgValues(callInfo)
    if (!Array.isArray(argvalues) || argvalues.length < 2) return
    const serverName = registerServerPoints[qid]
    const implServer = argvalues[1]
    this.searchServiceEntryPoints(serverName, implServer, fclos, state, analyzer)
  }

  /**
   * 去实现类中找到具体的entryPoints方法，并添加到analyzer.entryPoints
   * @param serverName
   * @param implServer
   * @param calleeFClos
   * @param state
   * @param analyzer
   */
  searchServiceEntryPoints(serverName: string, implServer: any, calleeFClos: any, state: any, analyzer: any): void {
    if (!analyzer) return
    const interfaceEntryPoints = interfaceEntryPointsMap[serverName]
    if (!interfaceEntryPoints) return
    const implCandidates = unwrapGrpcImplCandidates(implServer)
    if (implCandidates.length === 0) return
    const serviceEntryPoints: EntryPoint[] = []
    for (const candidate of implCandidates) {
      interfaceEntryPoints.forEach((entryPointName: string) => {
        const matched = AstUtil.satisfy(
          candidate,
          (n: any) => n?.vtype === 'fclos' && (n?.ast?.node?.id?.name ?? n?.ast?.fdef?.id?.name) === entryPointName,
          (_node: any, prop: any) => prop === '_field',
          null,
          true
        )
        const eps = Array.isArray(matched) ? matched : matched ? [matched] : []
        for (const ep of eps) {
          const hash = buildGrpcHandlerDedupKey(ep, entryPointName)
          if (!hash || processedRegisterEntryPoints.has(hash)) continue
          processedRegisterEntryPoints.add(hash)
          this.introduceGrpcTaint(ep, state, analyzer)
          const completed = completeEntryPoint(ep)
          if (completed) {
            serviceEntryPoints.push(completed)
          }
        }
      })
    }
    if (serviceEntryPoints.length > 0) {
      if (!Array.isArray(analyzer.entryPoints)) {
        analyzer.entryPoints = []
      }
      analyzer.entryPoints.push(...serviceEntryPoints)
    }
  }

  /**
   *
   * @param entryPoint
   * @param state
   * @param analyzer
   */
  introduceGrpcTaint(entryPoint: any, state: any, analyzer: any): void {
    IntroduceTaint.introduceFuncArgTaintBySelfCollection(entryPoint, state, analyzer, '1:', 'GO_INPUT')
  }

  /**
   * 每次运行完main后清空hash
   * @param analyzer
   * @param scope
   * @param node
   * @param state
   * @param info
   */
  triggerAtSymbolInterpretOfEntryPointAfter(analyzer: any, scope: any, node: any, state: any, info: any): void {
    if (info?.entryPoint?.functionName === 'main') {
      processedRegisterEntryPoints.clear()
    }
  }
}
module.exports = GRpcEntrypointCollectChecker
