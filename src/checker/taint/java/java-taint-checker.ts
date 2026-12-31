const _ = require('lodash')
const Loader = require('../../../util/loader')
const CommonUtil = require('../../../util/common-util')
const SpringEntryPoint = require('../../../engine/analyzer/java/spring/entrypoint-collector/spring-default-entrypoint')
const EntryPoint = require('../../../engine/analyzer/common/entrypoint/entrypoint')
const Constant = require('../../../util/constant')
const {
  valueUtil: {
    ValueUtil: { Scoped },
  },
} = require('../../../engine/analyzer/common')
const Config = require('../../../config')
const logger = require('../../../util/logger')(__filename)
const JavaTaintAbstractChecker = require('./java-taint-abstract-checker')

function mergeUniqueTaintSources(existing: any, incoming: any[]): any[] {
  const baseList = Array.isArray(existing) ? existing : existing ? [existing] : []
  const combined = [...baseList, ...incoming.filter(Boolean)]
  const seen = new Set<string>()
  const deduped: any[] = []
  for (const item of combined) {
    const key = JSON.stringify([
      item?.introPoint,
      item?.path,
      item?.scopeFunc,
      item?.scopeFile,
      item?.kind,
      item?.locStart,
      item?.locEnd,
      item?.attribute,
    ])
    if (!seen.has(key)) {
      seen.add(key)
      deduped.push(item)
    }
  }
  return deduped
}

function normalizeJavaPackageName(rawPackageName: unknown): string[] {
  if (typeof rawPackageName !== 'string') {
    return []
  }
  const normalized = rawPackageName.replace(/[\\/]+/g, '.').replace(/^\.+|\.+$/g, '')
  if (!normalized) {
    return []
  }
  return Loader.getPackageNameProperties(normalized).filter((seg: string) => Boolean(seg))
}

/**
 * Java taint flow checker
 */
class JavaTaintChecker extends JavaTaintAbstractChecker {
  /**
   * constructor
   * @param resultManager
   */
  constructor(resultManager: any) {
    super(resultManager, 'taint_flow_java_input_inner')
    this.entryPoints = []
  }

  /**
   * set entry points for Java application
   * @param analyzer
   * @param topScope
   */
  prepareEntryPoints(analyzer: any, topScope: any) {
    this.entryPoints = []
    this.checkerRuleConfigContent = this.checkerRuleConfigContent || {}
    const { entrypoints: ruleConfigEntryPoints } = this.checkerRuleConfigContent
    const packageRoot = topScope?.context?.packages

    if (Config.entryPointMode !== 'ONLY_CUSTOM' && packageRoot) {
      logger.info('YASA will collect Entrypoint and Source')
      const { selfCollectSpringEntryPoints, selfCollectSpringTaintSource } =
        SpringEntryPoint.getSpringEntryPointAndSource(packageRoot) || {}

      if (Array.isArray(selfCollectSpringTaintSource) && !_.isEmpty(selfCollectSpringTaintSource)) {
        this.checkerRuleConfigContent.sources = this.checkerRuleConfigContent.sources || {}
        this.checkerRuleConfigContent.sources.TaintSource = mergeUniqueTaintSources(
          this.checkerRuleConfigContent.sources.TaintSource,
          selfCollectSpringTaintSource
        )
        CommonUtil.initSourceScopeByTaintSourceWithLoc(
          this.sourceScope,
          this.checkerRuleConfigContent.sources.TaintSource
        )
      }
      if (Array.isArray(selfCollectSpringEntryPoints) && !_.isEmpty(selfCollectSpringEntryPoints)) {
        const seenSyms = new Set<any>()
        selfCollectSpringEntryPoints.forEach((main: any) => {
          if (main && !seenSyms.has(main)) {
            seenSyms.add(main)
            const entryPoint = new EntryPoint(Constant.ENGIN_START_FUNCALL)
            entryPoint.scopeVal = main.parent
            entryPoint.argValues = []
            entryPoint.entryPointSymVal = main
            entryPoint.filePath = main.filePath
            entryPoint.functionName = main.functionName
            entryPoint.attribute = main.attribute
            entryPoint.funcReceiverType = main.funcReceiverType
            this.entryPoints.push(entryPoint)
          }
        })
      }
    }

    if (!_.isEmpty(ruleConfigEntryPoints) && Config.entryPointMode !== 'SELF_COLLECT' && packageRoot) {
      for (const entrypoint of ruleConfigEntryPoints) {
        if (!entrypoint || typeof entrypoint.functionName !== 'string' || !entrypoint.functionName) {
          continue
        }
        const arr = normalizeJavaPackageName(entrypoint.packageName)
        if (arr.length === 0) {
          continue
        }
        let packageManagerT = packageRoot
        arr.forEach((seg: string) => {
          packageManagerT = packageManagerT?.members?.get(seg)
        })
        if (!packageManagerT || packageManagerT.vtype === 'undefine') {
          continue
        }

        const func = entrypoint.functionName
        const valExport = packageManagerT
        const entryPointSymVal = CommonUtil.getFclosFromScope(valExport, func)
        if (entryPointSymVal?.vtype !== 'fclos') {
          continue
        }

        this.resolveAndPushEntryPoint(entryPointSymVal, entrypoint, func, analyzer, Scoped, EntryPoint, Constant)
      }
    }
  }
}

module.exports = JavaTaintChecker
