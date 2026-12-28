import {
  analyzeJavaHeaderCors,
  headerCorsNodeKey,
  javaHeaderName,
  preserveJavaHeaderConstructors,
  type HeaderCorsDiagnostic,
  type HeaderCorsFacts,
  type JavaHeaderNode,
} from './java-header-cors-guards'

const JavaTaintAbstractChecker = require('./java-taint-abstract-checker')
const JavaDefaultTaintChecker = require('./java-default-taint-checker')
const Rules = require('../../common/rules-basic-handler')
const TaintOutput = require('../../common/output/taint-output-strategy')
const AstUtil = require('../../../util/ast-util')
const { getCurrentEntryPoint } = require('../../../engine/analyzer/common/entrypoint/current-entrypoint')

export const JAVA_HEADER_CORS_CHECKER_ID = 'taint_flow_java_header_cors_guard'

const servletPrefixes = ['javax.servlet.http', 'jakarta.servlet.http']

/** Kept byte-for-data equivalent to the example rule config by a regression test. */
export const DEFAULT_JAVA_HEADER_CORS_RULE = {
  checkerIds: [JAVA_HEADER_CORS_CHECKER_ID],
  sources: {
    FuncCallReturnValueTaintSource: servletPrefixes.flatMap((prefix) =>
      ['getHeader', 'getParameter', 'getQueryString'].map((fsig) => ({
        fsig,
        calleeType: `${prefix}.HttpServletRequest`,
        kind: 'JAVA_INPUT',
      }))
    ),
  },
  sinks: {
    FuncCallTaintSink: [
      ...servletPrefixes.flatMap((prefix) =>
        ['addHeader', 'setHeader'].map((fsig) => ({
          fsig,
          calleeType: `${prefix}.HttpServletResponse`,
          args: ['0', '1'],
          attribute: 'CWE-113',
        }))
      ),
      ...['add', 'set'].map((fsig) => ({
        fsig,
        calleeType: 'org.springframework.http.HttpHeaders',
        args: ['0', '1'],
        attribute: 'CWE-113',
      })),
      ...servletPrefixes.map((prefix) => ({
        fsig: 'addCookie',
        calleeType: `${prefix}.HttpServletResponse`,
        args: ['0'],
        attribute: 'CWE-614',
      })),
      ...servletPrefixes.flatMap((prefix) =>
        ['addHeader', 'setHeader'].map((fsig) => ({
          fsig,
          calleeType: `${prefix}.HttpServletResponse`,
          args: ['0', '1'],
          attribute: 'CWE-942',
        }))
      ),
      ...['add', 'set'].map((fsig) => ({
        fsig,
        calleeType: 'org.springframework.http.HttpHeaders',
        args: ['0', '1'],
        attribute: 'CWE-942',
      })),
      ...['addAllowedOrigin', 'setAllowCredentials'].map((fsig) => ({
        fsig,
        calleeType: 'org.springframework.web.cors.CorsConfiguration',
        args: ['0'],
        attribute: 'CWE-942',
      })),
    ],
  },
}

class JavaHeaderCorsGuardChecker extends JavaTaintAbstractChecker {
  private readonly nodeFacts = new Map<string, HeaderCorsFacts>()

  private readonly reportedHeaderSites = new Set<string>()

  constructor(resultManager: unknown) {
    super(resultManager, JAVA_HEADER_CORS_CHECKER_ID)
    this.entryPoints = []
    // An explicit matching rule block, including an empty sink list, is authoritative.
    if (Object.keys(this.checkerRuleConfigContent).length === 0) {
      this.checkerRuleConfigContent = JSON.parse(JSON.stringify(DEFAULT_JAVA_HEADER_CORS_RULE))
      // The analyzer also reads the active rule list for source/sink pruning.
      Rules.getRules().push(this.checkerRuleConfigContent)
    }
  }

  prepareEntryPoints(analyzer: any, topScope: any): void {
    JavaDefaultTaintChecker.prototype.prepareEntryPoints.call(this, analyzer, topScope)
    const methods = new WeakSet<object>()
    this.entryPoints = this.entryPoints.filter((entry: any) => {
      const method = entry.entryPointSymVal?.ast?.node
      if (!method || entry.argValues?.length) return true
      if (methods.has(method)) return false
      methods.add(method)
      return true
    })
  }

  triggerAtStartOfAnalyze(analyzer: any, scope: any, node: any, state: any, info: any): void {
    this.nodeFacts.clear()
    this.reportedHeaderSites.clear()
    const retainedMethods: WeakSet<object>[] = []
    for (const file of Object.values(analyzer.fileManager || {}) as any[]) {
      const ast = file?.astNode
      if (!ast) continue
      const facts = analyzeJavaHeaderCors(ast)
      for (const key of facts.callTypes.keys()) this.nodeFacts.set(key, facts)
      retainedMethods.push(facts.constructorMethods, facts.sinkMethods)
    }
    const cache = analyzer.pruneInfoMap?.matchSinkCacheMap
    if (cache instanceof Map) preserveJavaHeaderConstructors(cache, retainedMethods)
    super.triggerAtStartOfAnalyze(analyzer, scope, node, state, info)
  }

  assembleFunctionCallSinkRule(): any[] {
    // Configuration findings have constant operands and need flag/header state,
    // rather than the generic tainted-argument predicate.
    return super.assembleFunctionCallSinkRule().filter((rule: any) => rule.attribute === 'CWE-113')
  }

  triggerAtFunctionCallBefore(analyzer: any, scope: any, node: JavaHeaderNode, state: any, info: any): void {
    if (!Rules.getPreprocessReady()) return
    const key = headerCorsNodeKey(node)
    const facts = this.nodeFacts.get(key)
    for (const diagnostic of facts?.diagnostics.get(key) || []) this.reportConfiguration(diagnostic, state)

    const safe = facts?.safeArguments.get(key)
    const callInfo = info.callInfo
    const filtered =
      safe && callInfo?.callArgs
        ? {
            ...callInfo,
            callArgs: {
              ...callInfo.callArgs,
              args: callInfo.callArgs.args.map((arg: any) => (safe[arg.index] ? { ...arg, value: undefined } : arg)),
            },
          }
        : callInfo
    super.triggerAtFunctionCallBefore(
      analyzer,
      scope,
      node,
      state,
      this.normalizeCallType(node, { ...info, callInfo: filtered })
    )
  }

  triggerAtFunctionCallAfter(analyzer: any, scope: any, node: JavaHeaderNode, state: any, info: any): void {
    super.triggerAtFunctionCallAfter(analyzer, scope, node, state, this.normalizeCallType(node, info))
  }

  private normalizeCallType(node: JavaHeaderNode, info: any): any {
    const key = headerCorsNodeKey(node)
    const type = this.nodeFacts.get(key)?.callTypes.get(key)
    if (!type || !info.fclos) return info
    // Wildcard Java imports may leave parameter receivers as short type names.
    // Supply the AST-proven qualified type only to this checker's matching calls.
    const fclos = Object.create(info.fclos)
    Object.defineProperty(fclos, 'rtype', { value: { definiteType: { type: 'Identifier', name: type } } })
    return { ...info, fclos }
  }

  triggerAtNewExprAfter(): void {
    // Cookie protection is checked at addCookie, after its flag writes.
  }

  buildTaintFinding(...args: any[]): any {
    const key = `${headerCorsNodeKey(args[2])}:${args[6]}`
    if (this.reportedHeaderSites.has(key)) return null
    const finding = super.buildTaintFinding(...args)
    if (finding) this.reportedHeaderSites.add(key)
    return finding
  }

  private reportConfiguration(diagnostic: HeaderCorsDiagnostic, state: any): void {
    const name = diagnostic.node.callee?.property?.name || javaHeaderName(diagnostic.node.callee)
    const rule = this.checkerRuleConfigContent.sinks?.FuncCallTaintSink?.find(
      (candidate: any) =>
        candidate.attribute === diagnostic.attribute &&
        candidate.fsig === name &&
        candidate.calleeType === diagnostic.calleeType
    )
    if (!rule) return
    const finding = Rules.getFinding(
      this.getCheckerId(),
      `${diagnostic.attribute}: ${diagnostic.message}`,
      diagnostic.node
    )
    const trace = (at: JavaHeaderNode, tag: string): any => ({
      node: at,
      file: at.loc?.sourcefile,
      line: at.loc?.start?.line,
      tag,
      affectedNodeName: AstUtil.prettyPrint(at),
    })
    Object.assign(finding, {
      kind: 'JAVA_INPUT',
      entrypoint: {
        functionName: getCurrentEntryPoint()?.functionName,
        attribute: getCurrentEntryPoint()?.attribute,
        filePath: getCurrentEntryPoint()?.filePath,
      },
      issuecause: diagnostic.attribute,
      sinkInfo: { sinkRule: name, sinkAttribute: [diagnostic.attribute] },
      sinkRule: name,
      sinkAttribute: [diagnostic.attribute],
      callstack: state?.callstack || [],
      callsites: state?.callsites || [],
      trace: [trace(diagnostic.source, 'SOURCE: '), trace(diagnostic.node, 'SINK: ')],
    })
    if (TaintOutput.isNewFinding(this.resultManager, finding))
      this.resultManager.newFinding(finding, TaintOutput.outputStrategyId)
  }
}

// CommonJS is the loader contract for checker modules.
module.exports = JavaHeaderCorsGuardChecker
module.exports.DEFAULT_JAVA_HEADER_CORS_RULE = DEFAULT_JAVA_HEADER_CORS_RULE
module.exports.JAVA_HEADER_CORS_CHECKER_ID = JAVA_HEADER_CORS_CHECKER_ID
