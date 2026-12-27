import * as fs from 'fs'
import * as path from 'path'
import type { IResultManager } from '../../../engine/analyzer/common/result-manager'
import type { IConfig } from '../../../config'
import { CHECKER_ID, DEFAULT_RULE_CONFIG, scanPythonCryptoXml } from './python-crypto-xml-guards'
import type { CryptoXmlRule, PythonNode } from './python-crypto-xml-guards'

const Config = require('../../../config') as IConfig

/** Per-instance loading avoids the shared taint rule cache and preserves explicit empty configurations. */
export function loadCryptoXmlRules(filename?: string): CryptoXmlRule[] {
  const config: unknown = filename ? JSON.parse(fs.readFileSync(path.resolve(filename), 'utf8')) : DEFAULT_RULE_CONFIG
  if (!Array.isArray(config)) throw new Error('Python crypto/XML rule configuration must be an array')
  const rules: CryptoXmlRule[] = []
  for (const entry of config) {
    const ids = Array.isArray(entry?.checkerIds) ? entry.checkerIds : [entry?.checkerIds]
    if (!ids.includes(CHECKER_ID)) continue
    if (!Array.isArray(entry.cryptoXmlRules)) throw new Error('cryptoXmlRules must be an array')
    for (const rule of entry.cryptoXmlRules) {
      if (
        !rule ||
        typeof rule.id !== 'string' ||
        !rule.id ||
        !['tls', 'jwt', 'xml', 'hash', 'cipher'].includes(rule.family) ||
        typeof rule.cwe !== 'string' ||
        !/^CWE-\d+$/.test(rule.cwe) ||
        typeof rule.message !== 'string' ||
        !Array.isArray(rule.calls) ||
        !rule.calls.every((name: unknown) => typeof name === 'string') ||
        rules.some((existing) => existing.id === rule.id)
      ) {
        throw new Error('Invalid or duplicate Python crypto/XML security rule')
      }
      rules.push({ ...rule, calls: [...rule.calls] })
    }
  }
  return rules
}

/** Opt-in structural checker: no symbolic entrypoints or shared-core changes are needed. */
class PythonCryptoXmlGuardChecker {
  readonly resultManager: IResultManager
  readonly rules: CryptoXmlRule[]

  constructor(resultManager: IResultManager) {
    this.resultManager = resultManager
    this.rules = loadCryptoXmlRules(Config.ruleConfigFile)
  }

  getCheckerId(): string {
    return CHECKER_ID
  }

  triggerAtStartOfAnalyze(analyzer: {
    pyAstParseManager?: Record<string, PythonNode>
    fileManager?: Record<string, { astNode?: PythonNode }>
  }): void {
    if (Config.analyzer !== 'PythonAnalyzer') return
    // Project preprocessing releases pyAstParseManager; fileManager retains the registered UASTs.
    const roots = new Map(Object.entries(analyzer.pyAstParseManager ?? {}))
    for (const [filename, file] of Object.entries(analyzer.fileManager ?? {})) {
      if (file.astNode) roots.set(filename, file.astNode)
    }
    this.resultManager.getFindings().taintflow ??= []
    for (const [filename, root] of [...roots].sort(([left], [right]) => left.localeCompare(right))) {
      if (!root) continue
      for (const finding of scanPythonCryptoXml(root, this.rules)) {
        const { node, rule, callee } = finding
        this.resultManager.newFinding(
          {
            type: CHECKER_ID,
            subtype: rule.cwe,
            desc: `${rule.cwe}: ${rule.message}`,
            severity: 7,
            node,
            sourcefile: node.loc?.sourcefile ?? filename,
            sinkRule: rule.id,
            sinkAttribute: [rule.cwe],
            sinkInfo: { checkerId: CHECKER_ID, ruleId: rule.id, cwe: rule.cwe, family: rule.family, callee },
            entrypoint: { type: 'file', filePath: filename, attribute: 'PYTHON_CRYPTO_XML_POLICY' },
            trace: [{ node, file: filename, line: node.loc?.start?.line, tag: 'SINK' }],
            matchedSanitizerTags: [],
            callstack: [],
          },
          'taintflow'
        )
      }
    }
  }
}

module.exports = PythonCryptoXmlGuardChecker
module.exports.loadCryptoXmlRules = loadCryptoXmlRules
