/** Checker-local Java UAST analysis. No source text matching or shared analyzer changes. */
export interface CryptoNode {
  type?: string
  [key: string]: any
}

export type CryptoKind = 'cipher' | 'digest' | 'tls' | 'iv' | 'salt' | 'key' | 'random' | 'trust' | 'hostname'
export interface CryptoRule {
  fsig: string
  calleeType: string
  args: string[]
  attribute: string
  cryptoKind: CryptoKind
}

export const JAVA_CRYPTO_TLS_CHECKER_ID = 'taint_flow_java_crypto_tls_guard'
export const DEFAULT_JAVA_CRYPTO_TLS_RULE = {
  checkerIds: [JAVA_CRYPTO_TLS_CHECKER_ID],
  sources: {
    FuncCallReturnValueTaintSource: [
      { fsig: 'getParameter', calleeType: 'javax.servlet.http.HttpServletRequest', kind: 'JAVA_INPUT' },
      { fsig: 'getHeader', calleeType: 'javax.servlet.http.HttpServletRequest', kind: 'JAVA_INPUT' },
      { fsig: 'getParameter', calleeType: 'jakarta.servlet.http.HttpServletRequest', kind: 'JAVA_INPUT' },
      { fsig: 'getHeader', calleeType: 'jakarta.servlet.http.HttpServletRequest', kind: 'JAVA_INPUT' },
      { fsig: 'getenv', calleeType: 'java.lang.System', kind: 'JAVA_INPUT' },
    ],
  },
  sinks: {
    FuncCallTaintSink: [
      {
        fsig: 'getInstance',
        calleeType: 'javax.crypto.Cipher',
        args: ['0'],
        attribute: 'CWE-327',
        cryptoKind: 'cipher',
      },
      {
        fsig: 'getInstance',
        calleeType: 'java.security.MessageDigest',
        args: ['0'],
        attribute: 'CWE-328',
        cryptoKind: 'digest',
      },
      {
        fsig: 'getInstance',
        calleeType: 'javax.net.ssl.SSLContext',
        args: ['0'],
        attribute: 'CWE-295,CWE-327',
        cryptoKind: 'tls',
      },
      {
        fsig: 'md5Hex',
        calleeType: 'org.apache.commons.codec.digest.DigestUtils',
        args: ['0'],
        attribute: 'CWE-328',
        cryptoKind: 'digest',
      },
      {
        fsig: 'sha1Hex',
        calleeType: 'org.apache.commons.codec.digest.DigestUtils',
        args: ['0'],
        attribute: 'CWE-328',
        cryptoKind: 'digest',
      },
      {
        fsig: 'IvParameterSpec',
        calleeType: 'javax.crypto.spec.IvParameterSpec',
        args: ['0'],
        attribute: 'CWE-329',
        cryptoKind: 'iv',
      },
      {
        fsig: 'GCMParameterSpec',
        calleeType: 'javax.crypto.spec.GCMParameterSpec',
        args: ['1'],
        attribute: 'CWE-329',
        cryptoKind: 'iv',
      },
      {
        fsig: 'PBEParameterSpec',
        calleeType: 'javax.crypto.spec.PBEParameterSpec',
        args: ['0'],
        attribute: 'CWE-329',
        cryptoKind: 'salt',
      },
      {
        fsig: 'PBEKeySpec',
        calleeType: 'javax.crypto.spec.PBEKeySpec',
        args: ['1'],
        attribute: 'CWE-329',
        cryptoKind: 'salt',
      },
      {
        fsig: 'SecretKeySpec',
        calleeType: 'javax.crypto.spec.SecretKeySpec',
        args: ['0'],
        attribute: 'CWE-330',
        cryptoKind: 'key',
      },
      { fsig: 'Random', calleeType: 'java.util.Random', args: ['*'], attribute: 'CWE-330', cryptoKind: 'random' },
      { fsig: 'random', calleeType: 'java.lang.Math', args: ['*'], attribute: 'CWE-330', cryptoKind: 'random' },
      {
        fsig: 'checkServerTrusted',
        calleeType: 'javax.net.ssl.X509TrustManager',
        args: ['*'],
        attribute: 'CWE-295',
        cryptoKind: 'trust',
      },
      {
        fsig: 'verify',
        calleeType: 'javax.net.ssl.HostnameVerifier',
        args: ['*'],
        attribute: 'CWE-295',
        cryptoKind: 'hostname',
      },
    ] as CryptoRule[],
  },
  cryptoTls: {
    weakCiphers: ['DES', 'DESEDE', '3DES', 'RC2', 'RC4', 'ARCFOUR', 'BLOWFISH', 'AES'],
    weakDigests: ['MD2', 'MD4', 'MD5', 'SHA', 'SHA-1', 'SHA1'],
    weakProtocols: ['SSL', 'SSLV2', 'SSLV3', 'TLSV1', 'TLSV1.0', 'TLSV1.1'],
    strongCiphers: ['AES/GCM/NOPADDING', 'AES/CBC/PKCS5PADDING'],
    strongDigests: ['SHA-256', 'SHA-384', 'SHA-512', 'SHA3-256', 'SHA3-384', 'SHA3-512'],
    strongProtocols: ['TLS', 'TLSV1.2', 'TLSV1.3'],
  },
}

export interface CryptoDecision {
  node: CryptoNode
  functionNode?: CryptoNode
  rule: CryptoRule
  index: number
  safe: boolean
  report: boolean
  cwe: string
  message: string
  source?: CryptoNode
  argument?: CryptoNode
}

interface CryptoValue {
  strings?: string[]
  unknown?: boolean
  taint?: CryptoNode
  type?: string
  bytes?: 'constant' | 'secure' | 'weak'
  weak?: CryptoNode[]
  collection?: string[]
}
type Environment = Map<string, CryptoValue>
type Exit = 'return' | 'throw' | 'break' | 'continue' | undefined
interface Flow {
  env: Environment
  exit?: Exit
}

const SKIP = new Set(['parent', '_meta', 'loc', 'comments', 'tokens'])
const KNOWN_TYPES = new Set([
  ...DEFAULT_JAVA_CRYPTO_TLS_RULE.sinks.FuncCallTaintSink.map((rule) => rule.calleeType),
  'java.security.SecureRandom',
  'javax.net.ssl.X509ExtendedTrustManager',
  'javax.net.ssl.HttpsURLConnection',
  'java.util.Set',
  'java.util.List',
  'java.util.Arrays',
  'java.lang.System',
  'java.lang.Math',
  'java.lang.Boolean',
  'javax.servlet.http.HttpServletRequest',
  'jakarta.servlet.http.HttpServletRequest',
])

export function cryptoName(node?: CryptoNode): string {
  if (!node) return ''
  if (typeof node.name === 'string') return node.name
  if (node.type === 'MemberAccess') return `${cryptoName(node.object)}.${cryptoName(node.property)}`
  if (node.id) return cryptoName(node.id)
  return ''
}

export function walkCryptoAst(root: CryptoNode, callback: (node: CryptoNode) => void, skipFunctions = false): void {
  const seen = new Set<object>()
  const visit = (value: any): void => {
    if (!value || typeof value !== 'object' || seen.has(value)) return
    seen.add(value)
    if (Array.isArray(value)) {
      value.forEach(visit)
      return
    }
    if (!value.type) return
    callback(value)
    if (skipFunctions && value !== root && ['FunctionDefinition', 'ClassDefinition'].includes(value.type)) return
    for (const [key, child] of Object.entries(value)) if (!SKIP.has(key)) visit(child)
  }
  visit(root)
}

function unknown(): CryptoValue {
  return { unknown: true }
}
function union(a: CryptoValue, b: CryptoValue): CryptoValue {
  const strings = [...new Set([...(a.strings || []), ...(b.strings || [])])]
  return {
    strings: strings.length && strings.length <= 32 ? strings : undefined,
    unknown: a.unknown || b.unknown || !a.strings || !b.strings || strings.length > 32,
    taint: a.taint || b.taint,
    type: a.type === b.type ? a.type : undefined,
    bytes: a.bytes === 'constant' || b.bytes === 'constant' ? 'constant' : a.bytes === b.bytes ? a.bytes : undefined,
    weak: [...new Set([...(a.weak || []), ...(b.weak || [])])],
    collection:
      a.collection && b.collection && JSON.stringify(a.collection) === JSON.stringify(b.collection)
        ? a.collection
        : undefined,
  }
}
function cloneEnv(env: Environment): Environment {
  const copies = new Map<CryptoValue, CryptoValue>()
  return new Map(
    [...env].map(([key, value]) => {
      if (!copies.has(value)) copies.set(value, { ...value })
      return [key, copies.get(value)!]
    })
  )
}
function mergeEnv(a: Environment, b: Environment): Environment {
  const result: Environment = new Map()
  for (const key of new Set([...a.keys(), ...b.keys()]))
    result.set(key, union(a.get(key) || unknown(), b.get(key) || unknown()))
  return result
}
function securityName(name: string): boolean {
  const words = name
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
  return words.some((word) =>
    /^(tokens?|nonces?|salts?|ivs?|keys?|secrets?|passwords?|credentials?|csrf|otp|sessionid)$/.test(word)
  )
}
function bool(node?: CryptoNode): boolean | undefined {
  if (node?.type === 'Literal' && node.literalType === 'boolean') return String(node.value) === 'true'
  if (node?.type === 'UnaryExpression' && node.operator === '!') {
    const value = bool(node.argument)
    return value === undefined ? undefined : !value
  }
  if (cryptoName(node) === 'Boolean.TRUE' || cryptoName(node) === 'java.lang.Boolean.TRUE') return true
  if (cryptoName(node) === 'Boolean.FALSE' || cryptoName(node) === 'java.lang.Boolean.FALSE') return false
  return undefined
}

/** A finite, flow-sensitive interpreter. Unknown values never constitute an allowlist proof. */
export class JavaCryptoTlsGuardAnalysis {
  readonly decisions = new Map<CryptoNode, CryptoDecision[]>()
  private readonly parents = new Map<CryptoNode, CryptoNode>()
  private readonly imports = new Map<string, string>()
  private readonly wildcards: string[] = []
  private readonly classes = new Map<string, CryptoNode>()
  private readonly methods = new Set<string>()
  private readonly active = new Set<CryptoNode>()
  private collectingFields = false
  private fn?: CryptoNode
  private readonly rules: CryptoRule[]
  private readonly policy: typeof DEFAULT_JAVA_CRYPTO_TLS_RULE.cryptoTls
  private readonly sourceRules: Array<{ fsig: string; calleeType: string }>

  constructor(config: any = DEFAULT_JAVA_CRYPTO_TLS_RULE) {
    this.rules = config.sinks?.FuncCallTaintSink || []
    this.policy = { ...DEFAULT_JAVA_CRYPTO_TLS_RULE.cryptoTls, ...config.cryptoTls }
    this.sourceRules = config.sources?.FuncCallReturnValueTaintSource || []
  }

  analyze(root: CryptoNode): this {
    // One analysis per compile unit: scope, imports, and caches cannot leak between files.
    this.decisions.clear()
    this.parents.clear()
    this.imports.clear()
    this.wildcards.length = 0
    this.classes.clear()
    this.methods.clear()
    this.active.clear()
    const link = (value: any, parent?: CryptoNode, seen = new Set<object>()): void => {
      if (!value || typeof value !== 'object' || seen.has(value)) return
      seen.add(value)
      if (Array.isArray(value)) {
        value.forEach((child) => link(child, parent, seen))
        return
      }
      if (!value.type) return
      if (parent) this.parents.set(value, parent)
      for (const [key, child] of Object.entries(value)) if (!SKIP.has(key)) link(child, value, seen)
    }
    link(root)
    for (const node of root.body || []) {
      if (node.init?.type === 'ImportExpression') {
        const imported = cryptoName(node.init.imported)
        this.imports.set(cryptoName(node.id), `${node.init.from.value}.${imported}`)
      }
      if (node.argument?.type === 'ImportExpression') this.wildcards.push(String(node.argument.from.value))
    }
    walkCryptoAst(root, (node) => {
      if (node.type === 'ClassDefinition') this.classes.set(cryptoName(node.id), node)
      if (node.type === 'FunctionDefinition' && node.id) this.methods.add(cryptoName(node.id))
    })
    walkCryptoAst(root, (node) => {
      if (node.type === 'FunctionDefinition') this.analyzeFunction(node)
    })
    // Field initializers and initializer blocks also contain cryptographic configuration.
    const scanInitializers = (node: CryptoNode, env: Environment): void => {
      if (node.type === 'FunctionDefinition') return
      if (node.type === 'ClassDefinition') {
        const local = new Map(env)
        for (const item of node.body || []) scanInitializers(item, local)
      } else if (node.type === 'CompileUnit') {
        for (const item of node.body || []) if (item.type === 'ClassDefinition') scanInitializers(item, env)
      } else this.statement(node, env)
    }
    this.fn = undefined
    scanInitializers(root, new Map())
    return this
  }

  private parent(node: CryptoNode): CryptoNode | undefined {
    return this.parents.get(node) || node.parent
  }

  private canonical(name: string): string {
    if (!name) return ''
    if (name.includes('.')) return name
    if (this.classes.has(name)) return `<local>.${name}`
    if (this.imports.has(name)) return this.imports.get(name)!
    if (['Math', 'System', 'Boolean'].includes(name)) return `java.lang.${name}`
    const matches = this.wildcards.map((prefix) => `${prefix}.${name}`).filter((type) => KNOWN_TYPES.has(type))
    return matches.length === 1 ? matches[0] : name
  }

  private owner(node: CryptoNode): CryptoNode | undefined {
    let parent = this.parent(node)
    const seen = new Set<CryptoNode>()
    while (parent && !seen.has(parent)) {
      if (parent.type === 'ClassDefinition') return parent
      if (parent.type === 'FunctionDefinition') return undefined
      seen.add(parent)
      parent = this.parent(parent)
    }
    return undefined
  }

  private classIs(node: CryptoNode | undefined, expected: string, seen = new Set<CryptoNode>()): boolean {
    if (!node || seen.has(node)) return false
    seen.add(node)
    return (node.supers || []).some((base: CryptoNode) => {
      const name = cryptoName(base)
      const canonical = this.canonical(name)
      return (
        canonical === expected ||
        (expected === 'javax.net.ssl.X509TrustManager' && canonical === 'javax.net.ssl.X509ExtendedTrustManager') ||
        this.classIs(this.classes.get(name), expected, seen)
      )
    })
  }

  private anonymousType(fn: CryptoNode): string {
    const parent = this.parent(fn)
    if (parent?.type === 'VariableDeclaration') return this.canonical(cryptoName(parent.varType))
    if (parent?.type === 'AssignmentExpression') {
      const target = cryptoName(parent.left?.object)
      const seq = this.parent(parent)
      if (seq?.type === 'Sequence') {
        const allocation = seq.expressions?.find(
          (item: CryptoNode) => item.type === 'VariableDeclaration' && cryptoName(item.id) === target
        )
        return this.canonical(cryptoName(allocation?.init?.callee))
      }
    }
    if (
      parent?.type === 'CallExpression' &&
      ['setHostnameVerifier', 'setDefaultHostnameVerifier'].includes(cryptoName(parent.callee?.property))
    )
      return 'javax.net.ssl.HostnameVerifier'
    return ''
  }

  private analyzeFunction(fn: CryptoNode): void {
    if (this.active.has(fn)) return
    this.active.add(fn)
    const oldFn = this.fn
    this.fn = fn
    const env: Environment = new Map()
    const owner = this.owner(fn)
    this.collectingFields = true
    for (const field of owner?.body || []) {
      if (field.type !== 'VariableDeclaration') continue
      const name = cryptoName(field.id)
      const value = this.evaluate(field.init, env)
      value.type = this.canonical(cryptoName(field.varType)) || value.type
      // A field initializer cannot prove the value is unchanged when another method reads it.
      value.unknown = true
      env.set(name, value)
      env.set(`this.${name}`, value)
    }
    this.collectingFields = false
    for (const param of fn.parameters || []) {
      const value: CryptoValue = { unknown: true, type: this.canonical(cryptoName(param.varType)) }
      let annotated = false
      walkCryptoAst(param, (node) => {
        if (/^(RequestParam|RequestBody|PathVariable|RequestHeader)$/.test(cryptoName(node.id) || cryptoName(node)))
          annotated = true
      })
      if (annotated) value.taint = param
      env.set(cryptoName(param.id), value)
    }
    this.checkCallback(fn, env)
    this.statement(fn.body, env)
    this.fn = oldFn
  }

  private rule(type: string, method: string): CryptoRule | undefined {
    return this.rules.find((rule) => rule.calleeType === type && rule.fsig === method)
  }

  private add(decision: CryptoDecision): void {
    if (this.collectingFields) return
    const existing = this.decisions.get(decision.node) || []
    const same = existing.find((item) => item.rule === decision.rule && item.cwe === decision.cwe)
    if (same) {
      same.safe &&= decision.safe
      same.report ||= decision.report
      same.source ||= decision.source
    } else existing.push(decision)
    this.decisions.set(decision.node, existing)
  }

  private weakAlgorithm(kind: CryptoKind, value: string): boolean {
    const name = value.toUpperCase()
    if (kind === 'cipher') {
      const base = name.split('/')[0]
      return (
        (base !== 'AES' && this.policy.weakCiphers.includes(base)) ||
        this.policy.weakCiphers.includes(name) ||
        /^AES\/ECB\//.test(name) ||
        /^RSA\/ECB\/(NOPADDING|PKCS1PADDING)$/.test(name)
      )
    }
    if (kind === 'digest') return this.policy.weakDigests.includes(name)
    return this.policy.weakProtocols.includes(name)
  }

  private strong(kind: CryptoKind, values: string[] | undefined): boolean {
    const allowed =
      kind === 'cipher'
        ? this.policy.strongCiphers
        : kind === 'digest'
          ? this.policy.strongDigests
          : this.policy.strongProtocols
    return Boolean(values?.length && values.every((value) => allowed.includes(value.toUpperCase())))
  }

  private predictable(value: CryptoValue, node: CryptoNode, context: string, rule?: CryptoRule): void {
    if (!value.weak?.length || !securityName(context)) return
    for (const source of value.weak) {
      const randomRule = rule || this.rules.find((item) => item.cryptoKind === 'random')
      if (!randomRule) continue
      this.add({
        node: source,
        functionNode: this.fn,
        rule: randomRule,
        index: -1,
        safe: false,
        report: true,
        cwe: 'CWE-330',
        message: 'Predictable java.util.Random / Math.random output is used for security material.',
        source,
        argument: node,
      })
    }
  }

  private evaluate(node: CryptoNode | undefined, env: Environment): CryptoValue {
    if (!node) return unknown()
    if (node.type === 'Literal') {
      return node.literalType === 'string' ? { strings: [String(node.value)], unknown: false } : unknown()
    }
    if (node.type === 'Identifier' || node.type === 'MemberAccess') {
      const key = cryptoName(node)
      if (env.has(key)) return env.get(key)!
      if (node.computed) return this.evaluate(node.object, env)
      return { unknown: true, type: this.canonical(key) }
    }
    if (['CastExpression', 'TypeCastExpression'].includes(node.type || ''))
      return this.evaluate(node.expression || node.argument, env)
    if (node.type === 'FunctionDefinition') return unknown()
    if (node.type === 'AssignmentExpression' || node.type === 'VariableDeclaration') {
      const target = node.left || node.id
      const name = cryptoName(target)
      let value = this.evaluate(node.right || node.init, env)
      if (node.operator && node.operator !== '=')
        value = this.combine(this.evaluate(target, env), value, node.operator === '+=' ? '+' : '')
      const declared = this.canonical(cryptoName(node.varType))
      if (declared)
        value.type =
          value.type && ['java.util.Random', 'java.security.SecureRandom'].includes(value.type) ? value.type : declared
      if (name) env.set(name, value)
      if (target?.computed) {
        const array = this.evaluate(target.object, env)
        if (array.bytes === 'secure') array.bytes = undefined
        array.weak = [...new Set([...(array.weak || []), ...(value.weak || [])])]
      }
      this.predictable(value, node, name)
      return value
    }
    if (node.type === 'BinaryExpression' || node.type === 'LogicalExpression') {
      return this.combine(this.evaluate(node.left, env), this.evaluate(node.right, env), node.operator)
    }
    if (node.type === 'ConditionalExpression') {
      const yes = cloneEnv(env),
        no = cloneEnv(env)
      this.refine(node.test, true, yes)
      this.refine(node.test, false, no)
      return union(this.evaluate(node.consequent, yes), this.evaluate(node.alternative || node.alternate, no))
    }
    if (node.type === 'ObjectExpression' || node.type === 'ArrayExpression') {
      const items: CryptoNode[] = node.properties?.map((item: CryptoNode) => item.value) || node.elements || []
      const values = items.map((item) => this.evaluate(item, env))
      return {
        unknown: true,
        bytes: items.every((item) => this.constantNumber(item)) ? 'constant' : undefined,
        weak: values.flatMap((value) => value.weak || []),
        taint: values.find((value) => value.taint)?.taint,
      }
    }
    if (node.type === 'CallExpression' || node.type === 'NewExpression') return this.call(node, env)
    if (node.type === 'Sequence') {
      let value = unknown()
      for (const item of node.expressions || []) value = this.evaluate(item, env)
      return value
    }
    const children: CryptoValue[] = []
    for (const [key, child] of Object.entries(node)) {
      if (SKIP.has(key) || !child || typeof child !== 'object') continue
      if (Array.isArray(child)) {
        for (const item of child) if (item?.type) children.push(this.evaluate(item, env))
      } else if (child.type) children.push(this.evaluate(child, env))
    }
    return children.reduce((a, b) => union(a, b), unknown())
  }

  private constantNumber(node?: CryptoNode): boolean {
    return Boolean(
      node &&
      ((node.type === 'Literal' && ['number', 'char', 'character'].includes(node.literalType)) ||
        (['UnaryExpression', 'CastExpression', 'TypeCastExpression'].includes(node.type || '') &&
          this.constantNumber(node.argument || node.expression)))
    )
  }

  private combine(a: CryptoValue, b: CryptoValue, operator: string): CryptoValue {
    const value = union(a, b)
    if (operator === '+' && !a.unknown && !b.unknown && a.strings && b.strings) {
      const products = a.strings.flatMap((left) => b.strings!.map((right) => left + right))
      if (products.length <= 32) return { ...value, strings: products, unknown: false }
    }
    return { ...value, strings: undefined, unknown: true }
  }

  private call(node: CryptoNode, env: Environment): CryptoValue {
    const constructor = node.type === 'NewExpression'
    const callee = node.callee
    let method = cryptoName(callee?.property || callee)
    let receiver = constructor ? unknown() : this.evaluate(callee?.object, env)
    let type = constructor ? this.canonical(cryptoName(callee)) : receiver.type || ''
    if (!constructor && callee?.type === 'Identifier' && !this.methods.has(method)) {
      const imported = this.imports.get(method)
      const candidates = imported ? [imported] : this.wildcards.map((prefix) => `${prefix}.${method}`)
      const matches = candidates.filter((candidate) =>
        this.rules.some((rule) => `${rule.calleeType}.${rule.fsig}` === candidate)
      )
      if (matches.length === 1) {
        type = matches[0].slice(0, -(method.length + 1))
        receiver = { type }
      }
    }
    if (constructor) method = type.split('.').pop() || method
    const args: CryptoValue[] = (node.arguments || []).map((arg: CryptoNode) => this.evaluate(arg, env))
    const combined = args.reduce((a, b) => union(a, b), unknown())
    const rule = this.rule(type, method)
    const sourceRule = this.sourceRules.some((source) => source.fsig === method && source.calleeType === type)
    if (sourceRule) return { unknown: true, taint: node }
    if (constructor && ['java.util.Random', 'java.security.SecureRandom'].includes(type))
      return { unknown: true, type, weak: type === 'java.util.Random' ? [node] : [] }
    if (!constructor && type === 'java.lang.Math' && method === 'random') return { unknown: true, weak: [node] }
    if (!constructor && ['java.util.Random', 'java.security.SecureRandom'].includes(type) && /^next/.test(method)) {
      const weak = type === 'java.util.Random' ? [node] : []
      if (method === 'nextBytes' && args[0]) {
        args[0].bytes = weak.length ? 'weak' : 'secure'
        args[0].weak = weak
        this.predictable(args[0], node, `${cryptoName(node.arguments?.[0])} ${cryptoName(this.fn?.id)}`)
      }
      return { unknown: true, weak }
    }
    if (constructor && /^byte\.\d+$/.test(cryptoName(callee))) return { unknown: true, bytes: 'constant' }
    if (method === 'getBytes')
      return {
        ...receiver,
        strings: undefined,
        unknown: true,
        bytes: receiver.strings && !receiver.unknown ? 'constant' : undefined,
      }
    if (
      ['of'].includes(method) &&
      ['java.util.Set', 'java.util.List'].includes(type) &&
      args.length &&
      args.every((arg) => !arg.unknown && arg.strings?.length === 1)
    )
      return { unknown: true, collection: args.map((arg) => arg.strings![0]), type }
    if (receiver.collection && ['add', 'addAll', 'clear', 'remove', 'set'].includes(method))
      receiver.collection = undefined
    if (type === 'java.util.Arrays' && method === 'fill' && args[0]) {
      args[0].bytes = this.constantNumber(node.arguments?.[1]) ? 'constant' : undefined
      args[0].weak = args[1]?.weak
    }
    if (rule) {
      const index = Number(rule.args[0])
      const argument = node.arguments?.[index]
      const value = args[index] || unknown()
      if (['cipher', 'digest', 'tls'].includes(rule.cryptoKind)) {
        const fixedDigest = rule.cryptoKind === 'digest' && ['md5Hex', 'sha1Hex'].includes(method)
        const weak = fixedDigest || value.strings?.some((name) => this.weakAlgorithm(rule.cryptoKind, name))
        const safe = !fixedDigest && !value.unknown && this.strong(rule.cryptoKind, value.strings)
        this.add({
          node,
          functionNode: this.fn,
          rule,
          index,
          safe,
          report: Boolean(weak || (value.taint && !safe)),
          cwe: rule.attribute,
          message: `${rule.attribute}: weak or caller-controlled Java ${rule.cryptoKind} algorithm.`,
          source: value.taint || argument,
          argument,
        })
      }
      if (['iv', 'salt', 'key'].includes(rule.cryptoKind)) {
        this.predictable(value, node, rule.cryptoKind, rule)
        if (rule.cryptoKind !== 'key')
          this.add({
            node,
            functionNode: this.fn,
            rule,
            index,
            safe: value.bytes === 'secure',
            report: value.bytes === 'constant',
            cwe: rule.attribute,
            message: `${rule.attribute}: hardcoded or zero-initialized ${rule.cryptoKind} bytes.`,
            argument,
            source: argument,
          })
      }
    }
    if (securityName(method)) for (let i = 0; i < args.length; i++) this.predictable(args[i], node.arguments[i], method)
    return {
      ...combined,
      strings: undefined,
      unknown: true,
      weak: [...new Set([...(receiver.weak || []), ...(combined.weak || [])])],
    }
  }

  private refinement(test: CryptoNode | undefined, positive: boolean, env: Environment): Map<string, string[]> {
    if (!test) return new Map()
    if (test.type === 'UnaryExpression' && test.operator === '!') return this.refinement(test.argument, !positive, env)
    if (['BinaryExpression', 'LogicalExpression'].includes(test.type || '')) {
      const op = test.operator
      if (['&&', '||'].includes(op)) {
        const a = this.refinement(test.left, positive, env),
          b = this.refinement(test.right, positive, env)
        const conjunction = (op === '&&') === positive
        const result = new Map<string, string[]>()
        for (const key of new Set([...a.keys(), ...b.keys()])) {
          const left = a.get(key),
            right = b.get(key)
          if (conjunction)
            result.set(key, left && right ? left.filter((value) => right.includes(value)) : (left || right)!)
          else if (left && right) result.set(key, [...new Set([...left, ...right])])
        }
        return result
      }
    }
    if (!positive || test.type !== 'CallExpression') return new Map()
    const method = cryptoName(test.callee?.property)
    const receiverNode = test.callee?.object
    if (['equals', 'equalsIgnoreCase'].includes(method) && test.arguments?.length === 1) {
      let literal = receiverNode,
        subject = test.arguments[0]
      if (literal?.type !== 'Literal') {
        literal = test.arguments[0]
        subject = receiverNode
      }
      const name = cryptoName(subject)
      if (literal?.type === 'Literal' && literal.literalType === 'string' && env.has(name))
        return new Map([[name, [String(literal.value)]]])
    }
    if (method === 'contains' && test.arguments?.length === 1) {
      const value = this.evaluate(receiverNode, env)
      const key = cryptoName(test.arguments[0])
      if (value.collection?.length && env.has(key)) return new Map([[key, value.collection]])
    }
    return new Map()
  }

  private refine(test: CryptoNode | undefined, positive: boolean, env: Environment): void {
    for (const [key, strings] of this.refinement(test, positive, env)) {
      const value = env.get(key) || unknown()
      // Equality with a mutable field is not a stable proof at a later call.
      if (!key.includes('.')) env.set(key, { ...value, strings, unknown: false })
    }
  }

  private statement(node: CryptoNode | undefined, env: Environment): Flow {
    if (!node) return { env }
    if (node.type === 'FunctionDefinition' || node.type === 'ClassDefinition') return { env }
    if (['ScopedStatement', 'BlockStatement', 'Sequence'].includes(node.type || '')) {
      const originals = new Map(env)
      const declarations = (node.body || node.expressions || []).filter(
        (item: CryptoNode) => item.type === 'VariableDeclaration'
      )
      let flow: Flow = { env }
      for (const item of node.body || node.expressions || []) {
        flow = this.statement(item, flow.env)
        if (flow.exit) break
      }
      for (const declaration of declarations) {
        const name = cryptoName(declaration.id)
        if (originals.has(name)) flow.env.set(name, originals.get(name)!)
        else flow.env.delete(name)
      }
      return flow
    }
    if (node.type === 'IfStatement') {
      this.evaluate(node.test, env)
      const constant = bool(node.test)
      if (constant !== undefined) return this.statement(constant ? node.consequent : node.alternative, env)
      const yes = cloneEnv(env),
        no = cloneEnv(env)
      this.refine(node.test, true, yes)
      this.refine(node.test, false, no)
      const a = this.statement(node.consequent, yes),
        b = this.statement(node.alternative || node.alternate, no)
      if (a.exit && b.exit) return { env: mergeEnv(a.env, b.env), exit: a.exit === b.exit ? a.exit : 'return' }
      if (a.exit) return b
      if (b.exit) return a
      return { env: mergeEnv(a.env, b.env) }
    }
    if (['ReturnStatement', 'ThrowStatement'].includes(node.type || '')) {
      const value = this.evaluate(node.argument, env)
      if (node.type === 'ReturnStatement') this.predictable(value, node, cryptoName(this.fn?.id))
      return { env, exit: node.type === 'ReturnStatement' ? 'return' : 'throw' }
    }
    if (node.type === 'BreakStatement' || node.type === 'ContinueStatement')
      return { env, exit: node.type === 'BreakStatement' ? 'break' : 'continue' }
    if (
      [
        'WhileStatement',
        'ForStatement',
        'ForInStatement',
        'DoWhileStatement',
        'SwitchStatement',
        'TryStatement',
      ].includes(node.type || '')
    ) {
      // Unsupported joins cannot prove a dominating allowlist. Analyze possible bodies and merge with entry.
      const initial = cloneEnv(env)
      if (['WhileStatement', 'ForStatement', 'ForInStatement', 'DoWhileStatement'].includes(node.type || '')) {
        // A later iteration may see assignments after the sink. Widen all loop-carried writes first.
        walkCryptoAst(
          node,
          (child) => {
            if (child.type !== 'AssignmentExpression') return
            const key = cryptoName(child.left)
            if (!initial.has(key)) return
            const assigned = this.evaluate(child.right, cloneEnv(initial))
            initial.set(key, union(initial.get(key)!, assigned))
          },
          true
        )
      }
      const branches: Environment[] = [initial]
      for (const [key, child] of Object.entries(node)) {
        if (SKIP.has(key)) continue
        const items = Array.isArray(child) ? child : child?.type ? [child] : []
        for (const item of items) if (item?.type) branches.push(this.statement(item, cloneEnv(initial)).env)
      }
      return { env: branches.reduce(mergeEnv) }
    }
    if (node.type === 'SwitchCase') {
      let flow: Flow = { env }
      for (const item of node.consequent || node.body || []) {
        flow = this.statement(item, flow.env)
        if (flow.exit) break
      }
      return { env: flow.env }
    }
    this.evaluate(node, env)
    return { env }
  }

  private checkCallback(fn: CryptoNode, env: Environment): void {
    const name = cryptoName(fn.id)
    const anonymous = this.anonymousType(fn)
    const trust =
      name === 'checkServerTrusted' &&
      (anonymous === 'javax.net.ssl.X509TrustManager' ||
        anonymous === 'javax.net.ssl.X509ExtendedTrustManager' ||
        this.classIs(this.owner(fn), 'javax.net.ssl.X509TrustManager'))
    const hostname =
      (name === 'verify' || !name) &&
      (anonymous === 'javax.net.ssl.HostnameVerifier' || this.classIs(this.owner(fn), 'javax.net.ssl.HostnameVerifier'))
    if (!trust && !hostname) return
    const rule = this.rules.find((item) => item.cryptoKind === (trust ? 'trust' : 'hostname'))
    if (!rule) return
    const paths = this.callbackPaths(fn.body, [{ validated: false }], env)
    const noTrust = trust && paths.some((path) => path.exit !== 'throw' && !path.validated)
    const alwaysTrue =
      hostname && paths.length > 0 && paths.every((path) => path.exit === 'return' && path.value === true)
    if (noTrust || alwaysTrue)
      this.add({
        node: fn,
        functionNode: fn,
        rule,
        index: -1,
        safe: false,
        report: true,
        cwe: 'CWE-295',
        message: trust
          ? 'CWE-295: X509TrustManager has a successful path without certificate validation.'
          : 'CWE-295: HostnameVerifier unconditionally accepts every hostname.',
        source: fn,
      })
  }

  private callbackPaths(node: CryptoNode | undefined, paths: CallbackPath[], env: Environment): CallbackPath[] {
    if (!node) return paths
    const done = paths.filter((path) => path.exit)
    let live = paths.filter((path) => !path.exit)
    if (!live.length) return paths
    if (node.type === 'ScopedStatement' || node.type === 'Sequence') {
      const items = node.body || node.expressions || []
      for (const item of items) live = this.callbackPaths(item, live, env)
      // Expression-bodied lambda is represented as a one-expression ScopedStatement.
      if (!this.fn?.id && items.length === 1 && bool(items[0]) !== undefined)
        live = live.map((path) => ({ ...path, exit: 'return', value: bool(items[0]) }))
      return [...done, ...live]
    }
    if (node.type === 'ReturnStatement')
      return [...done, ...live.map((path) => ({ ...path, exit: 'return' as const, value: bool(node.argument) }))]
    if (node.type === 'ThrowStatement') return [...done, ...live.map((path) => ({ ...path, exit: 'throw' as const }))]
    if (node.type === 'IfStatement') {
      const constant = bool(node.test)
      if (constant !== undefined)
        return [...done, ...this.callbackPaths(constant ? node.consequent : node.alternative, live, env)]
      return [
        ...done,
        ...this.callbackPaths(
          node.consequent,
          live.map((path) => ({ ...path })),
          env
        ),
        ...this.callbackPaths(
          node.alternative || node.alternate,
          live.map((path) => ({ ...path })),
          env
        ),
      ]
    }
    if (node.type === 'TryStatement') {
      const body = this.callbackPaths(node.block || node.body, live, env)
      const handlers = node.handlers || (node.handler ? [node.handler] : node.catchClauses || [])
      const caught = handlers.flatMap((handler: CryptoNode) =>
        this.callbackPaths(
          handler.body,
          live.map((path) => ({ ...path })),
          env
        )
      )
      let combined = handlers.length ? [...body.filter((path) => path.exit !== 'throw'), ...caught] : body
      const finalizer = node.finalizer || node.finallyBlock
      if (finalizer)
        combined = combined.flatMap((path) =>
          this.callbackPaths(finalizer, [{ validated: path.validated }], env).map((last) =>
            last.exit ? last : { ...path, validated: last.validated }
          )
        )
      return [...done, ...combined]
    }
    if (['WhileStatement', 'ForStatement', 'DoWhileStatement', 'SwitchStatement'].includes(node.type || ''))
      return [...done, ...live] // zero iterations / unmatched cases cannot prove validation
    let significantCall = false
    walkCryptoAst(
      node,
      (child) => {
        if (child.type !== 'CallExpression') return
        const method = cryptoName(child.callee?.property)
        const receiver = cryptoName(child.callee?.object)
        const logging =
          /^(print|println|printf|trace|debug|info|warn|error)$/.test(method) &&
          (receiver === 'System.out' || receiver === 'System.err' || /^(log|logger)$/i.test(receiver))
        if (!logging) significantCall = true
      },
      true
    )
    // Unknown validation helpers are outside the no-op proof; throwing/delegating implementations stay quiet.
    if (significantCall) live = live.map((path) => ({ ...path, validated: true }))
    return [...done, ...live]
  }
}

interface CallbackPath {
  validated: boolean
  exit?: 'return' | 'throw'
  value?: boolean
}
