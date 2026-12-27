/** A deliberately local, import-proven Python UAST security-policy analysis. */
export interface PythonNode {
  type: string
  [key: string]: any
}

export const CHECKER_ID = 'taint_flow_python_crypto_xml_guard'

export interface CryptoXmlRule {
  id: string
  family: 'tls' | 'jwt' | 'xml' | 'hash' | 'cipher'
  cwe: string
  message: string
  calls: string[]
}

export const DEFAULT_RULE_CONFIG = [
  {
    checkerIds: [CHECKER_ID],
    cryptoXmlRules: [
      {
        id: 'python-disabled-tls-verification',
        family: 'tls',
        cwe: 'CWE-295',
        message: 'TLS certificate or hostname verification is disabled.',
        calls: [
          'requests.get',
          'requests.post',
          'requests.put',
          'requests.delete',
          'requests.request',
          'requests.Session.get',
          'requests.Session.post',
          'requests.Session.put',
          'requests.Session.delete',
          'requests.Session.request',
          'requests.sessions.Session.get',
          'requests.sessions.Session.post',
          'requests.sessions.Session.put',
          'requests.sessions.Session.delete',
          'requests.sessions.Session.request',
          'httpx.get',
          'httpx.post',
          'httpx.Client',
          'httpx.AsyncClient',
          'httpx.Client.get',
          'httpx.Client.post',
          'httpx.Client.request',
          'httpx.AsyncClient.get',
          'httpx.AsyncClient.post',
          'httpx.AsyncClient.request',
          'aiohttp.ClientSession',
          'aiohttp.ClientSession.get',
          'aiohttp.ClientSession.post',
          'aiohttp.ClientSession.request',
          'ssl._create_unverified_context',
          'ssl.SSLContext.check_hostname',
          'ssl.SSLContext.verify_mode',
        ],
      },
      {
        id: 'python-jwt-verification-bypass',
        family: 'jwt',
        cwe: 'CWE-347',
        message:
          'JWT verification lacks an explicit trusted algorithm allowlist or uses unverified claims for authorization.',
        calls: ['jwt.decode', 'jwt.api_jwt.decode', 'jwt.get_unverified_header'],
      },
      {
        id: 'python-untrusted-xml-parser',
        family: 'xml',
        cwe: 'CWE-611',
        message: 'XML parsing lacks explicit entity and network restrictions for untrusted input.',
        calls: [
          'lxml.etree.parse',
          'lxml.etree.fromstring',
          'lxml.etree.XMLParser',
          'xml.sax.parseString',
          'xml.dom.pulldom.parseString',
          'xml.etree.ElementTree.fromstring',
          'xml.etree.ElementTree.parse',
        ],
      },
      {
        id: 'python-weak-security-hash',
        family: 'hash',
        cwe: 'CWE-328',
        message: 'MD5 or SHA-1 is used without an explicit usedforsecurity=False exemption.',
        calls: ['hashlib.md5', 'hashlib.sha1', 'hashlib.new'],
      },
      {
        id: 'python-weak-cipher',
        family: 'cipher',
        cwe: 'CWE-327',
        message: 'A legacy cipher or AES ECB mode is used.',
        calls: [
          'Crypto.Cipher.DES.new',
          'Crypto.Cipher.ARC4.new',
          'Crypto.Cipher.Blowfish.new',
          'Crypto.Cipher.AES.new',
        ],
      },
    ] as CryptoXmlRule[],
  },
]

type Scalar = string | number | boolean | null
type Value =
  | { kind: 'unknown' }
  | { kind: 'scalar'; value: Scalar }
  | { kind: 'path'; name: string }
  | { kind: 'container'; entries: Map<string, Value>; sequence: boolean; complete: boolean }
  | { kind: 'instance'; name: string; options: Map<string, Value> }
  | { kind: 'unverified'; origin: PythonNode; name: string }
  | { kind: 'union'; values: Value[] }

type Environment = Map<string, Value>
const UNKNOWN: Value = { kind: 'unknown' }
const scalar = (value: Scalar): Value => ({ kind: 'scalar', value })
const pathValue = (name: string): Value => ({ kind: 'path', name })
const alternatives = (value: Value): Value[] => (value.kind === 'union' ? value.values.flatMap(alternatives) : [value])
const possible = (value: Value, predicate: (item: Value) => boolean): boolean => alternatives(value).some(predicate)
const certain = (value: Value, predicate: (item: Value) => boolean): boolean => alternatives(value).every(predicate)
const equals = (value: Value, expected: Scalar): boolean =>
  certain(value, (item) => item.kind === 'scalar' && item.value === expected)
const mayEqual = (value: Value, expected: Scalar): boolean =>
  possible(value, (item) => item.kind === 'scalar' && item.value === expected)
const hasPath = (value: Value, name: string): boolean =>
  possible(value, (item) => item.kind === 'path' && item.name === name)

function union(values: Value[]): Value {
  const unique = [...new Set(values.flatMap(alternatives))]
  return unique.length === 1 ? unique[0] : { kind: 'union', values: unique }
}

function property(value: Value, key: string): Value {
  return union(
    alternatives(value).map((item) => {
      if (item.kind === 'container') return item.entries.get(key) ?? UNKNOWN
      if (item.kind === 'path' || item.kind === 'instance') return pathValue(`${item.name}.${key}`)
      if (item.kind === 'unverified') return item
      return UNKNOWN
    })
  )
}

/** Clone references together: aliases stay aliases, but separate paths cannot mutate one another. */
function cloneEnvironment(env: Environment): Environment {
  const seen = new Map<Value, Value>()
  const clone = (value: Value): Value => {
    const previous = seen.get(value)
    if (previous) return previous
    if (value.kind === 'container') {
      const result: Value = { ...value, entries: new Map() }
      seen.set(value, result)
      for (const [key, entry] of value.entries) result.entries.set(key, clone(entry))
      return result
    }
    if (value.kind === 'instance') {
      const result: Value = { ...value, options: new Map() }
      seen.set(value, result)
      for (const [key, entry] of value.options) result.options.set(key, clone(entry))
      return result
    }
    if (value.kind === 'union') return union(value.values.map(clone))
    return value
  }
  return new Map([...env].map(([name, value]) => [name, clone(value)]))
}

function mergeEnvironments(target: Environment, paths: Environment[]): void {
  for (const name of new Set(paths.flatMap((env) => [...env.keys()]))) {
    target.set(name, union(paths.map((env) => env.get(name) ?? UNKNOWN)))
  }
}

function children(node: PythonNode): PythonNode[] {
  return Object.entries(node).flatMap(([key, value]) => {
    if (['loc', '_meta', 'parent', 'varType', 'returnType'].includes(key)) return []
    const values = Array.isArray(value) ? value : [value]
    return values.filter((item) => item && typeof item === 'object' && typeof item.type === 'string')
  })
}

export interface CryptoXmlFinding {
  node: PythonNode
  rule: CryptoXmlRule
  callee: string
}

/** Walk every syntactic function, without depending on symbolic entrypoint discovery or executing Python. */
export function scanPythonCryptoXml(
  root: PythonNode,
  rules = DEFAULT_RULE_CONFIG[0].cryptoXmlRules
): CryptoXmlFinding[] {
  const findings: CryptoXmlFinding[] = []
  const seen = new Map<PythonNode, Set<string>>()
  const report = (node: PythonNode, rule: CryptoXmlRule, callee: string): void => {
    const ids = seen.get(node) ?? new Set<string>()
    if (ids.has(rule.id)) return
    ids.add(rule.id)
    seen.set(node, ids)
    findings.push({ node, rule, callee })
  }
  const matchingRules = (name: string, family?: CryptoXmlRule['family']): CryptoXmlRule[] =>
    rules.filter((rule) => (!family || rule.family === family) && rule.calls.includes(name))
  const authorization = (value: Value, node: PythonNode): void => {
    for (const item of alternatives(value)) {
      if (item.kind !== 'unverified') continue
      for (const rule of matchingRules(item.name, 'jwt')) report(node, rule, item.name)
    }
  }
  const keyOf = (node: PythonNode, env: Environment): string | undefined => {
    const value = evaluate(node, env)
    return value.kind === 'scalar' ? String(value.value) : undefined
  }
  const setTarget = (node: PythonNode | undefined, value: Value, env: Environment, owner: PythonNode): void => {
    if (!node) return
    if (node.type === 'Identifier') {
      env.set(node.name, value)
    } else if (node.type === 'MemberAccess') {
      const object = evaluate(node.object, env)
      const key = node.computed ? keyOf(node.property, env) : node.property?.name
      for (const item of alternatives(object)) {
        if (item.kind === 'container') {
          if (key !== undefined) item.entries.set(key, value)
          else item.complete = false
        }
        if (item.kind !== 'instance' || key === undefined) continue
        item.options.set(key, value)
        if (item.name !== 'ssl.SSLContext') continue
        const name = `${item.name}.${key}`
        if (
          (key === 'check_hostname' && mayEqual(value, false)) ||
          (key === 'verify_mode' && (hasPath(value, 'ssl.CERT_NONE') || mayEqual(value, 0)))
        ) {
          for (const rule of matchingRules(name, 'tls')) report(owner, rule, name)
        }
      }
    } else if (node.type === 'TupleExpression') {
      node.elements?.forEach((element: PythonNode, index: number) =>
        setTarget(element, property(value, String(index)), env, owner)
      )
    }
  }
  const readArguments = (node: PythonNode, env: Environment): { positional: Value[]; keywords: Map<string, Value> } => {
    const positional: Value[] = []
    const keywords = new Map<string, Value>()
    for (const arg of node.arguments ?? []) {
      if (arg.type === 'VariableDeclaration') {
        keywords.set(arg.id?.name, evaluate(arg.init, env))
      } else if (arg.type === 'SpreadElement') {
        const value = evaluate(arg.argument, env)
        if (value.kind === 'container' && !value.sequence) {
          for (const [key, entry] of value.entries) keywords.set(key, entry)
        } else {
          // Unknown unpacking cannot establish a safe guard.
          keywords.set('*', UNKNOWN)
        }
      } else {
        positional.push(evaluate(arg, env))
      }
    }
    return { positional, keywords }
  }
  const safeParser = (value: Value): boolean =>
    certain(
      value,
      (item) =>
        item.kind === 'instance' &&
        item.name === 'lxml.etree.XMLParser' &&
        equals(item.options.get('resolve_entities') ?? UNKNOWN, false) &&
        equals(item.options.get('no_network') ?? UNKNOWN, true) &&
        !possible(
          item.options.get('load_dtd') ?? scalar(false),
          (option) => option.kind !== 'scalar' || option.value !== false
        )
    )
  const safeAlgorithms = (value: Value): boolean =>
    certain(
      value,
      (item) =>
        item.kind === 'container' &&
        item.sequence &&
        item.complete &&
        item.entries.size > 0 &&
        [...item.entries.values()].every((algorithm) =>
          certain(
            algorithm,
            (entry) =>
              entry.kind === 'scalar' &&
              typeof entry.value === 'string' &&
              entry.value.trim().length > 0 &&
              entry.value.toLowerCase() !== 'none'
          )
        )
    )
  const call = (node: PythonNode, env: Environment): Value => {
    const callee = evaluate(node.callee, env)
    const { positional, keywords } = readArguments(node, env)
    const arg = (name: string, index?: number): Value =>
      keywords.get(name) ?? (index === undefined ? undefined : positional[index]) ?? UNKNOWN
    const supplied = (name: string, index: number): boolean =>
      keywords.has(name) || positional.length > index || keywords.has('*')
    const verificationEnabled = (): boolean => {
      if (supplied('verify', 4) && !equals(arg('verify', 4), true)) return false
      if (!supplied('options', 3)) return true
      return certain(
        arg('options', 3),
        (item) =>
          (item.kind === 'scalar' && item.value === null) ||
          (item.kind === 'container' &&
            item.complete &&
            (!item.entries.has('verify_signature') || equals(item.entries.get('verify_signature')!, true)))
      )
    }
    const returned: Value[] = []
    for (const target of alternatives(callee)) {
      if (target.kind === 'unverified') {
        returned.push(target)
        continue
      }
      if (target.kind !== 'path') continue
      const name = target.name
      for (const rule of matchingRules(name)) {
        let unsafe = false
        if (rule.family === 'tls') {
          unsafe =
            name === 'ssl._create_unverified_context' ||
            mayEqual(arg(name.startsWith('aiohttp.') ? 'ssl' : 'verify'), false)
        } else if (rule.family === 'jwt' && name !== 'jwt.get_unverified_header') {
          unsafe = !verificationEnabled() || !safeAlgorithms(arg('algorithms', 2))
        } else if (rule.family === 'xml') {
          if (name.endsWith('.XMLParser')) {
            const parser: Value = { kind: 'instance', name, options: keywords }
            unsafe = !safeParser(parser)
          } else if (name.startsWith('lxml.')) {
            unsafe =
              !safeParser(arg('parser', 1)) &&
              (name.endsWith('.parse') || !certain(arg('text', 0), (item) => item.kind === 'scalar'))
          } else {
            // A fixed filename still names external content; only fixed inline XML is exempt.
            unsafe =
              name.endsWith('.parse') ||
              !certain(arg(name.endsWith('.fromstring') ? 'text' : 'string', 0), (item) => item.kind === 'scalar')
          }
        } else if (rule.family === 'hash') {
          const weak =
            name !== 'hashlib.new' ||
            possible(
              arg('name', 0),
              (item) =>
                item.kind === 'scalar' &&
                typeof item.value === 'string' &&
                ['md5', 'sha1'].includes(item.value.toLowerCase())
            )
          unsafe = weak && !equals(arg('usedforsecurity'), false)
        } else if (rule.family === 'cipher') {
          unsafe =
            name !== 'Crypto.Cipher.AES.new' ||
            hasPath(arg('mode', 1), 'Crypto.Cipher.AES.MODE_ECB') ||
            mayEqual(arg('mode', 1), 1)
        }
        if (unsafe) report(node, rule, name)
      }
      if (['jwt.get_unverified_header', 'jwt.decode', 'jwt.api_jwt.decode'].includes(name)) {
        const unverified =
          name === 'jwt.get_unverified_header' || !verificationEnabled() || !safeAlgorithms(arg('algorithms', 2))
        returned.push(unverified ? { kind: 'unverified', origin: node, name } : UNKNOWN)
      } else if (
        [
          'requests.Session',
          'requests.sessions.Session',
          'httpx.Client',
          'httpx.AsyncClient',
          'aiohttp.ClientSession',
          'lxml.etree.XMLParser',
          'ssl.SSLContext',
          'ssl.create_default_context',
          'ssl._create_unverified_context',
        ].includes(name)
      ) {
        returned.push({ kind: 'instance', name: name.startsWith('ssl.') ? 'ssl.SSLContext' : name, options: keywords })
      }
    }
    const authorizationName = node.callee?.type === 'Identifier' ? node.callee.name : node.callee?.property?.name
    if (/^(authorize|is_authorized|has_permission|allow_access|grant_access)$/.test(authorizationName ?? '')) {
      for (const value of [...positional, ...keywords.values()]) authorization(value, node)
    }
    // Mutating a known list/dictionary must never leave a stale safe allowlist/options map.
    if (node.callee?.type === 'MemberAccess') {
      const receiver = evaluate(node.callee.object, env)
      for (const value of alternatives(receiver)) {
        if (value.kind !== 'container') continue
        const method = node.callee.property?.name
        if (method === 'append' && positional[0]) value.entries.set(String(value.entries.size), positional[0])
        else if (method === 'update' && positional[0]?.kind === 'container') {
          for (const [key, entry] of positional[0].entries) value.entries.set(key, entry)
          value.complete = value.complete && positional[0].complete
        } else if (!['get', 'keys', 'values', 'items', 'copy'].includes(method)) value.complete = false
      }
    }
    return returned.length ? union(returned) : UNKNOWN
  }
  function evaluate(node: PythonNode | undefined | null, env: Environment): Value {
    if (!node) return UNKNOWN
    switch (node.type) {
      case 'Identifier':
        return env.get(node.name) ?? UNKNOWN
      case 'Literal':
        return scalar(node.value)
      case 'ImportExpression': {
        const imported = node.imported?.name ?? node.imported?.value
        const from = node.from?.value
        return typeof imported === 'string' && imported !== '*'
          ? pathValue(from ? `${from}.${imported}` : imported)
          : UNKNOWN
      }
      case 'MemberAccess': {
        const object = evaluate(node.object, env)
        const key = node.computed ? keyOf(node.property, env) : node.property?.name
        return key === undefined ? UNKNOWN : property(object, key)
      }
      case 'ObjectExpression': {
        const entries = new Map<string, Value>()
        let complete = true
        let sequence = true
        for (const entry of node.properties ?? []) {
          const key = entry.type === 'ObjectProperty' ? keyOf(entry.key, env) : undefined
          if (key === undefined) {
            complete = false
            continue
          }
          sequence = sequence && entry.key?.type === 'Literal' && typeof entry.key.value === 'number'
          entries.set(key, evaluate(entry.value, env))
        }
        return { kind: 'container', entries, complete, sequence }
      }
      case 'TupleExpression':
      case 'ArrayExpression':
        return {
          kind: 'container',
          entries: new Map(
            (node.elements ?? []).map((item: PythonNode, index: number) => [String(index), evaluate(item, env)])
          ),
          sequence: true,
          complete: true,
        }
      case 'CallExpression':
      case 'NewExpression':
        return call(node, env)
      case 'AssignmentExpression': {
        const value = node.operator === '=' ? evaluate(node.right, env) : UNKNOWN
        setTarget(node.left, value, env, node)
        return value
      }
      case 'VariableDeclaration': {
        let value = evaluate(node.init, env)
        // Python's `import a.b` binds a, while `import a.b as c` binds a.b to c.
        if (
          node.init?.type === 'ImportExpression' &&
          !node.init.from &&
          value.kind === 'path' &&
          node.id?.name === value.name.split('.')[0]
        )
          value = pathValue(node.id.name)
        setTarget(node.id, value, env, node)
        return value
      }
      case 'UnaryExpression':
      case 'UnaryOperation': {
        const value = evaluate(node.argument ?? node.expression, env)
        if (['!', 'not'].includes(node.operator) && value.kind === 'scalar' && typeof value.value === 'boolean')
          return scalar(!value.value)
        return value.kind === 'unverified' ? value : UNKNOWN
      }
      case 'ConditionalExpression': {
        authorization(evaluate(node.test, env), node.test)
        const left = cloneEnvironment(env)
        const right = cloneEnvironment(env)
        const value = union([evaluate(node.consequent, left), evaluate(node.alternative, right)])
        mergeEnvironments(env, [left, right])
        return value
      }
      default: {
        const values = children(node).map((child) => evaluate(child, env))
        const unverified = values.flatMap(alternatives).filter((value) => value.kind === 'unverified')
        return unverified.length ? union(unverified) : UNKNOWN
      }
    }
  }
  const boundNames = (node: PythonNode, result = new Set<string>()): Set<string> => {
    const target =
      node.type === 'AssignmentExpression'
        ? node.left
        : ['VariableDeclaration', 'FunctionDefinition', 'ClassDefinition'].includes(node.type)
          ? node.id
          : undefined
    const add = (item: PythonNode | undefined): void => {
      if (item?.type === 'Identifier') result.add(item.name)
      if (item?.type === 'TupleExpression') item.elements?.forEach(add)
    }
    add(target)
    if (!['FunctionDefinition', 'ClassDefinition'].includes(node.type)) {
      for (const child of children(node)) {
        // Keyword arguments are declarations in UAST, but never introduce Python locals.
        if (['CallExpression', 'NewExpression'].includes(node.type)) break
        boundNames(child, result)
      }
    }
    return result
  }
  function walk(node: PythonNode | undefined | null, env: Environment, functionName = ''): void {
    if (!node) return
    if (['CompileUnit', 'ScopedStatement', 'BlockStatement', 'Sequence'].includes(node.type)) {
      // Analyze function bodies after the surrounding block, so later module imports are visible.
      const deferred: PythonNode[] = []
      for (const child of node.body ?? node.expressions ?? []) {
        if (child.type === 'FunctionDefinition') {
          env.set(child.id?.name, UNKNOWN)
          deferred.push(child)
        } else walk(child, env, functionName)
      }
      for (const child of deferred) walk(child, env, child.id?.name ?? '')
    } else if (node.type === 'FunctionDefinition') {
      const local = cloneEnvironment(env)
      for (const name of boundNames(node.body)) local.set(name, UNKNOWN)
      for (const parameter of node.parameters ?? []) {
        evaluate(parameter.init, env)
        if (parameter.id?.name) local.set(parameter.id.name, UNKNOWN)
      }
      walk(node.body, local, node.id?.name ?? '')
    } else if (node.type === 'ClassDefinition') {
      env.set(node.id?.name, UNKNOWN)
      walk({ type: 'ScopedStatement', body: node.body }, cloneEnvironment(env))
    } else if (node.type === 'IfStatement' || node.type === 'WhileStatement') {
      authorization(evaluate(node.test, env), node.test)
      const left = cloneEnvironment(env)
      const right = cloneEnvironment(env)
      walk(node.consequent ?? node.body, left, functionName)
      walk(node.alternative, right, functionName)
      mergeEnvironments(env, [left, right])
    } else if (['ForStatement', 'ForEachStatement', 'TryStatement'].includes(node.type)) {
      const initial = cloneEnvironment(env)
      const paths = children(node).map((child) => {
        const branch = cloneEnvironment(env)
        walk(child, branch, functionName)
        return branch
      })
      mergeEnvironments(env, [initial, ...paths])
    } else if (node.type === 'ReturnStatement') {
      const value = evaluate(node.argument, env)
      if (/^(authorize|is_authorized|has_permission|allow_access|grant_access)$/.test(functionName))
        authorization(value, node)
    } else if (node.type === 'ExpressionStatement') evaluate(node.expression, env)
    else evaluate(node, env)
  }
  walk(root, new Map())
  return findings
}
