/** Import-resolved, intraprocedural Go crypto/deserialization policy over real UAST. */
export interface GoNode {
  type: string
  name?: string
  value?: string | number
  operator?: string
  id?: GoNode
  init?: GoNode
  varType?: GoNode
  element?: GoNode
  object?: GoNode
  property?: GoNode
  callee?: GoNode
  argument?: GoNode
  arguments?: GoNode[]
  left?: GoNode
  right?: GoNode
  expressions?: GoNode[]
  elements?: GoNode[]
  parameters?: GoNode[]
  body?: GoNode | GoNode[]
  test?: GoNode
  consequent?: GoNode
  alternative?: GoNode
  loc?: {
    sourcefile: string
    start: { line: number; column?: number }
    end: { line: number; column?: number }
  }
  [key: string]: unknown
}

export interface GoCryptoDeserPolicy {
  weakCiphers: string[]
  weakHashes: string[]
  randomFunctions: string[]
  legacyTLSVersions: string[]
  decoderConstructors: string[]
  securityNames: string[]
  maxDecodeBytes: number
  authenticationGuards: Array<{ function: string; payloadArgument: number }>
  nonSecurityFunctions: Array<{ name: string; reason: string }>
}

export const GO_CRYPTO_DESER_CHECKER_ID = 'taint_flow_go_crypto_deser_guard'

// Keep this fallback identical to the example rule file. Tests compare the whole policy.
export const DEFAULT_GO_CRYPTO_DESER_POLICY: GoCryptoDeserPolicy = {
  weakCiphers: ['crypto/des.NewCipher', 'crypto/des.NewTripleDESCipher', 'crypto/rc4.NewCipher'],
  weakHashes: ['crypto/md5.New', 'crypto/md5.Sum', 'crypto/sha1.New', 'crypto/sha1.Sum'],
  randomFunctions: ['math/rand.Int', 'math/rand.Intn', 'math/rand.Int63', 'math/rand.Read', 'math/rand.New'],
  legacyTLSVersions: ['crypto/tls.VersionSSL30', 'crypto/tls.VersionTLS10', 'crypto/tls.VersionTLS11'],
  decoderConstructors: ['encoding/gob.NewDecoder'],
  securityNames: ['token', 'secret', 'key', 'nonce', 'password', 'salt', 'otp', 'session', 'csrf', 'credential'],
  maxDecodeBytes: 1048576,
  authenticationGuards: [{ function: 'crypto/ed25519.Verify', payloadArgument: 1 }],
  nonSecurityFunctions: [],
}

export function getGoCryptoDeserPolicy(input?: unknown): GoCryptoDeserPolicy {
  if (input === undefined) return JSON.parse(JSON.stringify(DEFAULT_GO_CRYPTO_DESER_POLICY))
  const policy = input as GoCryptoDeserPolicy
  const stringLists = [
    'weakCiphers',
    'weakHashes',
    'randomFunctions',
    'legacyTLSVersions',
    'decoderConstructors',
    'securityNames',
  ] as const
  if (
    !policy ||
    stringLists.some((key) => !Array.isArray(policy[key]) || policy[key].some((s) => typeof s !== 'string' || !s)) ||
    !Number.isSafeInteger(policy.maxDecodeBytes) ||
    policy.maxDecodeBytes <= 0 ||
    !Array.isArray(policy.authenticationGuards) ||
    policy.authenticationGuards.some(
      (g) =>
        !g ||
        typeof g.function !== 'string' ||
        !g.function ||
        !Number.isInteger(g.payloadArgument) ||
        g.payloadArgument < 0
    ) ||
    !Array.isArray(policy.nonSecurityFunctions) ||
    policy.nonSecurityFunctions.some(
      (g) => !g || typeof g.name !== 'string' || !g.name || typeof g.reason !== 'string' || !g.reason.trim()
    )
  ) {
    throw new Error('Invalid goCryptoDeserGuard policy: provide a complete policy; policy boundaries require a reason')
  }
  return JSON.parse(JSON.stringify(policy))
}

export interface GoCryptoDeserDiagnostic {
  cwe: 'CWE-327' | 'CWE-328' | 'CWE-330' | 'CWE-502'
  node: GoNode
  source?: GoNode
  rule: string
  message: string
}

interface InputSource {
  key: string
  node: GoNode
  bounded: boolean
}

interface Fact {
  api?: string
  kind?: 'request' | 'network' | 'tls' | 'generator' | 'decoder'
  label?: string
  sources?: InputSource[]
  random?: GoNode[]
  concrete?: boolean
  interfaceDestination?: boolean
  number?: number
  whenTrue?: string[]
  whenFalse?: string[]
}

interface Environment {
  values: Map<string, Fact>
  authenticated: Set<string>
  declarations: Set<string>
  security: boolean
  nonSecurity: boolean
  stopped: boolean
}

function asNode(value: unknown): GoNode | undefined {
  return value && typeof value === 'object' && typeof (value as GoNode).type === 'string'
    ? (value as GoNode)
    : undefined
}

function children(node: GoNode): GoNode[] {
  return Object.entries(node).flatMap(([key, value]) => {
    if (['parent', 'loc', '_meta', 'varType', 'returnType', 'id'].includes(key)) return []
    return (Array.isArray(value) ? value : [value]).map(asNode).filter((n): n is GoNode => !!n)
  })
}

function pathName(node?: GoNode): string {
  if (node?.type === 'Identifier') return node.name || ''
  if (node?.type === 'MemberAccess') return pathName(node.object) + '.' + (node.property?.name || '')
  if (node?.type === 'ReferenceExpression' || node?.type === 'PointerType')
    return pathName(node.argument || node.element)
  return ''
}

function copyEnvironment(env: Environment): Environment {
  return {
    ...env,
    values: new Map(env.values),
    authenticated: new Set(env.authenticated),
    declarations: new Set(),
    stopped: false,
  }
}

function joinFacts(a: Fact = {}, b: Fact = {}): Fact {
  const sources = new Map<string, InputSource>()
  for (const source of [...(a.sources || []), ...(b.sources || [])]) {
    const previous = sources.get(source.key)
    sources.set(source.key, { ...source, bounded: source.bounded && (previous?.bounded ?? true) })
  }
  return {
    api: a.api === b.api ? a.api : undefined,
    kind: a.kind === b.kind ? a.kind : undefined,
    label: a.label === b.label ? a.label : undefined,
    concrete: a.concrete === true && b.concrete === true,
    interfaceDestination: a.interfaceDestination || b.interfaceDestination,
    number: a.number === b.number ? a.number : undefined,
    sources: [...sources.values()],
    random: [...new Set([...(a.random || []), ...(b.random || [])])],
    whenTrue: (a.whenTrue || []).filter((key) => b.whenTrue?.includes(key)),
    whenFalse: (a.whenFalse || []).filter((key) => b.whenFalse?.includes(key)),
  }
}

/** This walker does not execute Go or follow arbitrary callees. Facts are local and path conservative. */
export function scanGoCryptoDeser(unit: GoNode, policy = getGoCryptoDeserPolicy()): GoCryptoDeserDiagnostic[] {
  const diagnostics = new Map<string, GoCryptoDeserDiagnostic>()
  const base: Environment = {
    values: new Map(),
    authenticated: new Set(),
    declarations: new Set(),
    security: false,
    nonSecurity: false,
    stopped: false,
  }

  function report(
    cwe: GoCryptoDeserDiagnostic['cwe'],
    node: GoNode,
    rule: string,
    message: string,
    source?: GoNode
  ): void {
    if (!node.loc?.sourcefile || !node.loc.start?.line) return
    const key = [
      cwe,
      rule,
      node.loc.sourcefile,
      node.loc.start.line,
      node.loc.start.column,
      node.loc.end.line,
      node.loc.end.column,
    ].join(':')
    diagnostics.set(key, { cwe, node, rule, message: cwe + ': ' + message, source })
  }

  function sensitive(name: string): boolean {
    const words = name
      .replace(/([a-z0-9])([A-Z])/g, '$1_$2')
      .replace(/([A-Z])([A-Z][a-z])/g, '$1_$2')
      .toLowerCase()
      .split(/[^a-z0-9]+/)
    return words.some(
      (word) =>
        policy.securityNames.includes(word) || (word.endsWith('s') && policy.securityNames.includes(word.slice(0, -1)))
    )
  }

  function markRandom(fact: Fact, env: Environment, name = ''): void {
    if (env.nonSecurity || !(env.security || sensitive(name))) return
    for (const origin of fact.random || []) {
      report(
        'CWE-330',
        origin,
        'math/rand',
        'Predictable math/rand output used for security material; use crypto/rand.'
      )
    }
  }

  function apiOf(node: GoNode | undefined, env: Environment): string | undefined {
    if (node?.type === 'Identifier') return env.values.get(node.name || '')?.api
    if (node?.type === 'MemberAccess') {
      const parent = apiOf(node.object, env)
      return parent ? parent + '.' + node.property?.name : undefined
    }
    if (node?.type === 'PointerType') return apiOf(node.element, env)
    return undefined
  }

  function typed(node: GoNode | undefined, env: Environment, label: string): Fact {
    if (!node) return {}
    if (node.type === 'PointerType') return typed(node.element, env, label)
    const api = apiOf(node, env)
    if (api === 'net/http.Request') return { kind: 'request', label }
    if (api && /^net\.(Conn|TCPConn|UDPConn)$/.test(api)) {
      return { kind: 'network', sources: [{ key: label, node, bounded: false }] }
    }
    if (api === 'crypto/tls.Config') return { kind: 'tls' }
    // Named/struct/scalar/array destinations are concrete; interfaces and dynamic types are not.
    const interfaceType =
      node.type === 'InterfaceType' ||
      node.type === 'DynamicType' ||
      (node.type === 'Identifier' && ['any', 'interface{}'].includes(node.name || '')) ||
      (node.type === 'Identifier' && interfaceTypes.has(node.name || ''))
    const primitive =
      node.type === 'Identifier' &&
      /^(bool|string|byte|rune|u?int(8|16|32|64)?|uintptr|float(32|64)|complex(64|128))$/.test(node.name || '')
    const localStruct = node.type === 'Identifier' && concreteTypes.has(node.name || '')
    const array = node.type === 'ArrayType' && typed(node.element, env, label).concrete === true
    return {
      concrete: !interfaceType && (primitive || localStruct || array),
      interfaceDestination: interfaceType || undefined,
    }
  }

  function bind(target: GoNode | undefined, value: Fact, env: Environment, declaration = false): void {
    if (!target) return
    if (target.type === 'TupleExpression') {
      for (const item of target.elements || []) bind(item, value, env, declaration)
      return
    }
    const key = pathName(target)
    if (!key || key === '_') return
    markRandom(value, env, key)
    if (declaration) env.declarations.add(key)
    const interfaceDestination =
      value.interfaceDestination || (!declaration && env.values.get(key)?.interfaceDestination)
    env.values.set(key, interfaceDestination ? { ...value, concrete: false, interfaceDestination: true } : value)
  }

  function mergePaths(env: Environment, yes: Environment, no: Environment): void {
    const live = [yes, no].filter((branch) => !branch.stopped)
    if (!live.length) {
      env.stopped = true
      return
    }
    for (const key of env.values.keys()) {
      const first = live[0].values.get(key) || {}
      env.values.set(key, live.length === 1 ? first : joinFacts(first, live[1].values.get(key)))
    }
    env.authenticated = new Set([...live[0].authenticated].filter((key) => live.every((b) => b.authenticated.has(key))))
  }

  function block(node: GoNode | GoNode[] | undefined, env: Environment): Fact {
    const list = Array.isArray(node)
      ? node
      : node?.type === 'ScopedStatement' || node?.type === 'BlockStatement'
        ? node.body
        : node
          ? [node]
          : []
    if (!Array.isArray(list)) return expression(asNode(list), env)
    const local = copyEnvironment(env)
    let last: Fact = {}
    for (const item of list) {
      if (local.stopped) break
      last = expression(item, local)
    }
    for (const key of env.values.keys()) {
      if (!local.declarations.has(key)) env.values.set(key, local.values.get(key) || {})
    }
    env.authenticated = local.authenticated
    env.stopped = local.stopped
    return last
  }

  function conditional(node: GoNode, env: Environment): Fact {
    const condition = expression(node.test, env)
    const yes = copyEnvironment(env)
    const no = copyEnvironment(env)
    for (const key of condition.whenTrue || []) yes.authenticated.add(key)
    for (const key of condition.whenFalse || []) no.authenticated.add(key)
    const a = block(node.consequent, yes)
    const b = block(node.alternative, no)
    mergePaths(env, yes, no)
    return joinFacts(a, b)
  }

  function call(node: GoNode, env: Environment): Fact {
    const callee = node.callee
    const receiver = callee?.type === 'MemberAccess' ? expression(callee.object, env) : {}
    const api = apiOf(callee, env)
    const args = (node.arguments || []).map((arg) => expression(arg, env))
    const method = callee?.property?.name || callee?.name || ''
    if (api && policy.weakCiphers.includes(api))
      report('CWE-327', node, api, 'Weak cipher ' + api + '; use authenticated modern encryption.')
    if (api && policy.weakHashes.includes(api))
      report('CWE-328', node, api, 'Weak hash ' + api + '; use SHA-256 or SHA-512 for cryptographic hashing.')

    const isRandom =
      (api && policy.randomFunctions.includes(api)) ||
      (receiver.kind === 'generator' && policy.randomFunctions.includes('math/rand.' + method))
    if (isRandom) {
      const value: Fact = {
        random: [...(receiver.random || []), node],
        concrete: true,
        kind: method === 'New' ? 'generator' : undefined,
      }
      markRandom(value, env, (node.arguments || []).map(pathName).join('_'))
      if (method === 'Read') bind(node.arguments?.[0], { ...args[0], random: value.random }, env)
      return value
    }
    // A standard strong API never inherits a similarly named weak random import.
    if (api === 'crypto/rand.Read') {
      bind(node.arguments?.[0], { concrete: true }, env)
      return {}
    }
    if (api === 'crypto/rand.Int') return { concrete: true }

    if (api && policy.decoderConstructors.includes(api)) return { ...args[0], kind: 'decoder' }
    if (receiver.kind === 'decoder' && method === 'Decode') {
      const sources = receiver.sources || []
      const authenticated = sources.length > 0 && sources.every((source) => env.authenticated.has(source.key))
      const confined = sources.length > 0 && sources.every((source) => source.bounded) && args[0]?.concrete === true
      if (sources.length && !authenticated && !confined) {
        report(
          'CWE-502',
          node,
          'encoding/gob.Decode',
          'Untrusted gob input without a bounded concrete destination or checked payload authentication.',
          sources[0].node
        )
      }
      return {}
    }

    if (api === 'io.LimitReader' || api === 'net/http.MaxBytesReader') {
      const input = args[api === 'io.LimitReader' ? 0 : 1] || {}
      const limit = args[api === 'io.LimitReader' ? 1 : 2]?.number
      const bounded = limit !== undefined && limit > 0 && limit <= policy.maxDecodeBytes
      return {
        ...input,
        kind: undefined,
        sources: input.sources?.map((source) => ({ ...source, bounded: source.bounded || bounded })),
      }
    }

    const authGuard = policy.authenticationGuards.find((guard) => guard.function === api)
    if (authGuard) return { whenTrue: args[authGuard.payloadArgument]?.sources?.map((source) => source.key) || [] }

    for (let i = 0; i < args.length; i++) markRandom(args[i], env, method)
    const derivedSources = (sources: InputSource[] | undefined, keepBounds: boolean): InputSource[] | undefined =>
      sources?.map((source) => ({
        ...source,
        key: source.key + '|' + node.loc?.start.line + ':' + node.loc?.start.column,
        bounded: keepBounds && source.bounded,
      }))
    if (receiver.kind === 'network' && method === 'Read') {
      bind(
        node.arguments?.[0],
        { ...args[0], random: undefined, sources: derivedSources(receiver.sources, false) },
        env
      )
    }
    // Reader wrappers preserve bytes; a fresh ReadAll or an unknown transformation
    // creates a distinct payload identity. Verifying one read must not trust another.
    const propagated = args.reduce((a, b) => joinFacts(a, b), {})
    const preserving =
      [
        'bytes.NewReader',
        'bytes.NewBuffer',
        'bytes.NewBufferString',
        'strings.NewReader',
        'io.NopCloser',
        'bufio.NewReader',
      ].includes(api || '') ||
      callee?.type === 'ArrayType' ||
      (callee?.type === 'Identifier' && callee.name === 'string' && !env.values.has('string'))
    const sources = joinFacts(propagated, { sources: receiver.sources }).sources
    return {
      sources: preserving ? sources : derivedSources(sources, api === 'io.ReadAll' || api === 'io/ioutil.ReadAll'),
      random: propagated.random,
      concrete: true,
    }
  }

  function expression(node: GoNode | undefined, env: Environment): Fact {
    if (!node || env.stopped) return {}
    switch (node.type) {
      case 'Identifier':
        return env.values.get(node.name || '') || {}
      case 'Literal':
        return {
          concrete: true,
          number:
            typeof node.value === 'number'
              ? node.value
              : /^-?(?:0x[0-9a-f]+|[0-9]+)$/i.test(String(node.value))
                ? Number(node.value)
                : undefined,
        }
      case 'MemberAccess': {
        const key = pathName(node)
        if (env.values.has(key)) return env.values.get(key)!
        const object = expression(node.object, env)
        if (object.kind === 'request' && node.property?.name === 'Body') {
          return { sources: [{ key: (object.label || pathName(node.object)) + '.Body', node, bounded: false }] }
        }
        const api = apiOf(node, env)
        return { api, sources: object.sources, random: object.random }
      }
      case 'CallExpression':
        return call(node, env)
      case 'NewExpression':
        return typed(node.callee, env, pathName(node.callee))
      case 'VariableDeclaration': {
        if (node.init?.type === 'ImportExpression') return {}
        const value = node.init ? expression(node.init, env) : typed(node.varType, env, node.id?.name || '')
        const type = typed(node.varType, env, node.id?.name || '')
        bind(node.id, { ...type, ...value, concrete: value.concrete ?? type.concrete }, env, true)
        return value
      }
      case 'AssignmentExpression': {
        const value = expression(node.right, env)
        if (node.left?.type === 'MemberAccess' && node.left.property?.name === 'MinVersion') {
          const receiver = expression(node.left.object, env)
          if (
            receiver.kind === 'tls' &&
            (policy.legacyTLSVersions.includes(value.api || '') ||
              (value.number !== undefined && value.number >= 0x0300 && value.number <= 0x0302))
          ) {
            report(
              'CWE-327',
              node.right?.loc ? node.right : node,
              'crypto/tls.MinVersion',
              'Legacy TLS minimum version permits SSL 3.0, TLS 1.0 or TLS 1.1.'
            )
          }
        }
        bind(node.left, value, env)
        return value
      }
      case 'ReferenceExpression':
      case 'PointerExpression':
      case 'ParenthesizedExpression':
        return expression(node.argument || asNode(node.expression), env)
      case 'UnaryExpression': {
        const value = expression(node.argument, env)
        if (node.operator === '!') return { whenTrue: value.whenFalse, whenFalse: value.whenTrue }
        if (node.operator === '-' && value.number !== undefined) return { ...value, number: -value.number }
        return value
      }
      case 'BinaryExpression': {
        const left = expression(node.left, env)
        // Short-circuit paths must not promote guards or assignments to unconditional state.
        const rightEnv = copyEnvironment(env)
        for (const key of (node.operator === '&&' ? left.whenTrue : node.operator === '||' ? left.whenFalse : []) || [])
          rightEnv.authenticated.add(key)
        const right = expression(node.right, rightEnv)
        if (node.operator === '&&' || node.operator === '||') {
          mergePaths(env, rightEnv, copyEnvironment(env))
          const value = joinFacts(left, right)
          if (node.operator === '&&') value.whenTrue = [...(left.whenTrue || []), ...(right.whenTrue || [])]
          else value.whenFalse = [...(left.whenFalse || []), ...(right.whenFalse || [])]
          return value
        }
        const value = joinFacts(left, right)
        if (left.number !== undefined && right.number !== undefined) {
          if (node.operator === '*') value.number = left.number * right.number
          if (node.operator === '+') value.number = left.number + right.number
          if (node.operator === '<<') value.number = left.number * 2 ** right.number
        }
        return value
      }
      case 'IfStatement':
      case 'ConditionalExpression':
        return conditional(node, env)
      case 'ReturnStatement': {
        const value = expression(node.argument, env)
        markRandom(value, env)
        env.stopped = true
        return value
      }
      case 'ScopedStatement':
      case 'BlockStatement':
        return block(node, env)
      case 'Sequence':
      case 'TupleExpression': {
        let value: Fact = {}
        for (const child of node.expressions || node.elements || []) value = expression(child, env)
        return value
      }
      case 'ClassDefinition':
        return {}
      case 'FunctionDefinition': {
        const local = copyEnvironment(env)
        local.authenticated.clear()
        const name = node.id?.name || ''
        local.nonSecurity = policy.nonSecurityFunctions.some((boundary) => boundary.name === name)
        local.security = sensitive(name) || (!name && env.security)
        // Parameters shadow imports before any body expression is resolved.
        const parameters = node.parameters || []
        const types = parameters.map((parameter) => typed(parameter.varType, env, parameter.id?.name || ''))
        parameters.forEach((parameter, index) => bind(parameter.id, types[index], local, true))
        block(node.body, local)
        return {}
      }
      case 'ForStatement':
      case 'WhileStatement':
      case 'DoWhileStatement':
      case 'SwitchStatement':
      case 'TryStatement': {
        const local = copyEnvironment(env)
        for (const child of children(node)) {
          local.stopped = false
          expression(child, local)
        }
        local.stopped = false
        mergePaths(env, local, copyEnvironment(env))
        return {}
      }
      default: {
        let result: Fact = {}
        for (const child of children(node)) result = joinFacts(result, expression(child, env))
        return result
      }
    }
  }

  const top = Array.isArray(unit.body) ? unit.body : children(unit)
  const interfaceTypes = new Set<string>()
  const concreteTypes = new Set<string>()
  for (const node of top) {
    if (node.type === 'ClassDefinition') {
      const members = Array.isArray(node.body) ? node.body : []
      // Some uast4go editions lower an empty interface and an empty struct to
      // the same ClassDefinition. Only visible struct fields establish a
      // concrete local destination; ambiguous declarations stay unconfined.
      const isInterface =
        node.kind === 'interface' ||
        node.isInterface === true ||
        (node._meta as { isInterface?: boolean } | undefined)?.isInterface ||
        !members.some((member) => member.type === 'VariableDeclaration')
      if (isInterface) interfaceTypes.add(node.id?.name || '')
      else concreteTypes.add(node.id?.name || '')
    }
    const importExpression = node.type === 'SpreadElement' ? node.argument : node.init
    const importName = node.type === 'SpreadElement' ? '.' : node.id?.name
    if (importExpression?.type === 'ImportExpression') {
      const imported = asNode(importExpression.from)?.value
      if (typeof imported === 'string' && importName && importName !== '_') {
        if (importName === '.') {
          const signatures = [
            ...policy.weakCiphers,
            ...policy.weakHashes,
            ...policy.randomFunctions,
            ...policy.legacyTLSVersions,
            ...policy.decoderConstructors,
            ...policy.authenticationGuards.map((g) => g.function),
            'crypto/tls.Config',
            'net/http.Request',
            'net/http.MaxBytesReader',
            'io.LimitReader',
            'net.Conn',
            'net.TCPConn',
          ]
          for (const signature of signatures.filter((s) => s.startsWith(imported + '.'))) {
            const name = signature.slice(imported.length + 1)
            base.values.set(name, base.values.has(name) ? {} : { api: signature })
          }
        } else base.values.set(importName, { api: imported })
      }
    }
  }
  // Function declarations also shadow dot-import names throughout their package scope.
  for (const node of top) if (node.type === 'FunctionDefinition' && node.id?.name) base.values.set(node.id.name, {})
  for (const node of top) if (node.type !== 'FunctionDefinition') expression(node, base)
  for (const node of top) if (node.type === 'FunctionDefinition') expression(node, base)
  return [...diagnostics.values()].sort(
    (a, b) =>
      a.node.loc!.sourcefile.localeCompare(b.node.loc!.sourcefile) ||
      a.node.loc!.start.line - b.node.loc!.start.line ||
      (a.node.loc!.start.column || 0) - (b.node.loc!.start.column || 0) ||
      a.cwe.localeCompare(b.cwe)
  )
}
