/** Checker-local, ordered AST facts. No source-text matching or shared engine mutations. */
export type JavaHeaderNode = { type?: string; [key: string]: any }

export type HeaderCorsDiagnostic = {
  node: JavaHeaderNode
  source: JavaHeaderNode
  attribute: 'CWE-614' | 'CWE-942'
  message: string
  calleeType: string
}

type Atom = {
  constant?: string | boolean | number
  clean: number
  allowed?: boolean
  origin?: boolean
  token?: JavaHeaderNode
  source?: JavaHeaderNode
  object?: JavaHeaderNode
  type?: string
  origins?: string[]
}

type ObjectFacts = {
  secure?: boolean
  httpOnly?: boolean
  sensitive?: boolean
  source?: JavaHeaderNode
  credentials?: boolean
  origins: { value: Atom; node: JavaHeaderNode }[]
}

type Flow = { variables: Map<string, Atom>; objects: Map<JavaHeaderNode, ObjectFacts> }

export type HeaderCorsFacts = {
  safeArguments: Map<string, boolean[]>
  callTypes: Map<string, string>
  diagnostics: Map<string, HeaderCorsDiagnostic[]>
  constructorMethods: WeakSet<object>
  sinkMethods: WeakSet<object>
}

const RESPONSE_TYPES = new Set(['javax.servlet.http.HttpServletResponse', 'jakarta.servlet.http.HttpServletResponse'])
const COOKIE_TYPES = new Set(['javax.servlet.http.Cookie', 'jakarta.servlet.http.Cookie'])
const HEADERS_TYPE = 'org.springframework.http.HttpHeaders'
const CORS_TYPE = 'org.springframework.web.cors.CorsConfiguration'

export function headerCorsNodeKey(node: JavaHeaderNode): string {
  return node._meta?.nodehash || `${node.loc?.sourcefile}:${node.loc?.start?.line}:${node.loc?.start?.column}`
}

export function javaHeaderName(node?: JavaHeaderNode): string {
  if (!node) return ''
  if (node.type === 'Identifier') return node.name || ''
  if (node.type === 'MemberAccess') return `${javaHeaderName(node.object)}.${javaHeaderName(node.property)}`
  return javaHeaderName(node.id)
}

/** UAST Java literals retain Java escaping; decode one Java string layer, never two. */
function literal(node?: JavaHeaderNode): string | boolean | number | undefined {
  if (node?.type !== 'Literal') return undefined
  if (node.literalType === 'boolean') return node.value === true || node.value === 'true'
  if (typeof node.value !== 'string') return node.value
  return node.value.replace(/\\u([0-9a-fA-F]{4})|\\([\\'"bfnrt])/g, (_match: string, hex: string, escape: string) => {
    if (hex) return String.fromCharCode(parseInt(hex, 16))
    return ({ b: '\b', f: '\f', n: '\n', r: '\r', t: '\t' } as Record<string, string>)[escape] ?? escape
  })
}

function children(node: JavaHeaderNode): JavaHeaderNode[] {
  return Object.entries(node)
    .filter(([key]) => !['parent', 'loc', '_meta', 'varType', 'returnType'].includes(key))
    .flatMap(([, value]) => (Array.isArray(value) ? value : [value]))
    .filter((value): value is JavaHeaderNode => Boolean(value && typeof value === 'object' && value.type))
}

function walk(node: JavaHeaderNode, visit: (node: JavaHeaderNode) => void): void {
  const seen = new WeakSet<object>()
  const next = (current: JavaHeaderNode): void => {
    if (seen.has(current)) return
    seen.add(current)
    visit(current)
    children(current).forEach(next)
  }
  next(node)
}

function copyFlow(flow: Flow): Flow {
  return {
    variables: new Map([...flow.variables].map(([key, value]) => [key, { ...value }])),
    objects: new Map([...flow.objects].map(([key, value]) => [key, { ...value, origins: [...value.origins] }])),
  }
}

function exactOrigin(value: unknown): value is string {
  if (typeof value !== 'string' || /[\s*\\]/.test(value)) return false
  try {
    const url = new URL(value)
    return ['https:', 'http:'].includes(url.protocol) && url.origin === value && !url.username && !url.password
  } catch {
    return false
  }
}

/**
 * Track strings, object aliases and flag/header writes along each reachable branch.
 * Facts are intersected at sink sites, so one unsafe branch prevents suppression.
 */
export function analyzeJavaHeaderCors(root: JavaHeaderNode): HeaderCorsFacts {
  const facts: HeaderCorsFacts = {
    safeArguments: new Map(),
    callTypes: new Map(),
    diagnostics: new Map(),
    constructorMethods: new WeakSet(),
    sinkMethods: new WeakSet(),
  }
  const imports = new Map<string, string>()
  const wildcardImports: string[] = []
  const localTypes = new Set<string>()
  walk(root, (node) => {
    if (node.type === 'ImportExpression') {
      const from = literal(node.from)
      if (typeof from !== 'string') return
      if (node.imported?.name) imports.set(node.local?.name || node.imported.name, `${from}.${node.imported.name}`)
      else wildcardImports.push(from)
    }
    if (node.type === 'ClassDefinition') localTypes.add(javaHeaderName(node.id))
  })
  const knownTypes = new Set([
    ...RESPONSE_TYPES,
    ...COOKIE_TYPES,
    'javax.servlet.http.HttpServletRequest',
    'jakarta.servlet.http.HttpServletRequest',
    HEADERS_TYPE,
    CORS_TYPE,
    'java.util.Set',
    'java.net.URLEncoder',
    'java.lang.Integer',
    'java.lang.String',
    'java.util.UUID',
  ])
  const resolveType = (name: string): string => {
    if (name.includes('.')) return name
    if (localTypes.has(name)) return name
    if (imports.has(name)) return imports.get(name)!
    if (['Integer', 'String'].includes(name)) return `java.lang.${name}`
    return wildcardImports.map((prefix) => `${prefix}.${name}`).find((type) => knownTypes.has(type)) || name
  }
  const makeObject = (flow: Flow, node: JavaHeaderNode, type: string): Atom => {
    if (!flow.objects.has(node)) flow.objects.set(node, { origins: [], source: node })
    return { clean: 0, object: node, type, token: node }
  }
  const emit = (diagnostic: HeaderCorsDiagnostic): void => {
    const key = headerCorsNodeKey(diagnostic.node)
    const existing = facts.diagnostics.get(key) || []
    if (!existing.some((item) => item.attribute === diagnostic.attribute)) existing.push(diagnostic)
    facts.diagnostics.set(key, existing)
  }
  const checkCors = (object: ObjectFacts, node: JavaHeaderNode, type: string): void => {
    if (object.credentials !== true) return
    for (const origin of object.origins) {
      if (origin.value.constant !== '*' && !(origin.value.origin && !origin.value.allowed)) continue
      emit({
        node,
        source: origin.value.source || origin.node,
        attribute: 'CWE-942',
        calleeType: type,
        message: 'Credentialed CORS permits a wildcard or an Origin without an exact constant allowlist.',
      })
    }
  }
  const evaluate = (node: JavaHeaderNode | undefined, flow: Flow): Atom => {
    if (!node) return { clean: 0 }
    if (node.type === 'Literal') {
      const constant = literal(node)
      return { constant, clean: typeof constant === 'string' && /[\r\n]/.test(constant) ? 0 : 3, token: node }
    }
    if (node.type === 'Identifier' || node.type === 'MemberAccess') {
      const name = javaHeaderName(node)
      return flow.variables.get(name) || { clean: 0, type: resolveType(name), token: node }
    }
    if (node.type === 'ParenthesizedExpression' || node.type === 'CastExpression')
      return evaluate(node.expression, flow)
    if (node.type === 'AssignmentExpression') {
      const value = evaluate(node.right, flow)
      const name = javaHeaderName(node.left)
      flow.variables.set(name, node.operator && node.operator !== '=' ? { clean: 0, token: node } : { ...value })
      return flow.variables.get(name)!
    }
    if (node.type === 'NewExpression') {
      const args = (node.arguments || []).map((arg: JavaHeaderNode) => evaluate(arg, flow)) as Atom[]
      const type = resolveType(javaHeaderName(node.callee))
      const value = makeObject(flow, node, type)
      if (COOKIE_TYPES.has(type)) {
        const object = flow.objects.get(node)!
        object.sensitive =
          typeof args[0]?.constant === 'string' && /auth|sess(?:ion)?|token|jwt/i.test(args[0].constant)
      }
      return value
    }
    if (node.type === 'CallExpression') {
      const name = node.callee?.property?.name || javaHeaderName(node.callee)
      const receiver = evaluate(node.callee?.object, flow)
      const args = (node.arguments || []).map((arg: JavaHeaderNode) => evaluate(arg, flow)) as Atom[]
      const object = receiver.object ? flow.objects.get(receiver.object) : undefined
      const type = receiver.type || ''
      if (knownTypes.has(type)) facts.callTypes.set(headerCorsNodeKey(node), type)
      if (
        ['getHeader', 'getParameter', 'getQueryString'].includes(name) &&
        /^(javax|jakarta)\.servlet\.http\.HttpServletRequest$/.test(type)
      ) {
        return {
          clean: 0,
          token: node,
          source: node,
          origin: name === 'getHeader' && String(args[0]?.constant).toLowerCase() === 'origin',
        }
      }
      if (
        type === 'java.util.Set' &&
        name === 'of' &&
        args.length > 0 &&
        args.every((arg) => exactOrigin(arg.constant))
      ) {
        return { clean: 0, type, origins: args.map((arg) => arg.constant as string) }
      }
      if (
        (type === 'java.net.URLEncoder' && name === 'encode') ||
        (type === 'java.lang.Integer' && name === 'parseInt') ||
        (type === 'java.util.UUID' && name === 'fromString')
      ) {
        return { clean: 3, token: node, type: type === 'java.util.UUID' ? type : undefined }
      }
      if (
        (type === 'java.lang.String' && name === 'valueOf') ||
        (type === 'java.lang.Integer' && name === 'toString')
      ) {
        return { ...args[0], clean: args[0]?.clean || 0, token: node }
      }
      if (type === 'java.util.UUID' && name === 'toString' && receiver.clean === 3) {
        return { clean: 3, token: node }
      }
      if (name === 'replaceAll' && typeof args[0]?.constant === 'string' && args[1]?.constant === '') {
        const pattern = args[0].constant
        if (['[\\r\\n]', '[\\n\\r]', '[\r\n]', '[\n\r]'].includes(pattern))
          return { ...receiver, clean: 3, token: node }
      }
      if (name === 'replace' && args[1]?.constant === '' && ['\r', '\n'].includes(String(args[0]?.constant))) {
        return { ...receiver, clean: receiver.clean | (args[0].constant === '\r' ? 1 : 2), token: node }
      }
      const header =
        (RESPONSE_TYPES.has(type) && ['addHeader', 'setHeader'].includes(name)) ||
        (type === HEADERS_TYPE && ['add', 'set'].includes(name))
      if (header) {
        const key = headerCorsNodeKey(node)
        const clean = args.map((arg) => arg.clean === 3)
        const previous = facts.safeArguments.get(key)
        facts.safeArguments.set(
          key,
          clean.map((safe, index) => safe && (previous?.[index] ?? true))
        )
      }
      if (object && COOKIE_TYPES.has(type)) {
        if (name === 'setSecure') object.secure = typeof args[0]?.constant === 'boolean' ? args[0].constant : undefined
        if (name === 'setHttpOnly')
          object.httpOnly = typeof args[0]?.constant === 'boolean' ? args[0].constant : undefined
      }
      if (RESPONSE_TYPES.has(type) && name === 'addCookie') {
        const cookie = args[0]?.object ? flow.objects.get(args[0].object) : undefined
        if (
          cookie &&
          COOKIE_TYPES.has(args[0].type || '') &&
          (cookie.secure === false ||
            cookie.httpOnly === false ||
            (cookie.sensitive && (cookie.secure !== true || cookie.httpOnly !== true)))
        ) {
          emit({
            node,
            source: cookie.source || node,
            attribute: 'CWE-614',
            calleeType: type,
            message: 'Cookie is explicitly insecure or a sensitive cookie lacks Secure and HttpOnly protection.',
          })
        }
      }
      if (object && header) {
        const headerName = String(args[0]?.constant).toLowerCase()
        if (headerName === 'access-control-allow-origin') {
          if (['set', 'setHeader'].includes(name)) object.origins = []
          object.origins.push({ value: { ...args[1] }, node })
        }
        if (headerName === 'access-control-allow-credentials')
          object.credentials = String(args[1]?.constant).toLowerCase() === 'true'
        if (['access-control-allow-origin', 'access-control-allow-credentials'].includes(headerName)) {
          checkCors(object, node, type)
        }
      }
      if (object && type === CORS_TYPE) {
        if (name === 'addAllowedOrigin') object.origins.push({ value: { ...args[0] }, node })
        if (name === 'setAllowCredentials') object.credentials = args[0]?.constant === true
        checkCors(object, node, type)
      }
      // Unknown transformations cannot establish a guard, even when their input was clean.
      return {
        clean: 0,
        token: node,
        origin: receiver.origin || args.some((arg) => arg.origin),
        source: receiver.source || args.find((arg) => arg.source)?.source,
      }
    }
    if (node.type === 'BinaryExpression') {
      const left = evaluate(node.left, flow)
      const right = evaluate(node.right, flow)
      return {
        clean: left.clean & right.clean,
        token: node,
        origin: left.origin || right.origin,
        source: left.source || right.source,
      }
    }
    children(node).forEach((child) => evaluate(child, flow))
    return { clean: 0, token: node }
  }
  const refine = (test: JavaHeaderNode | undefined, truth: boolean, flow: Flow): void => {
    if (!test) return
    if (test.type === 'UnaryExpression' && test.operator === '!') return refine(test.argument, !truth, flow)
    if (test.type === 'BinaryExpression' && ((test.operator === '||' && !truth) || (test.operator === '&&' && truth))) {
      refine(test.left, truth, flow)
      refine(test.right, truth, flow)
      return
    }
    if (test.type !== 'CallExpression' || test.callee?.property?.name !== 'contains') return
    const receiver = evaluate(test.callee.object, flow)
    const arg = evaluate(test.arguments?.[0], flow)
    let token: JavaHeaderNode | undefined
    let clean = 0
    let allowed = false
    if (!truth && ['\r', '\n'].includes(String(arg.constant))) {
      token = receiver.token
      clean = arg.constant === '\r' ? 1 : 2
    }
    if (truth && receiver.origins?.length) {
      token = arg.token
      clean = 3
      allowed = true
    }
    if (!token) return
    for (const [name, value] of flow.variables) {
      if (value.token === token)
        flow.variables.set(name, { ...value, clean: value.clean | clean, allowed: value.allowed || allowed })
    }
  }
  const run = (node: JavaHeaderNode | undefined, flows: Flow[]): Flow[] => {
    if (!node || flows.length === 0) return flows
    if (node.type === 'FunctionDefinition' || node.type === 'ClassDefinition') return flows
    if (node.type === 'ScopedStatement' || node.type === 'BlockStatement') {
      return (node.body || []).reduce((current: Flow[], child: JavaHeaderNode) => run(child, current), flows)
    }
    if (node.type === 'IfStatement') {
      return flows.flatMap((flow) => {
        const condition = evaluate(node.test, flow).constant
        const branches: Flow[] = []
        if (condition !== false) {
          const yes = copyFlow(flow)
          refine(node.test, true, yes)
          branches.push(...run(node.consequent, [yes]))
        }
        if (condition !== true) {
          const no = copyFlow(flow)
          refine(node.test, false, no)
          branches.push(...run(node.alternative, [no]))
        }
        return branches
      })
    }
    if (node.type === 'ReturnStatement' || node.type === 'ThrowStatement') {
      flows.forEach((flow) => evaluate(node.argument, flow))
      return []
    }
    if (node.type === 'VariableDeclaration') {
      flows.forEach((flow) => {
        const value = node.init
          ? evaluate(node.init, flow)
          : makeObject(flow, node, resolveType(javaHeaderName(node.varType)))
        flow.variables.set(javaHeaderName(node.id), {
          ...value,
          type: value.type || resolveType(javaHeaderName(node.varType)),
        })
      })
      return flows
    }
    // Loops/catches never establish a guard for subsequent statements. Their bodies
    // are still inspected, but carry no proof out of a potentially skipped region.
    if (/^(For|While|DoWhile|Try|Switch)/.test(node.type || '')) {
      children(node).forEach((child) => run(child, flows.map(copyFlow)))
      flows.forEach((flow) => {
        flow.variables.forEach((value, key) => flow.variables.set(key, { ...value, clean: 0, allowed: false }))
        flow.objects.forEach((value) => {
          value.secure = undefined
          value.httpOnly = undefined
        })
      })
      return flows
    }
    flows.forEach((flow) => evaluate(node, flow))
    return flows
  }
  walk(root, (method) => {
    if (method.type !== 'FunctionDefinition') return
    walk(method, (node) => {
      if (node.type === 'NewExpression') facts.constructorMethods.add(method)
    })
    const flow: Flow = { variables: new Map(), objects: new Map() }
    for (const parameter of method.parameters || []) {
      flow.variables.set(
        javaHeaderName(parameter.id),
        makeObject(flow, parameter, resolveType(javaHeaderName(parameter.varType)))
      )
    }
    run(method.body, [flow])
    walk(method, (node) => {
      const key = headerCorsNodeKey(node)
      if (facts.safeArguments.has(key) || facts.diagnostics.has(key)) facts.sinkMethods.add(method)
    })
  })
  return facts
}

/** Preserve constructor-bearing ASTs even when entrypoint closures were cloned. */
export function preserveJavaHeaderConstructors(
  cache: Map<any, any>,
  methods: WeakSet<object> | WeakSet<object>[]
): void {
  const methodSets = Array.isArray(methods) ? methods : [methods]
  const originalHas = cache.has.bind(cache)
  const originalGet = cache.get.bind(cache)
  const preserves = (closure: any): boolean => {
    const candidates = [closure?.ast?.node, closure?.ast?.fdef, closure?.ast, ...(closure?.overloaded || [])]
    return candidates.some(
      (node) =>
        node &&
        typeof node === 'object' &&
        node.type === 'FunctionDefinition' &&
        methodSets.some((set) => set.has(node))
    )
  }
  cache.has = (closure: any): boolean => preserves(closure) || originalHas(closure)
  cache.get = (closure: any): any => (preserves(closure) ? true : originalGet(closure))
}
