/** Conservative, intraprocedural proofs over Java UAST; never search source text for guards. */
export interface JavaSsrfNode {
  type: string
  [key: string]: any
}

type ValueKind =
  | 'unknown'
  | 'literal'
  | 'fragment'
  | 'fixed'
  | 'target'
  | 'part'
  | 'collection'
  | 'addresses'
  | 'address'
  | 'connection'
  | 'request'
  | 'client'

interface Value {
  kind: ValueKind
  id: object
  type?: string
  text?: string
  part?: string
  key?: object
  target?: Value
  items?: string[]
  lineage: Set<JavaSsrfNode>
}

interface State {
  env: Map<string, Value>
  versions: Map<object, Value>
  facts: Map<object, Set<string>>
  redirects: Map<object, boolean>
  pending: Map<JavaSsrfNode, boolean | undefined>
  stop?: 'exit' | 'break' | 'continue'
}

const ADDRESS_CHECKS = [
  'isLoopbackAddress',
  'isSiteLocalAddress',
  'isLinkLocalAddress',
  'isAnyLocalAddress',
  'isMulticastAddress',
]

const TRUSTED_TYPES = [
  'java.net.URI',
  'java.net.URL',
  'java.net.HttpURLConnection',
  'java.net.InetAddress',
  'java.net.URLEncoder',
  'java.util.Set',
  'java.util.Map',
  'java.util.UUID',
  'java.lang.Integer',
  'java.lang.Long',
  'java.net.http.HttpRequest',
  'java.net.http.HttpRequest.Builder',
  'java.net.http.HttpClient',
  'java.net.http.HttpClient.Builder',
  'org.apache.http.client.methods.HttpGet',
  'org.apache.http.client.methods.HttpPost',
  'org.apache.http.impl.client.HttpClients',
  'org.apache.http.impl.client.HttpClientBuilder',
  'org.apache.http.impl.client.CloseableHttpClient',
  'org.apache.hc.client5.http.classic.methods.HttpGet',
  'org.apache.hc.client5.http.classic.methods.HttpPost',
  'org.apache.hc.client5.http.classic.methods.HttpUriRequestBase',
  'org.apache.hc.client5.http.impl.classic.HttpClients',
  'org.apache.hc.client5.http.impl.classic.HttpClientBuilder',
  'org.apache.hc.client5.http.impl.classic.CloseableHttpClient',
  'okhttp3.Request.Builder',
  'org.springframework.web.client.RestTemplate',
  'org.springframework.web.reactive.function.client.WebClient.RequestHeadersUriSpec',
]

const typeContexts = new WeakMap<JavaSsrfNode, (name: string) => string>()

/** Resolve imported nested types without changing shared runtime symbols or Java ASTs. */
export function canonicalJavaSsrfType(node: JavaSsrfNode, name: string): string {
  let unit = node
  while (unit.parent) unit = unit.parent
  let resolve = typeContexts.get(unit)
  if (!resolve) {
    const imports = new Map<string, string>()
    const wildcards = new Set<string>()
    const classes = new Set<string>()
    walkJavaSsrfAst(unit, (child) => {
      if (child.type === 'ClassDefinition') classes.add(child.id?.name)
      if (child.type === 'VariableDeclaration' && child.init?.type === 'ImportExpression') {
        imports.set(child.id?.name, `${child.init.from?.value}.${child.init.imported?.name}`)
      }
      if (child.type === 'SpreadElement' && child.argument?.type === 'ImportExpression')
        wildcards.add(child.argument.from?.value)
    })
    resolve = (candidate: string): string => {
      if (!candidate) return ''
      const first = candidate.split('.')[0]
      if (classes.has(first)) return ''
      const imported = imports.get(first)
      if (imported) candidate = imported + candidate.slice(first.length)
      if (TRUSTED_TYPES.includes(candidate)) return candidate
      return (
        TRUSTED_TYPES.find((type) => {
          const cut = type.lastIndexOf(`.${candidate}`)
          return (
            cut > 0 &&
            type.slice(cut + 1) === candidate &&
            (type.startsWith('java.lang.') || wildcards.has(type.slice(0, cut)))
          )
        }) || ''
      )
    }
    typeContexts.set(unit, resolve)
  }
  return resolve(name)
}

export function javaSsrfName(node: JavaSsrfNode | undefined): string {
  if (!node) return ''
  if (node.type === 'Identifier') return node.name || ''
  if (node.type === 'MemberAccess' && !node.computed) {
    return `${javaSsrfName(node.object)}.${javaSsrfName(node.property)}`
  }
  return ''
}

/** Walk only syntax children, excluding analyzer metadata, parent cycles and nested methods if requested. */
export function walkJavaSsrfAst(
  root: JavaSsrfNode,
  visit: (node: JavaSsrfNode) => void,
  skipNestedFunctions = false
): void {
  const seen = new Set<object>()
  const walk = (node: any): void => {
    if (!node || typeof node !== 'object' || seen.has(node)) return
    seen.add(node)
    if (Array.isArray(node)) {
      node.forEach(walk)
      return
    }
    if (typeof node.type !== 'string') return
    if (skipNestedFunctions && node !== root && node.type === 'FunctionDefinition') return
    visit(node)
    for (const [key, child] of Object.entries(node)) {
      if (!['parent', '_meta', 'loc', 'comments', 'tokens'].includes(key)) walk(child)
    }
  }
  walk(root)
}

function fresh(node: object, kind: ValueKind = 'unknown', rest: Partial<Value> = {}): Value {
  return { kind, id: node, lineage: new Set(), ...rest }
}

function fork(state: State): State {
  return {
    env: new Map(state.env),
    versions: new Map(state.versions),
    facts: new Map([...state.facts].map(([key, facts]) => [key, new Set(facts)])),
    redirects: new Map(state.redirects),
    pending: new Map(state.pending),
    stop: state.stop,
  }
}

function addFact(state: State, key: object | undefined, fact: string): void {
  if (!key) return
  const facts = state.facts.get(key) || new Set<string>()
  facts.add(fact)
  state.facts.set(key, facts)
}

function targetOf(value: Value): Value {
  return value.target ? targetOf(value.target) : value
}

function targetKey(value: Value): object {
  const target = targetOf(value)
  return target.key || target.id
}

function stringLiteral(node: JavaSsrfNode | undefined): string | undefined {
  return node?.type === 'Literal' && node.literalType === 'string' ? String(node.value) : undefined
}

function switchLiterals(node: JavaSsrfNode | undefined): string[] {
  const literal = stringLiteral(node)
  if (literal !== undefined) return [literal]
  // UAST represents grouped Java case labels as a binary `|`, not separate empty clauses.
  if (node?.type === 'BinaryExpression' && node.operator === '|') {
    const left = switchLiterals(node.left)
    const right = switchLiterals(node.right)
    return left.length && right.length ? [...left, ...right] : []
  }
  return []
}

function isNull(node: JavaSsrfNode | undefined): boolean {
  return node?.type === 'Literal' && node.literalType === 'null'
}

function isFalse(node: JavaSsrfNode | undefined): boolean {
  return node?.type === 'Literal' && node.literalType === 'boolean' && String(node.value) === 'false'
}

function fixedOrigin(text: string): boolean {
  // A literal slash after the authority is mandatory before appending any input.
  // Reject characters with differing URI/URL interpretations rather than normalizing them.
  if (!/^https?:\/\/[A-Za-z0-9.-]+(?::[0-9]+)?\//.test(text) || /[\\\s@]/.test(text)) return false
  try {
    const url = new URL(text)
    return !!url.hostname && !url.username && !url.password
  } catch {
    return false
  }
}

function exactHost(text: string): boolean {
  return /^[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$/.test(text)
}

/** Each supported execution path must prove safety. Unsupported control flow fails closed. */
class GuardProof {
  readonly decisions = new Map<JavaSsrfNode, boolean>()
  private readonly enumNames = new Map<string, string>()
  private exhausted = false
  private steps = 0

  constructor(private readonly fn: JavaSsrfNode) {
    let unit = fn
    while (unit.parent) unit = unit.parent
    walkJavaSsrfAst(unit, (node) => {
      // Enum.name() is immutable; arbitrary enum fields / toString() are not proven constant.
      if (node.type === 'NewExpression' && node.callee?.type === 'ClassDefinition') {
        const owner = node.callee.supers?.[0]?.name
        const name = node.callee.id?.name
        if (owner && name) this.enumNames.set(`${owner}.${name}`, name)
      }
    })
  }

  private resolveType(name: string): string {
    return canonicalJavaSsrfType(this.fn, name)
  }

  private remember(node: JavaSsrfNode, safe: boolean): void {
    this.decisions.set(node, safe && this.decisions.get(node) !== false)
  }

  private finish(state: State): void {
    for (const [node, safe] of state.pending) this.remember(node, safe === true)
  }

  run(): Map<JavaSsrfNode, boolean> {
    const state: State = {
      env: new Map(),
      versions: new Map(),
      facts: new Map(),
      redirects: new Map(),
      pending: new Map(),
    }
    for (const param of this.fn.parameters || []) {
      const type = this.resolveType(javaSsrfName(param.varType?.id))
      const kind = /java.net.(URI|URL)$/.test(type) ? 'target' : /HttpClient$/.test(type) ? 'client' : 'unknown'
      state.env.set(param.id?.name, fresh(param, kind, { type }))
    }
    for (const end of this.block(this.fn.body, [state])) this.finish(end)
    if (this.exhausted) this.decisions.clear()
    return this.decisions
  }

  private use(value: Value, state: State, safe: boolean): void {
    for (const node of value.lineage) {
      if (state.pending.has(node)) state.pending.set(node, state.pending.get(node) !== false && safe)
    }
  }

  private invalidate(state: State): void {
    state.facts.clear()
    state.env.clear()
    state.versions.clear()
    state.redirects.clear()
    for (const pending of state.pending.keys()) state.pending.set(pending, false)
  }

  private hasMutation(node: JavaSsrfNode): boolean {
    let mutation = false
    walkJavaSsrfAst(
      node,
      (child) => {
        if (
          child.type === 'AssignmentExpression' ||
          (child.type === 'UnaryExpression' && ['++', '--'].includes(child.operator)) ||
          (child.type === 'CallExpression' && /^(set|follow|disable|enable)/.test(child.callee?.property?.name || ''))
        )
          mutation = true
      },
      true
    )
    return mutation
  }

  private sink(node: JavaSsrfNode, value: Value, state: State): Value {
    const target = targetOf(value)
    const facts = state.facts.get(targetKey(target)) || new Set<string>()
    const safe = target.kind === 'fixed' || (facts.has('http') && facts.has('host') && facts.has('userinfo'))
    if (safe) this.remember(node, true)
    else if (facts.has('http') && facts.has('dns')) state.pending.set(node, undefined)
    else this.remember(node, false)
    return { ...value, lineage: new Set([...value.lineage, node]) }
  }

  private evaluate(node: JavaSsrfNode | undefined, state: State): Value {
    if (!node) return fresh({})
    if (node.type === 'Literal') return fresh(node, 'literal', { text: String(node.value) })
    if (node.type === 'Identifier') {
      let value = state.env.get(node.name)
      if (!value) {
        value = fresh(node, 'unknown', { type: this.resolveType(node.name) })
        state.env.set(node.name, value)
      }
      return state.versions.get(value.id) || value
    }
    if (node.type === 'CastExpression') return this.evaluate(node.expression, state)
    if (node.type === 'MemberAccess') {
      const name = javaSsrfName(node)
      const type = this.resolveType(name)
      return fresh(node, 'unknown', { type, text: this.enumNames.get(name) })
    }
    if (node.type === 'AssignmentExpression') {
      const value = this.evaluate(node.right, state)
      if (node.left?.type === 'Identifier') {
        const assigned = node.operator === '=' ? value : fresh(node)
        state.env.set(node.left.name, assigned)
        return assigned
      }
      this.use(value, state, false)
      return fresh(node)
    }
    if (node.type === 'BinaryExpression' && node.operator === '+') {
      const left = this.evaluate(node.left, state)
      const right = this.evaluate(node.right, state)
      if (left.kind === 'literal' && right.kind === 'literal') {
        return fresh(node, 'literal', { text: (left.text || '') + (right.text || '') })
      }
      if (
        (left.kind === 'fixed' || (left.kind === 'literal' && fixedOrigin(left.text || ''))) &&
        ['literal', 'fragment'].includes(right.kind)
      )
        return fresh(node, 'fixed')
      return fresh(node)
    }
    if (node.type !== 'CallExpression' && node.type !== 'NewExpression') {
      // Sinks inside ternaries/short circuits must not inherit a proof from an unexecuted sibling.
      if (node.type === 'UnaryExpression' || node.type === 'BinaryExpression') {
        this.evaluate(node.argument || node.left, state)
        if (node.right) this.evaluate(node.right, state)
        if (['&&', '||'].includes(node.operator) && this.hasMutation(node)) this.invalidate(state)
      } else if (this.hasMutation(node)) {
        this.invalidate(state)
      }
      return fresh(node)
    }

    const construct = node.type === 'NewExpression'
    const method = construct ? '' : node.callee?.property?.name || ''
    const receiver = this.evaluate(construct ? node.callee : node.callee?.object, state)
    const type = receiver.type || ''
    const args: Value[] = (node.arguments || []).map((arg: JavaSsrfNode) => this.evaluate(arg, state))
    const first = args[0] || fresh(node)
    const wrap = (kind: ValueKind, target: Value, resultType = type): Value =>
      fresh(node, kind, { type: resultType, target, key: targetKey(target), lineage: new Set(target.lineage) })

    if (
      (construct && ['java.net.URI', 'java.net.URL'].includes(type)) ||
      (type === 'java.net.URI' && method === 'create')
    ) {
      if (args.length !== 1) {
        if (type === 'java.net.URL') this.remember(node, false)
        return fresh(node)
      }
      let value = wrap('target', first)
      // Literal URLs are only useful as fixed prefixes when they include a path delimiter.
      if (first.kind === 'literal' && fixedOrigin(first.text || '')) value.target = fresh(node, 'fixed')
      if (construct && type === 'java.net.URL') value = this.sink(node, value, state)
      return value
    }
    if (receiver.kind === 'target' && ['getHost', 'getScheme', 'getProtocol', 'getUserInfo'].includes(method)) {
      const part = method === 'getHost' ? 'host' : method === 'getUserInfo' ? 'userinfo' : 'scheme'
      return fresh(node, 'part', { key: targetKey(receiver), part })
    }
    if (['target', 'fragment'].includes(receiver.kind) && ['toString', 'toASCIIString', 'toURL'].includes(method)) {
      return receiver
    }
    if (['java.util.Set', 'java.util.Map'].includes(type) && method === 'of') {
      const map = type === 'java.util.Map'
      if (args.length && (!map || args.length % 2 === 0) && args.every((arg) => arg.kind === 'literal')) {
        return fresh(node, 'collection', {
          items: args.filter((_, index) => !map || index % 2 === 0).map((arg) => arg.text!),
        })
      }
      return fresh(node)
    }
    if (method === 'name' && receiver.text !== undefined && this.enumNames.has(javaSsrfName(node.callee?.object))) {
      return fresh(node, 'literal', { text: receiver.text })
    }
    if (
      (type === 'java.net.URLEncoder' && method === 'encode' && args.length === 2) ||
      (['java.lang.Integer', 'java.lang.Long'].includes(type) &&
        ['parseInt', 'parseLong'].includes(method) &&
        args.length === 1) ||
      (type === 'java.util.UUID' && method === 'fromString' && args.length === 1)
    ) {
      return fresh(node, 'fragment')
    }
    if (
      type === 'java.net.InetAddress' &&
      method === 'getAllByName' &&
      first.kind === 'part' &&
      first.part === 'host'
    ) {
      return fresh(node, 'addresses', { key: first.key })
    }

    if (construct && /\.(HttpGet|HttpPost|HttpUriRequestBase)$/.test(type)) {
      const target = type.endsWith('.HttpUriRequestBase') ? args[1] || fresh(node) : first
      return this.sink(node, wrap('request', target), state)
    }
    if (
      (type === 'java.net.http.HttpRequest' && method === 'newBuilder') ||
      (type === 'java.net.http.HttpRequest.Builder' && method === 'uri') ||
      (type === 'okhttp3.Request.Builder' && method === 'url') ||
      (type.endsWith('.WebClient.RequestHeadersUriSpec') && method === 'uri')
    ) {
      const request = wrap('request', first, type === 'java.net.http.HttpRequest' ? `${type}.Builder` : type)
      if (method !== 'newBuilder') request.id = receiver.id
      const result = args.length ? this.sink(node, request, state) : request
      if (method !== 'newBuilder') state.versions.set(receiver.id, result)
      return result
    }
    if (construct && type === 'okhttp3.Request.Builder') return fresh(node, 'request', { type })
    if (
      (type === 'java.net.http.HttpClient' && ['newBuilder', 'newHttpClient'].includes(method)) ||
      (/\.HttpClients$/.test(type) && method === 'custom')
    ) {
      return fresh(node, 'client', { type })
    }
    if (receiver.kind === 'client' && method === 'disableRedirectHandling') {
      state.redirects.set(receiver.id, true)
      return receiver
    }
    if (receiver.kind === 'client' && method === 'followRedirects') {
      const policy = javaSsrfName(node.arguments?.[0])
      const never =
        policy === 'java.net.http.HttpClient.Redirect.NEVER' ||
        (policy === 'HttpClient.Redirect.NEVER' && this.resolveType('HttpClient') === 'java.net.http.HttpClient')
      state.redirects.set(receiver.id, never)
      return receiver
    }
    if (['request', 'client'].includes(receiver.kind) && method === 'build') {
      // A built request/client is an immutable snapshot, not an alias of its mutable builder.
      const built = { ...receiver, id: node, lineage: new Set(receiver.lineage) }
      if (receiver.kind === 'client') state.redirects.set(built.id, state.redirects.get(receiver.id) === true)
      return built
    }
    if (receiver.kind === 'target' && ['openConnection', 'openStream'].includes(method)) {
      const value = this.sink(node, wrap('connection', receiver, 'java.net.HttpURLConnection'), state)
      if (method === 'openStream') this.use(value, state, false)
      return value
    }
    if (receiver.kind === 'connection' && method === 'setInstanceFollowRedirects') {
      state.redirects.set(receiver.id, isFalse(node.arguments?.[0]))
      return receiver
    }
    if (
      receiver.kind === 'connection' &&
      ['connect', 'getInputStream', 'getOutputStream', 'getResponseCode'].includes(method)
    ) {
      this.use(receiver, state, state.redirects.get(receiver.id) === true)
      return fresh(node)
    }
    if (receiver.kind === 'client' && ['send', 'execute'].includes(method)) {
      const value = method === 'send' ? this.sink(node, first, state) : first
      this.use(value, state, state.redirects.get(receiver.id) === true)
      return fresh(node)
    }
    if (
      type === 'org.springframework.web.client.RestTemplate' &&
      ['getForObject', 'getForEntity', 'exchange'].includes(method)
    ) {
      const value = this.sink(node, first, state)
      this.use(value, state, false)
      return fresh(node)
    }
    // An unknown consumer can escape a request or start I/O; it cannot discharge a DNS-only proof.
    if (!['equals', 'equalsIgnoreCase', 'contains', 'containsKey', ...ADDRESS_CHECKS].includes(method)) {
      this.use(receiver, state, false)
      args.forEach((arg) => this.use(arg, state, false))
      for (const value of [receiver, ...args]) {
        if (['request', 'client', 'connection'].includes(value.kind)) {
          state.versions.set(value.id, fresh(node))
          state.redirects.delete(value.id)
        }
      }
    }
    return fresh(node)
  }

  private assume(node: JavaSsrfNode | undefined, truth: boolean, state: State): void {
    if (!node) return
    if (node.type === 'UnaryExpression' && node.operator === '!') {
      this.assume(node.argument, !truth, state)
      return
    }
    if (node.type === 'BinaryExpression' && ['&&', '||'].includes(node.operator)) {
      if ((node.operator === '&&') === truth) {
        this.assume(node.left, truth, state)
        this.assume(node.right, truth, state)
      } else {
        const left = fork(state)
        const right = fork(state)
        this.assume(node.left, truth, left)
        this.assume(node.right, truth, right)
        for (const [key, facts] of left.facts) {
          for (const fact of facts) if (right.facts.get(key)?.has(fact)) addFact(state, key, fact)
        }
      }
      return
    }
    if (node.type === 'BinaryExpression' && ['==', '!='].includes(node.operator)) {
      const value = this.evaluate(isNull(node.left) ? node.right : node.left, fork(state))
      if (
        (isNull(node.left) || isNull(node.right)) &&
        value.kind === 'part' &&
        value.part === 'userinfo' &&
        truth === (node.operator === '==')
      )
        addFact(state, value.key, 'userinfo')
      return
    }
    if (node.type !== 'CallExpression') return
    const method = node.callee?.property?.name
    const receiver = this.evaluate(node.callee?.object, fork(state))
    const first = this.evaluate(node.arguments?.[0], fork(state))
    if (truth && ['equals', 'equalsIgnoreCase'].includes(method)) {
      const part = receiver.kind === 'part' ? receiver : first
      const literal = receiver.kind === 'literal' ? receiver : first
      if (part.kind === 'part' && literal.kind === 'literal') this.allow(part, [literal.text!], state)
    }
    if (
      truth &&
      ['contains', 'containsKey'].includes(method) &&
      receiver.kind === 'collection' &&
      first.kind === 'part'
    ) {
      this.allow(first, receiver.items || [], state)
    }
    if (!truth && ADDRESS_CHECKS.includes(method) && receiver.kind === 'address') addFact(state, receiver.id, method)
  }

  private allow(part: Value, items: string[], state: State): void {
    if (!items.length) return
    if (part.part === 'host' && items.every(exactHost)) addFact(state, part.key, 'host')
    if (part.part === 'scheme' && items.every((item) => /^(https?)$/i.test(item))) addFact(state, part.key, 'http')
  }

  private block(node: JavaSsrfNode | undefined, initial: State[]): State[] {
    if (!node) return initial
    if (++this.steps > 4096 || initial.length > 64) {
      this.exhausted = true
      return initial
    }
    if (node.type === 'ScopedStatement') {
      let states = initial
      for (const child of node.body || []) {
        states = states.flatMap((state) => (state.stop ? [state] : this.block(child, [state])))
        if (states.length > 64) {
          this.exhausted = true
          return initial
        }
      }
      return states
    }
    return initial.flatMap((state) => {
      if (node.type === 'VariableDeclaration') {
        const value = this.evaluate(node.init, state)
        const type = this.resolveType(javaSsrfName(node.varType?.id))
        state.env.set(node.id?.name, { ...value, type: value.type || type })
      } else if (node.type === 'IfStatement') {
        this.evaluate(node.test, state)
        const yes = fork(state)
        const no = fork(state)
        this.assume(node.test, true, yes)
        this.assume(node.test, false, no)
        return [...this.block(node.consequent, [yes]), ...this.block(node.alternative, [no])]
      } else if (node.type === 'ReturnStatement' || node.type === 'ThrowStatement') {
        this.use(this.evaluate(node.argument, state), state, false)
        state.stop = 'exit'
      } else if (node.type === 'BreakStatement' || node.type === 'ContinueStatement') {
        state.stop = node.type === 'BreakStatement' ? 'break' : 'continue'
      } else if (node.type === 'SwitchStatement') {
        const part = this.evaluate(node.discriminant, state)
        const cases: JavaSsrfNode[] = node.cases || []
        const result: State[] = []
        for (let index = 0; index < cases.length; index++) {
          let paths = [fork(state)]
          const literals = switchLiterals(cases[index].test)
          if (part.kind === 'part') this.allow(part, literals, paths[0])
          for (let next = index; next < cases.length; next++) {
            paths = paths.flatMap((path) => (path.stop ? [path] : this.block(cases[next].body, [path])))
          }
          paths.forEach((path) => {
            if (path.stop === 'break') path.stop = undefined
          })
          result.push(...paths)
        }
        if (!cases.some((clause) => clause.test?.type === 'Noop')) result.push(fork(state))
        return result
      } else if (node.type === 'RangeStatement') {
        const addresses = this.evaluate(node.right, state)
        if (addresses.kind === 'addresses') {
          const bodyState = fork(state)
          bodyState.env.set(node.value?.name, fresh(node, 'address'))
          const ends = this.block(node.body, [bodyState])
          const continuing = ends.filter((end) => end.stop !== 'exit')
          if (
            continuing.length &&
            continuing.every((end) => !end.stop && ADDRESS_CHECKS.every((check) => end.facts.get(node)?.has(check)))
          ) {
            addFact(state, addresses.key, 'dns')
          }
          // Only the quantified rejection proof escapes the loop; body assignments kill bindings/facts.
          const assigned = new Map<string, JavaSsrfNode>()
          let redirectsChanged = false
          walkJavaSsrfAst(
            node.body,
            (child) => {
              if (child.type === 'AssignmentExpression' && child.left?.type === 'Identifier')
                assigned.set(child.left.name, child.left)
              if (
                child.type === 'CallExpression' &&
                /^(set|follow|disable|enable)/.test(child.callee?.property?.name || '')
              )
                redirectsChanged = true
            },
            true
          )
          for (const [name, assignment] of assigned) state.env.set(name, fresh(assignment))
          if (redirectsChanged) state.redirects.clear()
        } else {
          this.invalidate(state)
        }
      } else if (
        ['TryStatement', 'ForStatement', 'WhileStatement', 'DoWhileStatement', 'LabeledStatement'].includes(node.type)
      ) {
        // Catches, repeated assignments and labeled transfers need a CFG. Do not guess dominance.
        this.invalidate(state)
      } else {
        this.evaluate(node, state)
      }
      return [state]
    })
  }
}

/** Cache by function AST identity, never source line, so overloaded / same-line methods stay independent. */
export class JavaSsrfGuardAnalysis {
  private readonly methods = new WeakMap<JavaSsrfNode, Map<JavaSsrfNode, boolean>>()

  isGuarded(node: JavaSsrfNode): boolean {
    let fn: JavaSsrfNode | undefined = node
    while (fn && fn.type !== 'FunctionDefinition') fn = fn.parent
    if (!fn) return false
    let decisions = this.methods.get(fn)
    if (!decisions) {
      decisions = new GuardProof(fn).run()
      this.methods.set(fn, decisions)
    }
    return decisions.get(node) === true
  }
}
