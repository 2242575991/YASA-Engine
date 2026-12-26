/** Local, fail-closed AST proofs for Java redirects. No source-text matching. */
export interface JavaRedirectNode {
  type?: string
  name?: string
  value?: unknown
  literalType?: string
  operator?: string
  parent?: JavaRedirectNode
  id?: JavaRedirectNode
  varType?: JavaRedirectNode
  init?: JavaRedirectNode
  callee?: JavaRedirectNode
  object?: JavaRedirectNode
  property?: JavaRedirectNode
  arguments?: JavaRedirectNode[]
  parameters?: JavaRedirectNode[]
  body?: JavaRedirectNode | JavaRedirectNode[]
  left?: JavaRedirectNode
  right?: JavaRedirectNode
  argument?: JavaRedirectNode
  expression?: JavaRedirectNode
  test?: JavaRedirectNode
  consequent?: JavaRedirectNode
  alternative?: JavaRedirectNode
  discriminant?: JavaRedirectNode
  cases?: JavaRedirectNode[]
  _meta?: { isFinal?: boolean; modifiers?: string[] }
  [key: string]: unknown
}

export interface JavaRedirectSinkRule {
  fsig: string
  calleeType: string
  args: string[]
  attribute: string
  redirectKind?: 'location-header' | 'redirect-view-name'
}

const servletTypes = ['javax.servlet.http.HttpServletResponse', 'jakarta.servlet.http.HttpServletResponse']
const jaxrsTypes = ['javax.ws.rs.core.Response', 'jakarta.ws.rs.core.Response']

/** Kept in code so --checkerIds works without --ruleConfigFile. */
export const JAVA_OPEN_REDIRECT_SINKS: JavaRedirectSinkRule[] = [
  ...servletTypes.flatMap((calleeType) => [
    { fsig: 'sendRedirect', calleeType, args: ['0'], attribute: 'CWE-601' },
    ...['setHeader', 'addHeader'].map((fsig) => ({
      fsig,
      calleeType,
      args: ['1'],
      attribute: 'CWE-601',
      redirectKind: 'location-header' as const,
    })),
  ]),
  ...['RedirectView', 'org.springframework.web.servlet.view.RedirectView', 'setUrl'].map((fsig) => ({
    fsig,
    calleeType: 'org.springframework.web.servlet.view.RedirectView',
    args: ['0'],
    attribute: 'CWE-601',
  })),
  {
    fsig: 'ModelAndView',
    calleeType: 'org.springframework.web.servlet.ModelAndView',
    args: ['0'],
    attribute: 'CWE-601',
    redirectKind: 'redirect-view-name',
  },
  {
    fsig: 'org.springframework.web.servlet.ModelAndView',
    calleeType: 'org.springframework.web.servlet.ModelAndView',
    args: ['0'],
    attribute: 'CWE-601',
    redirectKind: 'redirect-view-name',
  },
  {
    fsig: 'location',
    calleeType: 'org.springframework.http.ResponseEntity.BodyBuilder',
    args: ['0'],
    attribute: 'CWE-601',
  },
  {
    fsig: 'location',
    calleeType: 'org.springframework.http.ResponseEntity.HeadersBuilder',
    args: ['0'],
    attribute: 'CWE-601',
  },
  {
    fsig: 'setLocation',
    calleeType: 'org.springframework.http.HttpHeaders',
    args: ['0'],
    attribute: 'CWE-601',
  },
  ...jaxrsTypes.flatMap((calleeType) => [
    ...['seeOther', 'temporaryRedirect'].map((fsig) => ({
      fsig,
      calleeType,
      args: ['0'],
      attribute: 'CWE-601',
    })),
    {
      fsig: 'location',
      calleeType: `${calleeType}.ResponseBuilder`,
      args: ['0'],
      attribute: 'CWE-601',
    },
  ]),
]

type Value = {
  key: string
  type?: string
  constant?: string
  nil?: boolean
  encoded?: boolean
  fixed?: boolean
  parts?: Value[]
  parsedFrom?: Value
  property?: 'host' | 'scheme'
  owner?: Value
  constants?: string[]
  routes?: Value[]
}

type PathState = {
  env: Map<string, Value>
  facts: Set<string>
  uncertain: boolean
  stopped?: boolean
}

export interface JavaRedirectAssessment {
  rule: JavaRedirectSinkRule
  argumentIndex: number
  safe: boolean
}

function children(node: JavaRedirectNode): JavaRedirectNode[] {
  const result: JavaRedirectNode[] = []
  for (const [key, value] of Object.entries(node)) {
    if (['parent', 'loc', '_meta'].includes(key)) continue
    for (const item of Array.isArray(value) ? value : [value]) {
      if (item && typeof item === 'object' && typeof item.type === 'string') {
        result.push(item as JavaRedirectNode)
      }
    }
  }
  return result
}

function walk(node: JavaRedirectNode, visit: (node: JavaRedirectNode) => void) {
  visit(node)
  for (const child of children(node)) walk(child, visit)
}

function name(node: JavaRedirectNode | undefined): string {
  if (!node) return ''
  if (node.type === 'Identifier') return node.name ?? ''
  if (node.type === 'MemberAccess') {
    return `${name(node.object)}.${name(node.property)}`
  }
  return name(node.id)
}

function method(node: JavaRedirectNode | undefined): string {
  return (
    name(node?.callee?.property ?? node?.callee)
      .split('.')
      .pop() ?? ''
  )
}

function copy(state: PathState): PathState {
  return { ...state, env: new Map(state.env), facts: new Set(state.facts) }
}

function flag(value: Value, constraint: string): string {
  return `${value.key}|${constraint}`
}

function originPath(text: string): boolean {
  return /^https?:\/\/[a-z0-9.-]+(?::\d+)?\//i.test(text) && !text.includes('\\')
}

function relativePath(text: string): boolean {
  return text.startsWith('/') && !text.startsWith('//') && !text.includes('\\')
}

function literalText(raw: string): string {
  // Java UAST retains Java escapes in Literal.value.
  const escapes: Record<string, string> = {
    b: '\b',
    t: '\t',
    n: '\n',
    f: '\f',
    r: '\r',
    s: ' ',
    '"': '"',
    "'": "'",
    '\\': '\\',
  }
  return raw.replace(/\\(u+[0-9a-fA-F]{4}|[0-3][0-7]{0,2}|[4-7][0-7]?|[btnfrs"'\\])/g, (_, escape: string) => {
    if (escape.startsWith('u')) return String.fromCharCode(parseInt(escape.slice(-4), 16))
    if (/^[0-7]/.test(escape)) return String.fromCharCode(parseInt(escape, 8))
    return escapes[escape]
  })
}

/** One bounded analysis per call site; values, rather than names, own proofs. */
class RedirectProof {
  private readonly identities = new WeakMap<JavaRedirectNode, number>()
  private readonly imports = new Map<string, string>()
  private readonly contexts: PathState[] = []
  private readonly fieldWrites = new Set<string>()
  private readonly parsedValues = new Map<string, Value>()
  private readonly functionNode?: JavaRedirectNode
  private readonly fallback: PathState
  private nextIdentity = 0
  private overflow = false
  private steps = 0

  constructor(private readonly sink: JavaRedirectNode) {
    let root = sink
    let owner: JavaRedirectNode | undefined
    const seen = new Set<JavaRedirectNode>()
    while (root.parent && !seen.has(root)) {
      seen.add(root)
      root = root.parent
      if (!this.functionNode && root.type === 'FunctionDefinition') {
        this.functionNode = root
      }
      if (!owner && root.type === 'ClassDefinition') owner = root
    }
    for (const item of Array.isArray(root.body) ? root.body : []) {
      if (item.init?.type === 'ImportExpression') {
        this.imports.set(name(item.id), name(item.varType))
      }
    }
    walk(root, (item) => {
      if (item.type === 'ClassDefinition') this.imports.set(name(item.id), `local.${name(item.id)}`)
    })
    // A field initializer is not a constant allowlist if any method replaces it.
    if (owner) {
      walk(owner, (node) => {
        if (node.type === 'AssignmentExpression' || node.type === 'UpdateExpression') {
          this.fieldWrites.add(name(node.left ?? node.argument).replace(/^this\./, ''))
        }
      })
    }
    const state: PathState = { env: new Map(), facts: new Set(), uncertain: false }
    for (const item of Array.isArray(owner?.body) ? owner.body : []) {
      if (item.type !== 'VariableDeclaration') continue
      const fieldName = name(item.id)
      const value = {
        ...(this.fieldWrites.has(fieldName) || !item._meta?.isFinal
          ? this.unknown(item)
          : this.evaluate(item.init, state)),
        type: this.typeName(name(item.varType)),
      }
      state.env.set(fieldName, value)
      state.env.set(`this.${fieldName}`, value)
    }
    for (const parameter of this.functionNode?.parameters ?? []) {
      state.env.set(name(parameter.id), {
        ...this.unknown(parameter),
        type: this.typeName(name(parameter.varType)),
      })
    }
    this.fallback = { ...copy(state), uncertain: true }
    if (this.functionNode) {
      walk(this.functionNode, (item) => {
        if (item.type === 'VariableDeclaration' && name(item.varType)) {
          this.fallback.env.set(name(item.id), { ...this.unknown(item), type: this.typeName(name(item.varType)) })
        }
      })
    }
    if (this.functionNode?.body && !Array.isArray(this.functionNode.body)) {
      this.execute(this.functionNode.body, [state])
    } else {
      state.uncertain = true
      this.contexts.push(state)
    }
  }

  private unknown(node?: JavaRedirectNode): Value {
    if (!node) return { key: 'unknown' }
    let identity = this.identities.get(node)
    if (identity === undefined) {
      identity = ++this.nextIdentity
      this.identities.set(node, identity)
    }
    return { key: `node:${identity}` }
  }

  private typeName(type: string): string {
    const [head, ...rest] = type.replace(/\$/g, '.').split('.')
    return [this.imports.get(head) ?? head, ...rest].join('.')
  }

  private isType(value: Value, ...types: string[]): boolean {
    return types.some((type) => this.matchesType(value.type ?? '', type))
  }

  private matchesType(actual: string, expected: string): boolean {
    return actual === expected || (!actual.includes('.') && actual === expected.split('.').pop())
  }

  private evaluate(node: JavaRedirectNode | undefined, state: PathState): Value {
    if (!node) return this.unknown()
    if (++this.steps > 20000) {
      this.overflow = true
      return this.unknown(node)
    }
    if (node.type === 'Literal') {
      if (node.literalType === 'null' || node.value === null) return { key: 'null', nil: true }
      if (typeof node.value === 'string') {
        const text = literalText(node.value)
        return { key: `literal:${JSON.stringify(text)}`, constant: text }
      }
    }
    if (node.type === 'Identifier' || node.type === 'MemberAccess') {
      const symbol = name(node)
      return (
        state.env.get(symbol) ?? {
          key: `symbol:${symbol}`,
          type: /^[A-Z]/.test(symbol) || symbol.includes('.') ? this.typeName(symbol) : undefined,
        }
      )
    }
    if (node.type === 'AssignmentExpression') {
      const value = node.operator === '=' ? this.evaluate(node.right, state) : this.unknown(node)
      state.env.set(name(node.left), value)
      return value
    }
    if (node.type === 'BinaryExpression' && node.operator === '+') {
      const left = this.evaluate(node.left, state)
      const right = this.evaluate(node.right, state)
      if (left.constant !== undefined && right.constant !== undefined) {
        return {
          key: `literal:${JSON.stringify(left.constant + right.constant)}`,
          constant: left.constant + right.constant,
        }
      }
      return { key: `concat:${left.key}:${right.key}`, parts: [...(left.parts ?? [left]), ...(right.parts ?? [right])] }
    }
    if (node.type === 'CallExpression' || node.type === 'NewExpression') {
      const receiver = this.evaluate(node.callee?.object, state)
      const args = (node.arguments ?? []).map((arg) => this.evaluate(arg, state))
      if (node === this.sink) this.contexts.push(copy(state))
      const called = method(node)
      const constructor = node.type === 'NewExpression'
      const constructedType = this.typeName(name(node.callee))
      const type = constructor ? constructedType : receiver.type
      if (
        (constructor && args.length === 1 && ['java.net.URI', 'java.net.URL', 'URI', 'URL'].includes(type ?? '')) ||
        (called === 'create' && this.isType(receiver, 'java.net.URI'))
      ) {
        const value: Value = { key: `parsed:${type}:${args[0]?.key}`, type, parsedFrom: args[0] }
        this.parsedValues.set(value.key, value)
        return value
      }
      if (called === 'toString' || called === 'toASCIIString' || called === 'toUriString') {
        if (receiver.parsedFrom) return receiver
      }
      if (called === 'toURI' && this.isType(receiver, 'java.net.URL')) return receiver
      if (['getHost', 'getScheme', 'getProtocol'].includes(called) && receiver.parsedFrom) {
        const property = called === 'getHost' ? 'host' : 'scheme'
        return { key: `${receiver.key}:${property}`, property, owner: receiver }
      }
      if (called === 'encode' && this.isType(receiver, 'java.net.URLEncoder')) {
        return { ...this.unknown(node), encoded: true }
      }
      if (
        ['of', 'singleton', 'singletonList'].includes(called) &&
        this.isType(receiver, 'java.util.Set', 'java.util.List', 'java.util.Collections')
      ) {
        if (args.length > 0 && args.every((arg) => arg.constant !== undefined)) {
          return { ...this.unknown(node), constants: args.map((arg) => arg.constant!) }
        }
      }
      if (
        called === 'of' &&
        this.isType(receiver, 'java.util.Map') &&
        args.length > 0 &&
        args.length % 2 === 0 &&
        args.every((arg) => arg.constant !== undefined)
      ) {
        return { ...this.unknown(node), routes: args.filter((_, index) => index % 2 === 1) }
      }
      if (['get', 'getOrDefault'].includes(called) && receiver.routes) {
        if (called === 'get' || args[1]?.constant !== undefined) return { ...this.unknown(node), fixed: true }
      }
      if (['add', 'addAll', 'remove', 'clear', 'put', 'putAll', 'set'].includes(called)) {
        for (const [symbol, value] of state.env) {
          if (value.key === receiver.key) state.env.set(symbol, this.unknown(node))
        }
        state.facts.clear()
      }
      if (
        jaxrsTypes.some((candidate) => this.matchesType(type ?? '', candidate)) &&
        ['status', 'ok'].includes(called)
      ) {
        return { ...this.unknown(node), type: `${type}.ResponseBuilder` }
      }
      if (
        this.isType(receiver, 'org.springframework.http.ResponseEntity') &&
        ['status', 'ok', 'created'].includes(called)
      ) {
        return { ...this.unknown(node), type: 'org.springframework.http.ResponseEntity.BodyBuilder' }
      }
      return { ...this.unknown(node), type: constructor ? constructedType : undefined }
    }
    for (const child of children(node)) this.evaluate(child, state)
    return this.unknown(node)
  }

  private constraints(node: JavaRedirectNode | undefined, truth: boolean, state: PathState): Set<string> {
    if (!node) return new Set()
    if (node.type === 'UnaryExpression' && node.operator === '!') return this.constraints(node.argument, !truth, state)
    if (node.type === 'BinaryExpression' && ['&&', '||'].includes(node.operator ?? '')) {
      const left = this.constraints(node.left, truth, state)
      const right = this.constraints(node.right, truth, state)
      const union = (node.operator === '&&') === truth
      return union ? new Set([...left, ...right]) : new Set([...left].filter((item) => right.has(item)))
    }
    if (node.type === 'BinaryExpression' && ['==', '!='].includes(node.operator ?? '')) {
      const equal = (node.operator === '==') === truth
      for (const [a, b] of [
        [node.left, node.right],
        [node.right, node.left],
      ]) {
        const value = this.evaluate(a, copy(state))
        const other = this.evaluate(b, copy(state))
        if (equal && value.property === 'host' && other.nil && value.owner)
          return new Set([flag(value.owner, 'hostless')])
        if (b?.type === 'Literal' && b.literalType === 'boolean') {
          return this.constraints(a, equal === (b.value === true || b.value === 'true'), state)
        }
      }
    }
    if (node.type !== 'CallExpression') return new Set()
    const receiver = this.evaluate(node.callee?.object, copy(state))
    const args = (node.arguments ?? []).map((arg) => this.evaluate(arg, copy(state)))
    const called = method(node)
    const text = args[0]?.constant
    if (called === 'startsWith' && args.length === 1 && text !== undefined) {
      if (truth && text === '/') return new Set([flag(receiver, 'slash')])
      if (!truth && text === '//') return new Set([flag(receiver, 'no-double-slash')])
      if (truth && originPath(text)) return new Set([flag(receiver, 'origin-path')])
    }
    if (called === 'contains' && args.length === 1) {
      if (!truth && text === '\\') return new Set([flag(receiver, 'no-backslash')])
      if (truth && receiver.constants) {
        const value = args[0]
        if (
          value?.property === 'host' &&
          value.owner &&
          receiver.constants.every((host) => /^[a-z0-9.-]+$/i.test(host))
        ) {
          return new Set([flag(value.owner, 'host-allowed')])
        }
        if (
          value?.property === 'scheme' &&
          value.owner &&
          receiver.constants.every((scheme) => ['http', 'https'].includes(scheme))
        ) {
          return new Set([flag(value.owner, 'web-scheme')])
        }
        if (value && !value.property) return new Set([flag(value, 'constant-route')])
      }
    }
    if (called === 'isAbsolute' && !truth && receiver.parsedFrom && this.isType(receiver, 'java.net.URI')) {
      return new Set([flag(receiver, 'not-absolute')])
    }
    if (called === 'equals' && truth && args.length === 1) {
      for (const [value, constant] of [
        [receiver, args[0]],
        [args[0], receiver],
      ]) {
        if (constant?.constant === undefined || !value) continue
        if (value.property === 'scheme' && value.owner && ['http', 'https'].includes(constant.constant)) {
          return new Set([flag(value.owner, 'web-scheme')])
        }
        if (!value.property) return new Set([flag(value, 'constant-route')])
      }
    }
    return new Set()
  }

  private assume(node: JavaRedirectNode | undefined, truth: boolean, state: PathState): PathState {
    const result = copy(state)
    for (const constraint of this.constraints(node, truth, result)) result.facts.add(constraint)
    return result
  }

  private sequence(nodes: JavaRedirectNode[], states: PathState[]): PathState[] {
    for (const node of nodes) {
      states = this.execute(node, states)
      if (states.length > 64 || this.steps > 20000) {
        this.overflow = true
        return []
      }
    }
    return states
  }

  private execute(node: JavaRedirectNode, states: PathState[]): PathState[] {
    return states.flatMap((state) => {
      if (state.stopped) return [state]
      if (node.type === 'ScopedStatement' || node.type === 'BlockStatement') {
        const statements = Array.isArray(node.body) ? node.body : []
        const locals = statements.filter((item) => item.type === 'VariableDeclaration').map((item) => name(item.id))
        const previous = new Map(locals.map((local) => [local, state.env.get(local)]))
        const results = this.sequence(statements, [state])
        for (const result of results) {
          for (const [local, value] of previous) {
            if (value) result.env.set(local, value)
            else result.env.delete(local)
          }
        }
        return results
      }
      if (node.type === 'VariableDeclaration') {
        const value = { ...this.evaluate(node.init, state), type: this.typeName(name(node.varType)) }
        state.env.set(name(node.id), value)
        return [state]
      }
      if (node.type === 'IfStatement') {
        this.evaluate(node.test, state)
        if (node.test) {
          walk(node.test, (part) => {
            if (['AssignmentExpression', 'UpdateExpression'].includes(part.type ?? '')) state.uncertain = true
          })
        }
        const yes = this.assume(node.test, true, state)
        const no = this.assume(node.test, false, state)
        return [
          ...(node.consequent ? this.execute(node.consequent, [yes]) : [yes]),
          ...(node.alternative ? this.execute(node.alternative, [no]) : [no]),
        ]
      }
      if (node.type === 'ReturnStatement' || node.type === 'ThrowStatement') {
        this.evaluate(node.argument, state)
        return []
      }
      if (node.type === 'BreakStatement') return [{ ...state, stopped: true }]
      if (node.type === 'SwitchStatement') {
        this.evaluate(node.discriminant, state)
        const cases = node.cases ?? []
        const results: PathState[] = []
        if (!cases.some((item) => !item.test || item.test.type === 'Noop')) results.push(copy(state))
        for (let index = 0; index < cases.length; index++) {
          let branch = [copy(state)]
          for (const item of cases.slice(index)) {
            if (item.body && !Array.isArray(item.body)) branch = this.execute(item.body, branch)
          }
          results.push(...branch.map((item) => ({ ...item, stopped: false })))
        }
        return results
      }
      if (['Noop', 'EmptyStatement'].includes(node.type ?? '')) return [state]
      if (
        ['CallExpression', 'NewExpression', 'AssignmentExpression', 'ExpressionStatement'].includes(node.type ?? '')
      ) {
        this.evaluate(node, state)
        return [state]
      }
      // Loops, try/catch, lambdas and unsupported constructs cannot establish proofs.
      state.uncertain = true
      state.facts.clear()
      this.evaluate(node, state)
      return [state]
    })
  }

  private safe(value: Value, state: PathState, stripRedirect = false): boolean {
    if (state.uncertain || this.overflow) return false
    if (value.constant !== undefined || value.fixed) return true
    if (value.parsedFrom && this.safe(value.parsedFrom, state)) return true
    const has = (constraint: string) => state.facts.has(flag(value, constraint))
    if (has('constant-route') || has('origin-path')) return true
    if (has('slash') && has('no-double-slash') && has('no-backslash')) return true
    for (const parsed of this.parsedValues.values()) {
      if (parsed.key !== value.key && parsed.parsedFrom?.key !== value.key) continue
      if (
        (state.facts.has(flag(parsed, 'not-absolute')) && state.facts.has(flag(parsed, 'hostless'))) ||
        (state.facts.has(flag(parsed, 'host-allowed')) && state.facts.has(flag(parsed, 'web-scheme')))
      )
        return true
    }
    let parts = value.parts
    if (stripRedirect && parts?.[0]?.constant?.startsWith('redirect:')) {
      const prefix = parts[0].constant.slice('redirect:'.length)
      parts = prefix ? [{ key: 'redirect-prefix', constant: prefix }, ...parts.slice(1)] : parts.slice(1)
      if (parts.length === 1) return this.safe(parts[0], state)
    }
    if (parts && parts.length > 1 && parts[0].constant !== undefined) {
      const prefix = parts[0].constant
      const fixedText = parts.map((part) => part.constant ?? '').join('')
      return (
        ((relativePath(prefix) && relativePath(fixedText)) || originPath(prefix)) &&
        !fixedText.includes('\\') &&
        parts.slice(1).every((part) => part.constant !== undefined || part.encoded)
      )
    }
    return false
  }

  assess(rules: JavaRedirectSinkRule[], receiverTypes: string[]): JavaRedirectAssessment | undefined {
    const contexts = this.contexts.length ? this.contexts : [this.fallback]
    const called = method(this.sink)
    for (const rule of rules) {
      if (rule.fsig.split('.').pop() !== called) continue
      const argumentIndex = Number(rule.args[0])
      const argument = this.sink.arguments?.[argumentIndex]
      if (!argument) continue
      const matched = contexts.filter((state) => {
        const receiver =
          this.sink.type === 'NewExpression'
            ? { key: 'constructor', type: this.typeName(name(this.sink.callee)) }
            : this.evaluate(this.sink.callee?.object, copy(state))
        // A resolved declaration wins over broad runtime fallback hints.
        const types = receiver.type ? [receiver.type] : receiverTypes
        if (!types.some((type) => this.matchesType(type, rule.calleeType))) return false
        if (rule.redirectKind === 'location-header') {
          return this.evaluate(this.sink.arguments?.[0], copy(state)).constant?.toLowerCase() === 'location'
        }
        if (rule.redirectKind === 'redirect-view-name') {
          const value = this.evaluate(argument, copy(state))
          return (value.constant ?? value.parts?.[0]?.constant ?? '').startsWith('redirect:')
        }
        return true
      })
      if (!matched.length) continue
      return {
        rule,
        argumentIndex,
        safe:
          !this.overflow &&
          matched.length === contexts.length &&
          matched.every((state) =>
            this.safe(this.evaluate(argument, copy(state)), state, rule.redirectKind === 'redirect-view-name')
          ),
      }
    }
    return undefined
  }
}

export function assessJavaRedirect(
  node: JavaRedirectNode,
  rules: JavaRedirectSinkRule[] = JAVA_OPEN_REDIRECT_SINKS,
  receiverTypes: string[] = []
): JavaRedirectAssessment | undefined {
  if (!['CallExpression', 'NewExpression'].includes(node.type ?? '')) return undefined
  if (!rules.some((rule) => rule.fsig.split('.').pop() === method(node))) return undefined
  return new RedirectProof(node).assess(rules, receiverTypes)
}
