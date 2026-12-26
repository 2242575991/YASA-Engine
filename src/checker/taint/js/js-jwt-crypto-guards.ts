import { parse } from '@babel/parser'
import * as t from '@babel/types'

export type GuardKind =
  | 'jwt-decode'
  | 'jwt-verify'
  | 'weak-hash'
  | 'legacy-cipher'
  | 'tls-verification'
  | 'timing-compare'

export interface GuardRule {
  fsig: string
  kind: GuardKind
  cwe: string
  message: string
}

export interface GuardIssue {
  rule: GuardRule
  node: t.Node
  source?: t.Node
}

export const CHECKER_ID = 'taint_flow_js_jwt_crypto_guard'

const messages: Record<GuardKind, [string, string]> = {
  'jwt-decode': ['CWE-347', 'Untrusted JWT decoded without prior successful verification'],
  'jwt-verify': ['CWE-347', 'JWT verification requires a strong algorithm allowlist and expiration checking'],
  'weak-hash': ['CWE-328', 'Untrusted password or secret passed to MD5/SHA-1 hashing'],
  'legacy-cipher': ['CWE-327', 'Deprecated createCipher uses unsafe password-based key/IV derivation'],
  'tls-verification': ['CWE-295', 'TLS certificate verification explicitly disabled'],
  'timing-compare': ['CWE-208', 'Secret values compared without a constant-time comparison'],
}

const signatures: Record<GuardKind, string[]> = {
  'jwt-decode': ['jsonwebtoken.decode', 'jose.decodeJwt'],
  'jwt-verify': ['jsonwebtoken.verify', 'jose.jwtVerify'],
  'weak-hash': ['crypto.createHash'],
  'legacy-cipher': ['crypto.createCipher'],
  'tls-verification': ['https.Agent', 'tls.connect'],
  'timing-compare': ['secret.compare'],
}

export const DEFAULT_GUARD_RULES: GuardRule[] = Object.entries(signatures).flatMap(([kind, names]) =>
  names.map((fsig) => ({
    fsig,
    kind: kind as GuardKind,
    cwe: messages[kind as GuardKind][0],
    message: messages[kind as GuardKind][1],
  }))
)

const strongAlgorithms = new Map([
  ['HS256', 'HS'],
  ['HS384', 'HS'],
  ['HS512', 'HS'],
  ['RS256', 'RS'],
  ['RS384', 'RS'],
  ['RS512', 'RS'],
  ['PS256', 'PS'],
  ['PS384', 'PS'],
  ['PS512', 'PS'],
  ['ES256', 'ES'],
  ['ES384', 'ES'],
  ['ES512', 'ES'],
  ['EdDSA', 'EdDSA'],
])

const UNKNOWN = Symbol('unknown static value')

/** Only statically established, nonempty, single-family allowlists are guards. */
export function jwtOptionsAreSafe(options: unknown): boolean {
  if (!options || typeof options !== 'object') return false
  const { algorithms, ignoreExpiration } = options as Record<string, unknown>
  if (!Array.isArray(algorithms) || algorithms.length === 0) return false
  if (ignoreExpiration !== undefined && ignoreExpiration !== false) return false
  const families = algorithms.map((algorithm) =>
    typeof algorithm === 'string' ? strongAlgorithms.get(algorithm) : undefined
  )
  return families.every((family) => family !== undefined && family === families[0])
}

interface Value {
  literal?: unknown
  api?: string
  source?: t.Node
  secret?: boolean
  shape?: 'object' | 'array'
  hashRule?: GuardRule
}

interface Flow {
  variables: Map<string, Value>
  fields: Map<Value, Map<string, Value>>
  verified: Set<Value>
  terminated: boolean
}

const unknownValue = (): Value => ({ literal: UNKNOWN })
const defaultApis: Record<string, string> = {
  jwt: 'jsonwebtoken',
  jsonwebtoken: 'jsonwebtoken',
  jose: 'jose',
  jwtVerify: 'jose.jwtVerify',
  decodeJwt: 'jose.decodeJwt',
  crypto: 'crypto',
  https: 'https',
  tls: 'tls',
  console: 'console',
  process: 'process',
}
const secretName = (name: string): boolean =>
  /password|passwd|pwd|secret|credential|privatekey|apikey|token|signature|digest|hmac/i.test(name)

function clone(flow: Flow): Flow {
  return {
    variables: new Map(flow.variables),
    fields: new Map([...flow.fields].map(([key, fields]) => [key, new Map(fields)])),
    verified: new Set(flow.verified),
    terminated: flow.terminated,
  }
}

function joinValue(left: Value, right: Value): Value {
  if (left === right) return left
  return {
    literal: left.literal === right.literal ? left.literal : UNKNOWN,
    api: left.api === right.api ? left.api : undefined,
    source: left.source || right.source,
    secret: left.secret || right.secret,
    hashRule: left.hashRule === right.hashRule ? left.hashRule : undefined,
  }
}

function joinMap<K>(left: Map<K, Value>, right: Map<K, Value>): Map<K, Value> {
  const result = new Map<K, Value>()
  for (const key of new Set([...left.keys(), ...right.keys()])) {
    result.set(key, joinValue(left.get(key) || unknownValue(), right.get(key) || unknownValue()))
  }
  return result
}

function merge(target: Flow, left: Flow, right: Flow): void {
  if (left.terminated || right.terminated) {
    Object.assign(target, clone(left.terminated ? right : left))
    target.terminated = left.terminated && right.terminated
    return
  }
  target.variables = joinMap(left.variables, right.variables)
  target.fields = new Map()
  for (const key of new Set([...left.fields.keys(), ...right.fields.keys()])) {
    target.fields.set(key, joinMap(left.fields.get(key) || new Map(), right.fields.get(key) || new Map()))
  }
  target.verified = new Set([...left.verified].filter((value) => right.verified.has(value)))
  target.terminated = false
}

function normalizeModule(name: string): string {
  return name.replace(/^node:/, '')
}

function propertyName(node: t.Node | null | undefined, computed = false): string | undefined {
  if (!computed && t.isIdentifier(node)) return node.name
  if (t.isStringLiteral(node) || t.isNumericLiteral(node)) return String(node.value)
  return undefined
}

/** A bounded intraprocedural pass over the analyzer's cached JS/TS source. */
export function analyzeJwtCrypto(
  source: string,
  filename = 'input.js',
  rules: readonly GuardRule[] = DEFAULT_GUARD_RULES
): GuardIssue[] {
  const ast = parse(source, {
    sourceType: 'unambiguous',
    sourceFilename: filename,
    plugins: /\.[cm]?tsx?$/.test(filename) ? ['typescript', 'jsx', 'decorators-legacy'] : ['jsx', 'decorators-legacy'],
  })
  const issues: GuardIssue[] = []
  const seen = new Set<string>()
  const flow: Flow = {
    variables: new Map(Object.entries(defaultApis).map(([name, api]) => [name, { api, literal: UNKNOWN }])),
    fields: new Map(),
    verified: new Set(),
    terminated: false,
  }
  const findRule = (api: string | undefined, kind?: GuardKind): GuardRule | undefined =>
    rules.find((rule) => rule.fsig === api && (!kind || rule.kind === kind))

  function report(rule: GuardRule | undefined, node: t.Node, value?: Value): void {
    if (!rule) return
    const key = `${rule.kind}:${node.start}:${node.end}`
    if (seen.has(key)) return
    seen.add(key)
    issues.push({ rule, node, source: value?.source })
  }

  function fields(value: Value, state: Flow): Map<string, Value> {
    let result = state.fields.get(value)
    if (!result) {
      result = new Map()
      state.fields.set(value, result)
    }
    return result
  }

  function member(value: Value, key: string | undefined, node: t.Node, state: Flow): Value {
    if (key === undefined) return { source: value.source, secret: value.secret, literal: UNKNOWN }
    const properties = fields(value, state)
    const known = properties.get(key)
    if (known) return known
    const untrusted = value.source || (value.api === 'process' && (key === 'argv' || key === 'env') ? node : undefined)
    const result: Value = {
      api: value.api ? `${value.api}.${key}` : undefined,
      source: untrusted,
      secret: value.secret || secretName(key),
      literal: value.shape && !properties.has('*') ? undefined : UNKNOWN,
    }
    // Module methods need no value identity. Do not turn a method read on only
    // one branch into a possibly absent method when the branches are merged.
    if (!value.api || untrusted) properties.set(key, result)
    return result
  }

  function constant(value: Value, state: Flow, visited = new Set<Value>()): unknown {
    if (!value.shape) return value.literal
    if (visited.has(value)) return UNKNOWN
    const next = new Set(visited).add(value)
    const properties = fields(value, state)
    if (properties.has('*')) return UNKNOWN
    if (value.shape === 'array') {
      return [...properties.values()].map((item) => constant(item, state, next))
    }
    return Object.fromEntries([...properties].map(([key, item]) => [key, constant(item, state, next)]))
  }

  function identifier(node: t.Identifier, state: Flow): Value {
    const bound = state.variables.get(node.name)
    if (bound) return bound
    const value: Value = defaultApis[node.name]
      ? { api: defaultApis[node.name], literal: UNKNOWN }
      : {
          literal: UNKNOWN,
          source: /^(req|request|ctx|event|input)$/.test(node.name) || secretName(node.name) ? node : undefined,
          secret: secretName(node.name),
        }
    state.variables.set(node.name, value)
    return value
  }

  function bind(pattern: t.Node, value: Value, state: Flow): void {
    if (t.isIdentifier(pattern)) {
      state.variables.set(pattern.name, value)
    } else if (t.isAssignmentPattern(pattern)) {
      bind(pattern.left, value.literal === undefined ? expression(pattern.right, state) : value, state)
    } else if (t.isRestElement(pattern)) {
      bind(pattern.argument, value, state)
    } else if (t.isObjectPattern(pattern)) {
      for (const property of pattern.properties) {
        if (t.isRestElement(property)) bind(property.argument, { source: value.source, literal: UNKNOWN }, state)
        else bind(property.value, member(value, propertyName(property.key, property.computed), property, state), state)
      }
    } else if (t.isArrayPattern(pattern)) {
      pattern.elements.forEach((element, index) => {
        if (element) bind(element, member(value, String(index), element, state), state)
      })
    } else if (t.isTSParameterProperty(pattern)) {
      bind(pattern.parameter, value, state)
    }
  }

  function assign(node: t.Node, value: Value, state: Flow): void {
    if (t.isMemberExpression(node) || t.isOptionalMemberExpression(node)) {
      const object = expression(node.object, state)
      const key = propertyName(node.property, node.computed)
      if (node.computed) expression(node.property, state)
      const properties = fields(object, state)
      if (key === undefined) {
        for (const [name, previous] of properties) properties.set(name, joinValue(previous, value))
        properties.set('*', unknownValue())
      } else properties.set(key, value)
    } else bind(node, value, state)
  }

  function analyzeFunction(node: t.Function, state: Flow): void {
    const local = clone(state)
    // A callback/closure can run later, after a token or verifier has changed.
    local.verified.clear()
    local.terminated = false
    for (const parameter of node.params) {
      const names = Object.keys(t.getBindingIdentifiers(parameter))
      bind(parameter, { literal: UNKNOWN, source: parameter, secret: names.some(secretName) }, local)
    }
    if (t.isBlockStatement(node.body)) block(node.body.body, local)
    else expression(node.body, local)
  }

  function call(
    node: t.CallExpression | t.OptionalCallExpression | t.NewExpression,
    state: Flow,
    usage: 'value' | 'log',
    awaited: boolean
  ): Value {
    if (
      t.isIdentifier(node.callee, { name: 'require' }) &&
      !state.variables.has('require') &&
      t.isStringLiteral(node.arguments[0])
    ) {
      return { api: normalizeModule(node.arguments[0].value), literal: UNKNOWN }
    }
    const callee = expression(node.callee, state)
    const pureLog = /^console\.(log|info|debug|warn|error)$/.test(callee.api || '')
    const args = node.arguments.map((argument) => expression(argument, state, pureLog ? 'log' : 'value'))
    const rule = findRule(callee.api)
    const token = args[0] || unknownValue()
    const optional =
      (t.isOptionalCallExpression(node) && node.optional) ||
      (t.isOptionalMemberExpression(node.callee) && node.callee.optional)
    if (rule?.kind === 'jwt-verify') {
      const safe = jwtOptionsAreSafe(constant(args[2] || unknownValue(), state))
      if (!safe) report(rule, node, token)
      const callback = node.arguments.some(
        (arg, index) => index >= 2 && (t.isFunction(arg) || args[index]?.literal === UNKNOWN)
      )
      if (safe && !optional && !callback && (callee.api !== 'jose.jwtVerify' || awaited)) state.verified.add(token)
      return { literal: UNKNOWN }
    }
    if (rule?.kind === 'jwt-decode') {
      if (token.source && !state.verified.has(token) && usage !== 'log') report(rule, node, token)
      return { ...token, api: undefined }
    }
    if (rule?.kind === 'weak-hash') {
      const algorithm = constant(token, state)
      return {
        literal: UNKNOWN,
        hashRule: typeof algorithm === 'string' && /^(md5|sha-?1)$/i.test(algorithm) ? rule : undefined,
      }
    }
    if (t.isMemberExpression(node.callee) || t.isOptionalMemberExpression(node.callee)) {
      const method = propertyName(node.callee.property, node.callee.computed)
      // The receiver has already been evaluated; reuse its cached value below.
      const receiver = receiverValues.get(node.callee)
      if (receiver?.hashRule && method === 'update') {
        if (token.source && token.secret) report(receiver.hashRule, node, token)
        return receiver
      }
      if (
        receiver?.shape === 'array' &&
        /^(push|pop|shift|unshift|splice|sort|reverse|fill|copyWithin)$/.test(method || '')
      ) {
        fields(receiver, state).set('*', unknownValue())
      }
    }
    if (rule?.kind === 'legacy-cipher')
      report(
        rule,
        node,
        args.find((arg) => arg.source)
      )
    if (
      rule?.kind === 'tls-verification' &&
      args.some((arg) => {
        const options = constant(arg, state)
        return (
          options !== null &&
          typeof options === 'object' &&
          (options as Record<string, unknown>).rejectUnauthorized === false
        )
      })
    )
      report(rule, node)
    if (
      /^crypto\.(scrypt|scryptSync|pbkdf2|pbkdf2Sync|timingSafeEqual)$/.test(callee.api || '') ||
      /^argon2\./.test(callee.api || '')
    )
      return unknownValue()
    // A helper receiving an options object may mutate it. Its old literal
    // contents can no longer prove that verification options are safe.
    if (!pureLog)
      for (const argument of args) {
        if (argument.shape) fields(argument, state).set('*', unknownValue())
      }
    const sourceValue = args.find((arg) => arg.source)
    return { literal: UNKNOWN, source: sourceValue?.source, secret: args.some((arg) => arg.secret) }
  }

  const receiverValues = new WeakMap<t.Node, Value>()

  function expression(
    node: t.Node | null | undefined,
    state: Flow,
    usage: 'value' | 'log' = 'value',
    awaited = false
  ): Value {
    if (!node) return { literal: undefined }
    if (t.isIdentifier(node)) return identifier(node, state)
    if (t.isStringLiteral(node) || t.isBooleanLiteral(node) || t.isNumericLiteral(node)) return { literal: node.value }
    if (t.isNullLiteral(node)) return { literal: null }
    if (t.isFunction(node)) {
      analyzeFunction(node, state)
      return unknownValue()
    }
    if (t.isAwaitExpression(node)) return expression(node.argument, state, usage, true)
    if (
      t.isTSAsExpression(node) ||
      t.isTSTypeAssertion(node) ||
      t.isTSNonNullExpression(node) ||
      t.isParenthesizedExpression(node)
    )
      return expression(node.expression, state, usage, awaited)
    if (t.isCallExpression(node) || t.isOptionalCallExpression(node) || t.isNewExpression(node))
      return call(node, state, usage, awaited)
    if (t.isMemberExpression(node) || t.isOptionalMemberExpression(node)) {
      const object = expression(node.object, state, usage)
      receiverValues.set(node, object)
      if (node.computed) expression(node.property, state)
      return member(object, propertyName(node.property, node.computed), node, state)
    }
    if (t.isObjectExpression(node) || t.isArrayExpression(node)) {
      const value: Value = { shape: t.isArrayExpression(node) ? 'array' : 'object' }
      const properties = fields(value, state)
      if (t.isArrayExpression(node))
        node.elements.forEach((element, index) => {
          if (t.isSpreadElement(element)) expression(element.argument, state)
          properties.set(String(index), t.isSpreadElement(element) ? unknownValue() : expression(element, state))
        })
      else
        for (const property of node.properties) {
          if (t.isSpreadElement(property)) {
            const spread = expression(property.argument, state)
            if (spread.shape === 'object') for (const [key, item] of fields(spread, state)) properties.set(key, item)
            else properties.set('*', unknownValue())
          } else {
            const key = propertyName(property.key, property.computed)
            if (property.computed) expression(property.key, state)
            properties.set(
              key ?? '*',
              t.isObjectMethod(property)
                ? (analyzeFunction(property, state), unknownValue())
                : expression(property.value, state)
            )
          }
        }
      return value
    }
    if (t.isAssignmentExpression(node)) {
      const value = expression(node.right, state)
      assign(node.left, node.operator === '=' ? value : joinValue(expression(node.left, state), value), state)
      return value
    }
    if (t.isUpdateExpression(node)) {
      const value = expression(node.argument, state)
      assign(node.argument, unknownValue(), state)
      return value
    }
    if (t.isConditionalExpression(node)) {
      expression(node.test, state)
      const left = clone(state),
        right = clone(state)
      const leftValue = expression(node.consequent, left, usage)
      const rightValue = expression(node.alternate, right, usage)
      merge(state, left, right)
      return joinValue(leftValue, rightValue)
    }
    if (t.isLogicalExpression(node)) {
      const leftValue = expression(node.left, state)
      const before = clone(state),
        after = clone(state)
      const rightValue = expression(node.right, after, usage)
      merge(state, before, after)
      return joinValue(leftValue, rightValue)
    }
    if (t.isBinaryExpression(node)) {
      const left = expression(node.left, state),
        right = expression(node.right, state)
      if (
        ['==', '===', '!=', '!=='].includes(node.operator) &&
        left.secret &&
        right.secret &&
        (left.source || right.source)
      )
        report(findRule('secret.compare', 'timing-compare'), node, left.source ? left : right)
      return joinValue(left, right)
    }
    if (t.isSequenceExpression(node)) {
      let result = unknownValue()
      for (const child of node.expressions) result = expression(child, state, usage)
      return result
    }
    if (t.isUnaryExpression(node)) {
      const value = expression(node.argument, state)
      if (node.operator === 'delete') assign(node.argument, unknownValue(), state)
      if (node.operator === '!' && typeof value.literal === 'boolean') return { literal: !value.literal }
      return { ...value, literal: UNKNOWN }
    }
    let result = unknownValue()
    for (const key of t.VISITOR_KEYS[node.type] || []) {
      const child = (node as unknown as Record<string, unknown>)[key]
      for (const item of Array.isArray(child) ? child : [child]) {
        if (item && typeof item === 'object' && 'type' in item)
          result = joinValue(result, expression(item as t.Node, state))
      }
    }
    return result
  }

  function declaredNames(nodes: t.Statement[]): string[] {
    return nodes.flatMap((node) => {
      if (t.isExportNamedDeclaration(node) && node.declaration) return declaredNames([node.declaration])
      if (
        t.isVariableDeclaration(node) ||
        t.isFunctionDeclaration(node) ||
        t.isClassDeclaration(node) ||
        t.isImportDeclaration(node)
      )
        return Object.keys(t.getBindingIdentifiers(node, false, true))
      return []
    })
  }

  function block(nodes: t.Statement[], state: Flow, scoped = true): void {
    const names = declaredNames(nodes)
    const previous = new Map(names.map((name) => [name, state.variables.get(name)]))
    for (const name of names) state.variables.set(name, unknownValue())
    for (const node of nodes) {
      if (state.terminated) break
      statement(node, state)
    }
    if (scoped)
      for (const [name, value] of previous) {
        if (value) state.variables.set(name, value)
        else state.variables.delete(name)
      }
  }

  function statement(node: t.Statement, state: Flow): void {
    if (t.isBlockStatement(node)) return block(node.body, state)
    if (t.isExpressionStatement(node)) {
      expression(node.expression, state)
      return
    }
    if (t.isVariableDeclaration(node)) {
      for (const declaration of node.declarations) bind(declaration.id, expression(declaration.init, state), state)
      return
    }
    if (t.isFunctionDeclaration(node)) {
      analyzeFunction(node, state)
      return
    }
    if (t.isImportDeclaration(node)) {
      for (const specifier of node.specifiers) {
        const suffix = t.isImportSpecifier(specifier) ? `.${propertyName(specifier.imported)}` : ''
        state.variables.set(specifier.local.name, {
          api: `${normalizeModule(node.source.value)}${suffix}`,
          literal: UNKNOWN,
        })
      }
      return
    }
    if (t.isIfStatement(node)) {
      const test = expression(node.test, state)
      if (test.literal === true || test.literal === false) {
        const chosen = test.literal ? node.consequent : node.alternate
        if (chosen) statement(chosen, state)
        return
      }
      const left = clone(state),
        right = clone(state)
      statement(node.consequent, left)
      if (node.alternate) statement(node.alternate, right)
      merge(state, left, right)
      return
    }
    if (t.isTryStatement(node)) {
      const success = clone(state),
        failure = clone(state)
      statement(node.block, success)
      if (node.handler) {
        if (node.handler.param) bind(node.handler.param, unknownValue(), failure)
        statement(node.handler.body, failure)
        merge(state, success, failure)
      } else Object.assign(state, success)
      if (node.finalizer) {
        const wasTerminated = state.terminated
        state.terminated = false
        statement(node.finalizer, state)
        state.terminated ||= wasTerminated
      }
      return
    }
    if (t.isReturnStatement(node) || t.isThrowStatement(node)) {
      expression(node.argument, state)
      state.terminated = true
      return
    }
    if (t.isLoop(node)) {
      if (t.isForStatement(node)) {
        if (t.isVariableDeclaration(node.init)) statement(node.init, state)
        else expression(node.init, state)
        expression(node.test, state)
      } else if (t.isWhileStatement(node)) expression(node.test, state)
      else if (t.isDoWhileStatement(node)) {
        /* The first body execution precedes the test. */
      } else {
        const value = expression(node.right, state)
        if (t.isVariableDeclaration(node.left))
          for (const declaration of node.left.declarations) bind(declaration.id, { ...value, literal: UNKNOWN }, state)
        else assign(node.left, { ...value, literal: UNKNOWN }, state)
      }
      const before = clone(state),
        iteration = clone(state)
      statement(node.body, iteration)
      if (t.isForStatement(node)) expression(node.update, iteration)
      if (t.isDoWhileStatement(node)) expression(node.test, iteration)
      iteration.terminated = false
      merge(state, before, iteration)
      return
    }
    if (t.isSwitchStatement(node)) {
      expression(node.discriminant, state)
      const before = clone(state)
      for (const branch of node.cases) {
        const branchFlow = clone(before)
        expression(branch.test, branchFlow)
        block(branch.consequent, branchFlow)
        branchFlow.terminated = false
        merge(state, clone(state), branchFlow)
      }
      return
    }
    if (t.isBreakStatement(node) || t.isContinueStatement(node)) {
      state.terminated = true
      return
    }
    if (t.isExportNamedDeclaration(node) || t.isExportDefaultDeclaration(node)) {
      if (node.declaration) {
        if (t.isStatement(node.declaration)) statement(node.declaration, state)
        else expression(node.declaration, state)
      }
      return
    }
    if (t.isLabeledStatement(node)) {
      statement(node.body, state)
      return
    }
    expression(node, state)
  }

  block(ast.program.body, flow, false)
  return issues
}
