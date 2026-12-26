/** Local, conservative proofs for the opt-in JNDI/LDAP checker. */
export interface JavaGuardNode {
  type?: string
  name?: string
  value?: unknown
  literalType?: string
  operator?: string
  parent?: JavaGuardNode | null
  id?: JavaGuardNode
  callee?: JavaGuardNode
  object?: JavaGuardNode
  property?: JavaGuardNode
  arguments?: JavaGuardNode[]
  parameters?: JavaGuardNode[]
  body?: JavaGuardNode | JavaGuardNode[]
  init?: JavaGuardNode
  varType?: JavaGuardNode
  left?: JavaGuardNode
  right?: JavaGuardNode
  argument?: JavaGuardNode
  expression?: JavaGuardNode
  test?: JavaGuardNode
  consequent?: JavaGuardNode
  alternative?: JavaGuardNode
  properties?: JavaGuardNode[]
  key?: JavaGuardNode
  elements?: JavaGuardNode[]
  from?: JavaGuardNode
  imported?: JavaGuardNode
  local?: JavaGuardNode
  loc?: { sourcefile?: string; start?: { line?: number; column?: number } }
  [key: string]: unknown
}

export const JNDI_TYPES = [
  'javax.naming.Context',
  'javax.naming.InitialContext',
  'javax.naming.directory.DirContext',
  'javax.naming.directory.InitialDirContext',
  'javax.naming.ldap.LdapContext',
  'javax.naming.ldap.InitialLdapContext',
  'org.springframework.jndi.JndiTemplate',
]
export const LDAP_CONTEXT_TYPES = JNDI_TYPES.slice(2, 6)
export const LDAP_TEMPLATE_TYPE = 'org.springframework.ldap.core.LdapTemplate'

export interface JndiLdapSinkRule {
  args: string[]
  attribute: string[]
  calleeType: string
  fsig: string
  argNum?: number
}

export function builtinJndiLdapRule() {
  const sinks: JndiLdapSinkRule[] = JNDI_TYPES.map((calleeType) => ({
    args: ['0'],
    attribute: ['JavaJndiLookup', 'CWE-74'],
    calleeType,
    fsig: 'lookup',
  }))
  sinks.push({
    args: ['0'],
    attribute: ['JavaJndiLookup', 'CWE-74'],
    calleeType: 'com.sun.rowset.JdbcRowSetImpl',
    fsig: 'setDataSourceName',
  })
  for (const calleeType of LDAP_CONTEXT_TYPES) {
    for (const argNum of [3, 4]) {
      sinks.push({
        args: argNum === 4 ? ['0', '1', '2'] : ['0', '1'],
        attribute: ['JavaLdapInjection', 'CWE-90'],
        calleeType,
        fsig: 'search',
        argNum,
      })
    }
  }
  for (const fsig of ['search', 'authenticate']) {
    sinks.push({
      args: ['0', '1'],
      attribute: ['JavaLdapInjection', 'CWE-90'],
      calleeType: LDAP_TEMPLATE_TYPE,
      fsig,
    })
  }
  const sources = ['javax.servlet.http.HttpServletRequest', 'jakarta.servlet.http.HttpServletRequest'].flatMap(
    (calleeType) =>
      ['getParameter', 'getHeader', 'getQueryString', 'getRequestURI'].map((fsig) => ({
        calleeType,
        fsig,
        kind: 'JAVA_INPUT',
      }))
  )
  return {
    checkerIds: ['taint_flow_java_jndi_ldap_guard'],
    sources: { FuncCallReturnValueTaintSource: sources },
    sinks: { FuncCallTaintSink: sinks },
  }
}

interface GuardContext {
  definitions: Map<string, JavaGuardNode>
  names: Set<string>
  arrays: Set<string>
  imports: Map<string, string>
  shadowed: Set<string>
}

function children(node: JavaGuardNode): JavaGuardNode[] {
  const result: JavaGuardNode[] = []
  for (const [key, value] of Object.entries(node)) {
    if (['parent', 'loc', '_meta', 'comments'].includes(key)) continue
    for (const item of Array.isArray(value) ? value : [value]) {
      if (item && typeof item === 'object' && typeof item.type === 'string') result.push(item)
    }
  }
  return result
}

function walk(root: JavaGuardNode, visitor: (node: JavaGuardNode) => void): void {
  const pending = [root]
  const seen = new Set<JavaGuardNode>()
  while (pending.length) {
    const node = pending.pop()!
    if (seen.has(node)) continue
    seen.add(node)
    visitor(node)
    pending.push(...children(node))
  }
}

export function javaGuardName(node: JavaGuardNode | undefined): string {
  if (node?.type === 'Identifier') return node.name ?? ''
  if (node?.type === 'MemberAccess') {
    const owner = javaGuardName(node.object)
    return owner ? `${owner}.${javaGuardName(node.property)}` : ''
  }
  return ''
}

function method(node: JavaGuardNode | undefined): string {
  return node?.type === 'CallExpression' ? javaGuardName(node.callee?.property) : ''
}

function literal(node: JavaGuardNode | undefined): string | undefined {
  return node?.type === 'Literal' && typeof node.value === 'string' ? node.value : undefined
}

function ownerIs(node: JavaGuardNode | undefined, qualified: string, context: GuardContext): boolean {
  const name = javaGuardName(node)
  const first = name.split('.')[0]
  if (context.shadowed.has(first)) return false
  return name === qualified || context.imports.get(name) === qualified
}

function staticCall(node: JavaGuardNode | undefined, owner: string, name: string, context: GuardContext): boolean {
  return method(node) === name && ownerIs(node?.callee?.object, owner, context)
}

/** Accept only a positive, anchored character class whose alphabet excludes dots and colons. */
export function isStrictJndiNamePattern(pattern: string): boolean {
  const match = /^\^\[([^\]]+)\]\+(?:\$|\\z)$/.exec(pattern)
  if (!match) return false
  const alphabet = match[1].replace(/a-z|A-Z|0-9/g, '')
  // A literal hyphen must be at an edge of the original class, never a new range.
  if (alphabet.includes('-') && !match[1].startsWith('-') && !match[1].endsWith('-')) return false
  return /^[A-Za-z0-9_/-]*$/.test(alphabet) && (alphabet.match(/-/g)?.length ?? 0) <= 1
}

function resolve(
  node: JavaGuardNode | undefined,
  context: GuardContext,
  seen = new Set<string>()
): JavaGuardNode | undefined {
  if (node?.type !== 'Identifier' || !node.name || seen.has(node.name)) return node
  const definition = context.definitions.get(node.name)
  if (!definition) return node
  seen.add(node.name)
  return resolve(definition, context, seen)
}

function immutableNames(node: JavaGuardNode | undefined, context: GuardContext): boolean {
  const value = resolve(node, context)
  return Boolean(
    staticCall(value, 'java.util.Set', 'of', context) &&
    value?.arguments?.length &&
    value.arguments.every((item) => {
      const name = literal(item)
      return name !== undefined && /^[A-Za-z0-9_/-]+$/.test(name)
    })
  )
}

function union(a: Set<string>, b: Set<string>): Set<string> {
  return new Set([...a, ...b])
}

function writtenNames(node: JavaGuardNode): Set<string> {
  const names = new Set<string>()
  walk(node, (item) => {
    const target =
      item.type === 'AssignmentExpression'
        ? item.left
        : item.type === 'UnaryExpression' && ['++', '--'].includes(item.operator ?? '')
          ? item.argument
          : undefined
    if (target?.type === 'Identifier' && target.name) names.add(target.name)
  })
  return names
}

function conditionNames(node: JavaGuardNode | undefined, truth: boolean, context: GuardContext): Set<string> {
  const facts = conditionNamesWithoutWrites(node, truth, context)
  if (node) for (const name of writtenNames(node)) facts.delete(name)
  return facts
}

function conditionNamesWithoutWrites(
  node: JavaGuardNode | undefined,
  truth: boolean,
  context: GuardContext
): Set<string> {
  if (!node) return new Set()
  if (node.type === 'UnaryExpression' && node.operator === '!') return conditionNames(node.argument, !truth, context)
  if (node.type === 'BinaryExpression' && ['&&', '||'].includes(node.operator ?? '')) {
    const left = conditionNames(node.left, truth, context)
    const right = conditionNames(node.right, truth, context)
    return (node.operator === '&&') === truth
      ? union(left, right)
      : new Set([...left].filter((name) => right.has(name)))
  }
  if (!truth || node.type !== 'CallExpression') return new Set()
  let checked: JavaGuardNode | undefined
  let pattern: JavaGuardNode | undefined
  if (method(node) === 'matches' && node.arguments?.length === 1) {
    checked = node.callee?.object
    pattern = node.arguments[0]
  } else if (staticCall(node, 'java.util.regex.Pattern', 'matches', context) && node.arguments?.length === 2) {
    ;[pattern, checked] = node.arguments
  } else if (method(node) === 'matches' && node.arguments?.length === 0) {
    const matcher = node.callee?.object
    const compile = matcher?.callee?.object
    if (method(matcher) === 'matcher' && staticCall(compile, 'java.util.regex.Pattern', 'compile', context)) {
      checked = matcher?.arguments?.[0]
      pattern = compile?.arguments?.[0]
    }
  }
  if (checked?.type === 'Identifier' && checked.name && isStrictJndiNamePattern(literal(pattern) ?? ''))
    return new Set([checked.name])
  if (method(node) === 'contains' && node.arguments?.length === 1 && immutableNames(node.callee?.object, context)) {
    const value = node.arguments[0]
    if (value.type === 'Identifier' && value.name) return new Set([value.name])
  }
  return new Set()
}

function terminates(node: JavaGuardNode | undefined): boolean {
  if (!node) return false
  if (['ReturnStatement', 'ThrowStatement'].includes(node.type ?? '')) return true
  if (node.type === 'ScopedStatement' && Array.isArray(node.body)) return node.body.some(terminates)
  return node.type === 'IfStatement' && terminates(node.consequent) && terminates(node.alternative)
}

function references(node: JavaGuardNode, name: string): boolean {
  let found = false
  walk(node, (item) => {
    if (item.type === 'Identifier' && item.name === name) found = true
  })
  return found
}

function invalidate(name: string, context: GuardContext): void {
  const pending = [name]
  const seen = new Set<string>()
  while (pending.length) {
    const current = pending.pop()!
    if (seen.has(current)) continue
    seen.add(current)
    context.names.delete(current)
    context.arrays.delete(current)
    context.definitions.delete(current)
    for (const [alias, definition] of context.definitions) {
      if (references(definition, current)) pending.push(alias)
    }
  }
}

function invalidateWrites(node: JavaGuardNode, context: GuardContext): void {
  walk(node, (item) => {
    let target: JavaGuardNode | undefined
    if (item.type === 'AssignmentExpression') target = item.left
    if (item.type === 'UnaryExpression' && ['++', '--'].includes(item.operator ?? '')) target = item.argument
    if (target?.type === 'Identifier' && target.name) invalidate(target.name, context)
    // Mutations through aliases, array elements, or fluent builders invalidate their initializer proof.
    if (target?.type === 'MemberAccess' || target?.type === 'SliceExpression') {
      for (const name of [...context.definitions.keys()]) if (references(target, name)) invalidate(name, context)
    }
    if (item.type === 'CallExpression' && item.callee?.object?.type === 'Identifier') {
      const name = item.callee.object.name
      if (name && context.definitions.has(name) && !['contains', 'matches'].includes(method(item)))
        invalidate(name, context)
    }
  })
}

function preceding(node: JavaGuardNode, context: GuardContext): void {
  invalidateWrites(node, context)
  if (node.type === 'VariableDeclaration' && node.id?.name) {
    const name = node.id.name
    invalidate(name, context)
    context.shadowed.add(name)
    if (node.init && !references(node.init, name)) context.definitions.set(name, node.init)
    if (node.varType?.type === 'ArrayType') context.arrays.add(name)
  } else if (
    node.type === 'AssignmentExpression' &&
    node.operator === '=' &&
    node.left?.type === 'Identifier' &&
    node.left.name &&
    node.right
  ) {
    if (!references(node.right, node.left.name)) context.definitions.set(node.left.name, node.right)
  } else if (node.type === 'IfStatement') {
    let facts = new Set<string>()
    if (terminates(node.consequent)) facts = union(facts, conditionNames(node.test, false, context))
    if (terminates(node.alternative)) facts = union(facts, conditionNames(node.test, true, context))
    for (const name of writtenNames(node)) facts.delete(name)
    context.names = union(context.names, facts)
  }
}

function findPath(root: JavaGuardNode, target: JavaGuardNode): JavaGuardNode[] {
  const parents = new Map<JavaGuardNode, JavaGuardNode | undefined>([[root, undefined]])
  const pending = [root]
  while (pending.length) {
    const node = pending.pop()!
    if (node === target) {
      const path = [node]
      let current = parents.get(node)
      while (current) {
        path.unshift(current)
        current = parents.get(current)
      }
      return path
    }
    for (const child of children(node)) {
      if (!parents.has(child)) {
        parents.set(child, node)
        pending.push(child)
      }
    }
  }
  return []
}

function staticFinalField(field: JavaGuardNode, source: string): boolean {
  if (Array.isArray(field.modifiers) && field.modifiers.includes('static') && field.modifiers.includes('final'))
    return true
  const location = field.id?.loc?.start ?? field.loc?.start
  if (!source || !location?.line || !location.column) return false
  const lines = source.split('\n')
  const prefix = [
    ...lines.slice(0, location.line - 1),
    lines[location.line - 1]?.slice(0, location.column - 1) ?? '',
  ].join('\n')
  // The Java parser omits field modifiers. Read only the declaration's token prefix;
  // quoted strings and comments cannot supply modifier tokens.
  const tokens = (
    prefix.match(/"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\/\*[\s\S]*?\*\/|\/\/[^\n]*|[A-Za-z_$][\w$]*|[{};]/g) ?? []
  ).filter((token) => !token.startsWith('//') && !token.startsWith('/*'))
  let boundary = tokens.length - 1
  while (boundary >= 0 && !['{', '}', ';'].includes(tokens[boundary])) boundary--
  const header = tokens.slice(boundary + 1)
  return header.includes('static') && header.includes('final')
}

function contextAt(call: JavaGuardNode, scopeNode?: JavaGuardNode, source = ''): GuardContext {
  const context: GuardContext = {
    definitions: new Map(),
    names: new Set(),
    arrays: new Set(),
    imports: new Map(),
    shadowed: new Set(),
  }
  const ancestors: JavaGuardNode[] = []
  const seen = new Set<JavaGuardNode>()
  let current: JavaGuardNode | null | undefined = call
  while (current && !seen.has(current)) {
    ancestors.unshift(current)
    seen.add(current)
    current = current.parent
  }
  const path = ancestors.length > 1 ? ancestors : scopeNode ? findPath(scopeNode, call) : []
  const root = path[0]
  if (!root) return context
  for (const item of Array.isArray(root.body) ? root.body : []) {
    if (item.init?.type === 'ImportExpression' && item.id?.name) {
      const from = literal(item.init.from)
      const imported = javaGuardName(item.init.imported)
      if (from && imported) context.imports.set(item.id.name, `${from}.${imported}`)
    }
  }
  const owner = [...path].reverse().find((item) => item.type === 'ClassDefinition')
  if (owner && Array.isArray(owner.body)) {
    for (const field of owner.body) {
      if (field.type !== 'VariableDeclaration' || !field.id?.name || !field.init) continue
      const name = field.id.name
      // Set.of is immutable. Any reassignment anywhere in this class defeats the constant proof.
      let written = false
      walk(owner, (item) => {
        if (item.type === 'AssignmentExpression' && javaGuardName(item.left).split('.').pop() === name) written = true
      })
      if (!written && staticFinalField(field, source) && /^[A-Z][A-Z0-9_]*$/.test(name))
        context.definitions.set(name, field.init)
      context.shadowed.add(name)
    }
  }
  const functionIndex = path.map((item) => item.type).lastIndexOf('FunctionDefinition')
  if (functionIndex < 0) return context
  for (const parameter of path[functionIndex].parameters ?? []) {
    const name = parameter.id?.name
    if (!name) continue
    invalidate(name, context)
    context.shadowed.add(name)
    if (parameter.varType?.type === 'ArrayType') context.arrays.add(name)
  }
  for (let index = functionIndex; index < path.length - 1; index++) {
    const parent = path[index]
    const child = path[index + 1]
    if (parent.type === 'ScopedStatement' && Array.isArray(parent.body)) {
      for (const statement of parent.body) {
        if (statement === child) break
        preceding(statement, context)
      }
    } else if (parent.type === 'IfStatement') {
      invalidateWrites(parent.test ?? {}, context)
      if (child === parent.consequent || child === parent.alternative)
        context.names = union(context.names, conditionNames(parent.test, child === parent.consequent, context))
    } else if (
      ['WhileStatement', 'ForStatement', 'RangeStatement', 'TryStatement', 'CatchClause'].includes(parent.type ?? '')
    ) {
      // Do not carry a one-iteration proof across loops or a caught throw across try/catch.
      context.names.clear()
      context.definitions.clear()
    }
  }
  // An assignment hidden in a sink argument must not reuse a preceding validation.
  invalidateWrites({ type: 'TupleExpression', elements: call.arguments ?? [] }, context)
  return context
}

function safeJndi(node: JavaGuardNode | undefined, context: GuardContext): boolean {
  const value = resolve(node, context)
  if (value?.type !== 'BinaryExpression' || value.operator !== '+' || literal(value.left) !== 'java:comp/env/')
    return false
  return value.right?.type === 'Identifier' && !!value.right.name && context.names.has(value.right.name)
}

type LdapPosition = 'filter' | 'dn'

function attribute(node: JavaGuardNode | undefined): boolean {
  return /^[A-Za-z][A-Za-z0-9-]*$/.test(literal(node) ?? '')
}

function nameBuilder(node: JavaGuardNode | undefined, context: GuardContext): boolean {
  if (staticCall(node, 'org.springframework.ldap.support.LdapNameBuilder', 'newInstance', context)) {
    return (
      (node?.arguments?.length ?? 0) === 0 ||
      (node?.arguments?.length === 1 && literal(node.arguments[0]) !== undefined)
    )
  }
  return (
    method(node) === 'add' &&
    node?.arguments?.length === 2 &&
    attribute(node.arguments[0]) &&
    nameBuilder(node.callee?.object, context)
  )
}

function queryBuilder(node: JavaGuardNode | undefined, context: GuardContext): 'query' | 'condition' | undefined {
  if (
    staticCall(node, 'org.springframework.ldap.query.LdapQueryBuilder', 'query', context) &&
    node?.arguments?.length === 0
  )
    return 'query'
  const parent = node?.callee?.object
  const kind = queryBuilderParent(parent, context)
  if (
    ['where', 'and', 'or'].includes(method(node)) &&
    kind === 'query' &&
    node?.arguments?.length === 1 &&
    attribute(node.arguments[0])
  )
    return 'condition'
  if (method(node) === 'is' && kind === 'condition' && node?.arguments?.length === 1) return 'query'
  if (
    method(node) === 'base' &&
    kind === 'query' &&
    node?.arguments?.length === 1 &&
    literal(node.arguments[0]) !== undefined
  )
    return 'query'
  return undefined
}

function queryBuilderParent(node: JavaGuardNode | undefined, context: GuardContext): 'query' | 'condition' | undefined {
  return node?.type === 'CallExpression' ? queryBuilder(node, context) : undefined
}

function safeLdap(
  node: JavaGuardNode | undefined,
  position: LdapPosition,
  context: GuardContext,
  seen = new Set<JavaGuardNode>()
): boolean {
  const value = resolve(node, context)
  if (!value || seen.has(value)) return false
  seen = new Set(seen).add(value)
  if (value.type === 'Literal') return true
  if (method(value) === 'toString' && value.arguments?.length === 0)
    return safeLdap(value.callee?.object, position, context, seen)
  if (value.type === 'BinaryExpression' && value.operator === '+')
    return safeLdap(value.left, position, context, seen) && safeLdap(value.right, position, context, seen)
  if (
    staticCall(
      value,
      'org.springframework.ldap.support.LdapEncoder',
      position === 'filter' ? 'filterEncode' : 'nameEncode',
      context
    ) &&
    value.arguments?.length === 1
  )
    return true
  if (
    position === 'dn' &&
    staticCall(value, 'javax.naming.ldap.Rdn', 'escapeValue', context) &&
    value.arguments?.length === 1
  )
    return true
  const encoder = value.callee?.object
  if (
    method(value) === (position === 'filter' ? 'encodeForLDAP' : 'encodeForDN') &&
    value.arguments?.length === 1 &&
    staticCall(encoder, 'org.owasp.esapi.ESAPI', 'encoder', context) &&
    encoder?.arguments?.length === 0
  )
    return true
  return (
    position === 'dn' &&
    ['build', 'toString'].includes(method(value)) &&
    value.arguments?.length === 0 &&
    nameBuilder(value.callee?.object, context)
  )
}

function parameterArray(node: JavaGuardNode | undefined, context: GuardContext): boolean {
  if (node?.type === 'Identifier' && node.name && context.arrays.has(node.name)) return true
  const value = resolve(node, context)
  return (
    value?.type === 'ObjectExpression' &&
    Array.isArray(value.properties) &&
    value.properties.every(
      (item) => item.type === 'ObjectProperty' && item.key?.type === 'Literal' && typeof item.key.value === 'number'
    )
  )
}

export type JndiLdapSinkFamily = 'jndi' | 'ldap-context' | 'ldap-template'

/** Positions proven safe; the caller masks only these positions in a private call-info view. */
export function safeJndiLdapArguments(
  call: JavaGuardNode,
  family: JndiLdapSinkFamily,
  scopeNode?: JavaGuardNode,
  source = ''
): Set<number> {
  const safe = new Set<number>()
  const context = contextAt(call, scopeNode, source)
  const args = call.arguments ?? []
  if (family === 'jndi') {
    if (method(call) === 'lookup' && safeJndi(args[0], context)) safe.add(0)
    return safe
  }
  if (safeLdap(args[0], 'dn', context)) safe.add(0)
  if (safeLdap(args[1], 'filter', context)) safe.add(1)
  if (family === 'ldap-template' && queryBuilder(resolve(args[0], context), context) === 'query') safe.add(0)
  if (
    family === 'ldap-context' &&
    method(call) === 'search' &&
    args.length === 4 &&
    /\{\d+\}/.test(literal(args[1]) ?? '') &&
    parameterArray(args[2], context)
  )
    safe.add(2)
  return safe
}
