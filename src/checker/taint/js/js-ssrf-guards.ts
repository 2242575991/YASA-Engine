import type { BaseNode } from '../../../types/uast'
import { isIP } from 'net'

/** The small, structural subset of UAST used by this checker. */
export interface UrlGuardNode extends BaseNode {
  name?: string
  value?: unknown
  operator?: string
  computed?: boolean
  id?: UrlGuardNode | null
  init?: UrlGuardNode | null
  object?: UrlGuardNode
  property?: UrlGuardNode
  callee?: UrlGuardNode
  arguments?: UrlGuardNode[]
  elements?: UrlGuardNode[]
  properties?: UrlGuardNode[]
  key?: UrlGuardNode
  left?: UrlGuardNode
  right?: UrlGuardNode
  argument?: UrlGuardNode
  expression?: UrlGuardNode
  test?: UrlGuardNode
  consequent?: UrlGuardNode
  alternative?: UrlGuardNode | null
  body?: UrlGuardNode | UrlGuardNode[]
  parameters?: UrlGuardNode[]
}

type UrlValue = {
  id: number
  parsed?: boolean
  source?: UrlValue
  text?: string
  items?: string[]
  collection?: 'array' | 'set'
  module?: 'ipaddr' | 'net'
  fixed?: boolean
}
type Facts = Map<number, Set<string>>
type Context = { bindings: Map<string, UrlValue>; facts: Facts; nextId: number }

const BLOCKS = new Set(['ScopedStatement', 'BlockStatement', 'CompileUnit'])
const PRIVATE_V4_PARTS = ['unspecified4', 'loopback4', 'private10', 'private192', 'linklocal4']

function fresh(context: Context, extra: Omit<UrlValue, 'id'> = {}): UrlValue {
  return { id: context.nextId++, ...extra }
}

export function urlExpressionName(node?: UrlGuardNode | null): string | undefined {
  if (node?.type === 'Identifier') return node.name
  if (node?.type === 'MemberAccess') {
    const object = urlExpressionName(node.object)
    const property = node.computed ? node.property?.value : node.property?.name
    if (object && typeof property === 'string') return `${object}.${property}`
  }
  return undefined
}

function children(node: UrlGuardNode): UrlGuardNode[] {
  const result: UrlGuardNode[] = []
  for (const [key, value] of Object.entries(node)) {
    if (['parent', 'loc', '_meta', 'extra'].includes(key)) continue
    for (const child of Array.isArray(value) ? value : [value]) {
      if (child && typeof child === 'object' && typeof child.type === 'string') result.push(child)
    }
  }
  return result
}

function statements(node?: UrlGuardNode | null): UrlGuardNode[] {
  if (!node) return []
  return Array.isArray(node.body) ? node.body : node.body ? [node.body] : []
}

function isPublicHostname(hostname: string): boolean {
  const host = hostname.toLowerCase().replace(/^\[|\]$/g, '')
  if (!host || host.endsWith('.') || host === 'localhost' || host.endsWith('.localhost')) return false
  const family = isIP(host)
  if (family === 4) {
    const [a, b] = host.split('.').map(Number)
    return !(
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168) ||
      a >= 224
    )
  }
  if (family === 6) return false // IPv6 literals need a semantic range validator.
  // Reject URL delimiters, noncanonical numeric hosts and wildcard host patterns.
  return /^[a-z][a-z0-9-]*(?:\.[a-z0-9-]+)+$/i.test(host) && !/^(?:0x[0-9a-f]+|[0-9.]+)$/i.test(host)
}

function fixedHttpUrl(text: string): boolean {
  try {
    const url = new URL(text)
    return (
      ['http:', 'https:'].includes(url.protocol) && !url.username && !url.password && isPublicHostname(url.hostname)
    )
  } catch {
    return false
  }
}

function stringParts(node: UrlGuardNode): UrlGuardNode[] {
  return node.type === 'BinaryExpression' && node.operator === '+' && node.left && node.right
    ? [...stringParts(node.left), ...stringParts(node.right)]
    : [node]
}

function fixedEncodedPath(node: UrlGuardNode, context: Context): boolean {
  const parts = stringParts(node)
  const prefix = parts[0]?.value
  if (typeof prefix !== 'string' || !/^https?:\/\/[^/?#]+\//.test(prefix) || !fixedHttpUrl(prefix)) return false
  return parts.every(
    (part) =>
      (part.type === 'Literal' && typeof part.value === 'string') ||
      (part.type === 'CallExpression' &&
        urlExpressionName(part.callee) === 'encodeURIComponent' &&
        !context.bindings.has('encodeURIComponent') &&
        part.arguments?.length === 1)
  )
}

function valueOf(node: UrlGuardNode | null | undefined, context: Context): UrlValue {
  if (!node) return fresh(context)
  if (node.type === 'Literal' && typeof node.value === 'string') {
    return fresh(context, { text: node.value, fixed: fixedHttpUrl(node.value) })
  }
  if (fixedEncodedPath(node, context)) return fresh(context, { fixed: true })
  if (node.type === 'MemberAccess' && ['href', 'origin'].includes(node.property?.name || '')) {
    const object = valueOf(node.object, context)
    if (object.parsed) return object
  }
  const name = urlExpressionName(node)
  if (name) {
    if (!context.bindings.has(name)) context.bindings.set(name, fresh(context))
    return context.bindings.get(name)!
  }
  if (
    node.type === 'NewExpression' &&
    urlExpressionName(node.callee) === 'URL' &&
    !context.bindings.has('URL') &&
    node.arguments?.length === 1
  ) {
    const source = valueOf(node.arguments[0], context)
    return fresh(context, { parsed: true, source, fixed: source.fixed })
  }
  if (node.type === 'TupleExpression') {
    const elements = node.elements || (Array.isArray(node.value) ? (node.value as UrlGuardNode[]) : [])
    if (elements.every((item) => item.type === 'Literal' && typeof item.value === 'string')) {
      return fresh(context, { items: elements.map((item) => item.value as string), collection: 'array' })
    }
  }
  // The JS UAST parser represents array literals as numeric object properties.
  if (
    node.type === 'ObjectExpression' &&
    node.properties?.length &&
    node.properties.every(
      (property, index) =>
        property.key?.value === index && typeof (property.value as UrlGuardNode | undefined)?.value === 'string'
    )
  ) {
    return fresh(context, {
      items: node.properties.map((property) => (property.value as UrlGuardNode).value as string),
      collection: 'array',
    })
  }
  if (node.type === 'NewExpression' && urlExpressionName(node.callee) === 'Set' && !context.bindings.has('Set')) {
    const array = valueOf(node.arguments?.[0], context)
    if (array.items) return fresh(context, { items: array.items, collection: 'set' })
  }
  if (
    node.type === 'CallExpression' &&
    urlExpressionName(node.callee) === 'require' &&
    !context.bindings.has('require')
  ) {
    const moduleName = node.arguments?.[0]?.value
    if (moduleName === 'ipaddr.js') return fresh(context, { module: 'ipaddr' })
    if (moduleName === 'net' || moduleName === 'node:net') return fresh(context, { module: 'net' })
  }
  return fresh(context)
}

function moduleCall(
  node: UrlGuardNode | undefined,
  context: Context,
  module: 'ipaddr' | 'net',
  method: string
): boolean {
  if (node?.type !== 'CallExpression' || node.callee?.property?.name !== method) return false
  const name = urlExpressionName(node.callee.object)
  if (!name) return false
  // Conventional library globals are accepted, but a local shadow must carry import evidence.
  return context.bindings.has(name) ? context.bindings.get(name)?.module === module : name === module
}

function mergeFacts(left: Facts, right: Facts, intersection = false): Facts {
  const result: Facts = new Map()
  for (const id of new Set([...left.keys(), ...right.keys()])) {
    const a = left.get(id) || new Set<string>()
    const b = right.get(id) || new Set<string>()
    const facts = intersection ? [...a].filter((fact) => b.has(fact)) : [...a, ...b]
    if (facts.length) result.set(id, new Set(facts))
  }
  return result
}

function evidence(value: UrlValue, ...facts: string[]): Facts {
  const result: Facts = new Map([[value.id, new Set(facts)]])
  if (value.source) result.set(value.source.id, new Set(facts))
  return result
}

function parsedField(node: UrlGuardNode | undefined, context: Context): { value: UrlValue; field: string } | undefined {
  if (node?.type !== 'MemberAccess') return undefined
  const field = node.computed ? node.property?.value : node.property?.name
  const value = valueOf(node.object, context)
  return value.parsed && typeof field === 'string' ? { value, field } : undefined
}

function hostTarget(node: UrlGuardNode | undefined, context: Context): UrlValue | undefined {
  const field = parsedField(node, context)
  return field?.field === 'hostname' ? field.value : undefined
}

function privatePart(text: string, prefix: boolean): string | undefined {
  if (prefix) {
    if (text === '0.') return 'unspecified4'
    if (text === '127.') return 'loopback4'
    if (text === '10.') return 'private10'
    if (text === '192.168.') return 'private192'
    if (text === '169.254.') return 'linklocal4'
    if (text === 'fc' || text === 'fd') return `private6:${text}`
    if (text === 'fe80:') return 'linklocal6'
  } else {
    if (text === 'localhost') return 'localhost'
    if (text === '::1' || text === '[::1]') return 'loopback6'
    if (text === '169.254.169.254') return 'metadata'
  }
  return undefined
}

function rangeTarget(node: UrlGuardNode | undefined, context: Context): UrlValue | undefined {
  if (node?.type !== 'CallExpression' || node.callee?.property?.name !== 'range') return undefined
  const parse = node.callee.object
  return parse && moduleCall(parse, context, 'ipaddr', 'parse') ? hostTarget(parse.arguments?.[0], context) : undefined
}

/** Facts guaranteed when the expression has the supplied truth value. */
function conditionFacts(node: UrlGuardNode | undefined, truth: boolean, context: Context): Facts {
  if (!node) return new Map()
  if (node.type === 'UnaryExpression' && node.operator === '!') return conditionFacts(node.argument, !truth, context)
  if (node.type === 'BinaryExpression') {
    const { operator, left, right } = node
    if (operator === '&&' || operator === '||') {
      return mergeFacts(
        conditionFacts(left, truth, context),
        conditionFacts(right, truth, context),
        operator === '&&' ? !truth : truth
      )
    }
    if (!['===', '!=='].includes(operator || '')) return new Map()
    const equal = operator === '===' ? truth : !truth
    let field = parsedField(left, context)
    let literal = right?.value
    let expression = left
    if (!field && left?.type === 'Literal') {
      field = parsedField(right, context)
      literal = left.value
      expression = right
    }
    if (equal && typeof literal === 'boolean') return conditionFacts(expression, literal, context)
    if (field && typeof literal === 'string') {
      if (equal && field.field === 'hostname' && isPublicHostname(literal)) return evidence(field.value, 'host')
      if (equal && field.field === 'protocol' && ['http:', 'https:'].includes(literal))
        return evidence(field.value, 'scheme')
      if (equal && field.field === 'origin' && fixedHttpUrl(literal) && new URL(literal).origin === literal) {
        return evidence(field.value, 'host', 'scheme')
      }
      const part = privatePart(literal, false)
      if (!equal && field.field === 'hostname' && part) return evidence(field.value, part)
    }
    const range = rangeTarget(left, context)
    if (equal && range && right?.value === 'unicast') return evidence(range, 'public-range')
    // net.isIP proves literal-IP syntax, never a public address on its own.
    if (left && moduleCall(left, context, 'net', 'isIP') && right?.value === 0 && !equal) {
      const target = hostTarget(left.arguments?.[0], context)
      if (target) return evidence(target, 'ip-literal')
    }
    if (left && moduleCall(left, context, 'net', 'isIP') && right?.value === 4 && equal) {
      const target = hostTarget(left.arguments?.[0], context)
      if (target) return evidence(target, 'ip-literal', 'ipv4-literal')
    }
    return new Map()
  }
  if (node.type !== 'CallExpression') return new Map()
  const { callee } = node
  const method = callee?.property?.name
  if (truth && (method === 'includes' || method === 'has')) {
    const target = parsedField(node.arguments?.[0], context)
    const list = valueOf(callee?.object, context)
    if (target && list.items?.length && list.collection === (method === 'has' ? 'set' : 'array')) {
      if (target.field === 'hostname' && list.items.every(isPublicHostname)) return evidence(target.value, 'host')
      if (target.field === 'protocol' && list.items.every((item) => ['http:', 'https:'].includes(item)))
        return evidence(target.value, 'scheme')
    }
  }
  if (!truth && method === 'startsWith' && typeof node.arguments?.[0]?.value === 'string') {
    const target = hostTarget(callee?.object, context)
    const prefix = node.arguments[0].value as string
    const part = privatePart(prefix, true)
    if (target && part) return evidence(target, part)
    if (target && /^172\.(?:1[6-9]|2\d|3[01])\.$/.test(prefix)) return evidence(target, `private172:${prefix}`)
  }
  if (truth && (moduleCall(node, context, 'ipaddr', 'isValid') || moduleCall(node, context, 'net', 'isIP'))) {
    const target = hostTarget(node.arguments?.[0], context)
    if (target) return evidence(target, 'ip-literal')
  }
  return new Map()
}

function terminates(node?: UrlGuardNode | null): boolean {
  if (!node) return false
  if (node.type === 'ReturnStatement' || node.type === 'ThrowStatement') return true
  if (BLOCKS.has(node.type)) return statements(node).some(terminates)
  return node.type === 'IfStatement' && terminates(node.consequent) && terminates(node.alternative)
}

function invalidateValue(value: UrlValue, context: Context): void {
  context.facts.delete(value.id)
  // A URL object is mutable; aliases must all lose the old proof and raw-string link.
  value.id = context.nextId++
  value.source = undefined
  value.fixed = false
  value.items = undefined
  value.module = undefined
}

function writeTarget(node: UrlGuardNode | undefined, context: Context, replacement?: UrlValue): void {
  const name = urlExpressionName(node)
  if (!name) {
    context.facts.clear()
    return
  }
  if (node?.type === 'MemberAccess') {
    const object = valueOf(node.object, context)
    if (object.parsed || object.collection || object.module) invalidateValue(object, context)
  }
  for (const key of context.bindings.keys()) {
    if (key.startsWith(`${name}.`)) context.bindings.delete(key)
  }
  context.bindings.set(name, replacement || fresh(context))
}

function invalidateWrites(node: UrlGuardNode | undefined, context: Context): void {
  if (!node || node.type === 'FunctionDefinition') return
  if (node.type === 'AssignmentExpression') writeTarget(node.left, context)
  if (node.type === 'VariableDeclaration') writeTarget(node.id || undefined, context)
  if (node.type === 'UnaryExpression' && ['++', '--', 'delete'].includes(node.operator || ''))
    writeTarget(node.argument, context)
  if (node.type === 'CallExpression') {
    const method = node.callee?.property?.name
    const pure =
      ['includes', 'has', 'startsWith', 'range'].includes(method || '') ||
      ['ipaddr.isValid', 'ipaddr.parse', 'net.isIP', 'encodeURIComponent'].includes(
        urlExpressionName(node.callee) || ''
      ) ||
      moduleCall(node, context, 'ipaddr', 'isValid') ||
      moduleCall(node, context, 'ipaddr', 'parse') ||
      moduleCall(node, context, 'net', 'isIP')
    if (!pure) {
      const object = node.callee?.object && valueOf(node.callee.object, context)
      if (object && (object.parsed || object.collection || object.module)) invalidateValue(object, context)
      for (const arg of node.arguments || []) {
        const value = valueOf(arg, context)
        if (value.parsed || value.collection || value.module) invalidateValue(value, context)
      }
    }
  }
  children(node).forEach((child) => invalidateWrites(child, context))
}

function completed(node: UrlGuardNode, context: Context): void {
  if (node.type === 'FunctionDefinition' || node.type === 'ClassDefinition') {
    if (node.id?.name) context.bindings.set(node.id.name, fresh(context))
    return
  }
  if (node.type === 'VariableDeclaration') {
    invalidateWrites(node.init || undefined, context)
    writeTarget(node.id || undefined, context, valueOf(node.init, context))
    return
  }
  if (node.type === 'ExpressionStatement' && node.expression) return completed(node.expression, context)
  if (node.type === 'AssignmentExpression') {
    invalidateWrites(node.right, context)
    writeTarget(node.left, context, node.operator === '=' ? valueOf(node.right, context) : undefined)
    return
  }
  if (node.type === 'IfStatement') {
    invalidateWrites(node.test, context)
    const facts = mergeFacts(
      terminates(node.consequent) ? conditionFacts(node.test, false, context) : new Map(),
      terminates(node.alternative) ? conditionFacts(node.test, true, context) : new Map()
    )
    invalidateWrites(node.consequent, context)
    invalidateWrites(node.alternative || undefined, context)
    context.facts = mergeFacts(context.facts, facts)
    return
  }
  if (BLOCKS.has(node.type)) {
    const previous = new Map(context.bindings)
    const declared = statements(node)
      .filter((item) => item.type === 'VariableDeclaration')
      .map((item) => item.id?.name)
    statements(node).forEach((item) => completed(item, context))
    // A completed sibling block cannot change the binding of an outer variable by shadowing it.
    for (const name of declared) {
      if (!name) continue
      if (previous.has(name)) context.bindings.set(name, previous.get(name)!)
      else context.bindings.delete(name)
    }
    return
  }
  // No proofs escape a loop, switch or try/catch. Writes still invalidate earlier proofs.
  invalidateWrites(node, context)
}

function contextBefore(sink: UrlGuardNode): Context {
  const context: Context = { bindings: new Map(), facts: new Map(), nextId: 1 }
  const path = new Set<UrlGuardNode>([sink])
  let root = sink
  while (root.parent) {
    root = root.parent as UrlGuardNode
    path.add(root)
    if (root.type === 'FunctionDefinition' || root.type === 'CompileUnit') break
  }

  // Seed enclosing constants and builtin shadows, but never carry closure validation proofs.
  const outerPath: UrlGuardNode[] = []
  for (let current = root; current.parent; current = current.parent as UrlGuardNode) outerPath.unshift(current)
  for (const child of outerPath) {
    const parent = child.parent as UrlGuardNode
    for (const sibling of statements(parent)) {
      if (sibling === child) break
      completed(sibling, context)
    }
    // Enclosing mutable constants may also be changed after the function definition.
    const siblings = statements(parent)
    for (const sibling of siblings.slice(siblings.indexOf(child) + 1)) invalidateWrites(sibling, context)
  }
  context.facts.clear()
  const seedBuiltinShadows = (node: UrlGuardNode): void => {
    const name = node.id?.name
    if (name && ['URL', 'Set', 'encodeURIComponent', 'require'].includes(name))
      context.bindings.set(name, fresh(context))
    if (node.type !== 'FunctionDefinition' || node === root) children(node).forEach(seedBuiltinShadows)
  }
  seedBuiltinShadows(root)
  for (const parameter of root.parameters || []) writeTarget(parameter.id || parameter, context)

  const visit = (node: UrlGuardNode): void => {
    if (node === sink) return
    if (!path.has(node)) return completed(node, context)
    if (node.type === 'IfStatement') {
      invalidateWrites(node.test, context)
      if (node.consequent && path.has(node.consequent)) {
        context.facts = mergeFacts(context.facts, conditionFacts(node.test, true, context))
        visit(node.consequent)
      } else if (node.alternative && path.has(node.alternative)) {
        context.facts = mergeFacts(context.facts, conditionFacts(node.test, false, context))
        visit(node.alternative)
      }
      return
    }
    if (['ForStatement', 'WhileStatement', 'RangeStatement', 'TryStatement', 'CatchClause'].includes(node.type)) {
      context.facts.clear()
      invalidateWrites(node, context)
    }
    for (const child of children(node)) {
      if (path.has(child)) {
        visit(child)
        break
      }
      if (BLOCKS.has(node.type) || node.type === 'FunctionDefinition') completed(child, context)
      else invalidateWrites(child, context)
    }
  }
  visit(root)
  return context
}

function safeValue(value: UrlValue, context: Context): boolean {
  if (value.fixed) return true
  const facts = context.facts.get(value.id) || (value.source && context.facts.get(value.source.id)) || new Set<string>()
  if (facts.has('host') && facts.has('scheme')) return true
  const private172 = Array.from({ length: 16 }, (_, index) => `private172:172.${index + 16}.`).every((part) =>
    facts.has(part)
  )
  const privateV4Rejected = facts.has('ipv4-literal') && private172 && PRIVATE_V4_PARTS.every((part) => facts.has(part))
  return facts.has('scheme') && facts.has('ip-literal') && (facts.has('public-range') || privateV4Rejected)
}

/** Return true only for a proof attached to the same value on every path to this call. */
export function hasSsrfUrlGuard(sink: BaseNode, target: BaseNode | undefined): boolean {
  if (!target) return false
  const context = contextBefore(sink as UrlGuardNode)
  // Argument expressions run before the HTTP operation and may mutate a URL object.
  for (const argument of (sink as UrlGuardNode).arguments || []) invalidateWrites(argument, context)
  return safeValue(valueOf(target as UrlGuardNode, context), context)
}

/** Resolve preceding aliases for request options without using source text or filesystem IO. */
export function resolveSsrfTarget(sink: BaseNode, target: BaseNode): UrlGuardNode {
  const sinkNode = sink as UrlGuardNode
  const name = urlExpressionName(target as UrlGuardNode)
  if (!name) return target as UrlGuardNode
  let current: UrlGuardNode = sinkNode
  while (current.parent) {
    const parent = current.parent as UrlGuardNode
    const siblings = statements(parent)
    for (let index = siblings.indexOf(current) - 1; index >= 0; index--) {
      const sibling = siblings[index]
      if (sibling.type === 'VariableDeclaration' && sibling.id?.name === name && sibling.init) return sibling.init
      if (
        sibling.type === 'ExpressionStatement' &&
        sibling.expression?.type === 'AssignmentExpression' &&
        urlExpressionName(sibling.expression.left) === name
      ) {
        return (sibling.expression.operator === '=' && sibling.expression.right) || (target as UrlGuardNode)
      }
      const mayChange = (node: UrlGuardNode): boolean => {
        if (node.type === 'FunctionDefinition') return false
        const written =
          node.type === 'AssignmentExpression'
            ? urlExpressionName(node.left)
            : node.type === 'UnaryExpression'
              ? urlExpressionName(node.argument)
              : undefined
        if (written === name || written?.startsWith(`${name}.`)) return true
        // An intervening property write may operate on an alias of this options object.
        if (node.type === 'AssignmentExpression' && node.left?.type === 'MemberAccess') return true
        if (
          node.type === 'CallExpression' &&
          (urlExpressionName(node.callee?.object) === name ||
            node.arguments?.some((arg) => urlExpressionName(arg) === name))
        )
          return true
        return children(node).some(mayChange)
      }
      if (mayChange(sibling)) return target as UrlGuardNode
    }
    if (parent.type === 'FunctionDefinition') break
    current = parent
  }
  return target as UrlGuardNode
}
