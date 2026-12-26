import type { Node } from '../../../types/uast'

/** Local proofs only: none of these facts remove taint from engine values. */
type Proof = { query: boolean; field: boolean; code: boolean; primitive: boolean }
type Context = { facts: Map<string, Proof>; shadowed: Set<string> }
type RuntimeValue = {
  taint?: { isTaintedRec?: boolean }
  getMemberValue?: (name: string) => unknown
}

const UNKNOWN: Proof = { query: false, field: false, code: false, primitive: false }
const CONSTANT: Proof = { query: true, field: true, code: true, primitive: true }
const PRIMITIVE: Proof = { query: true, field: true, code: false, primitive: true }
const SANITIZED: Proof = { query: true, field: true, code: false, primitive: false }

export function children(node: Node): Node[] {
  return Object.entries(node).flatMap(([key, value]) => {
    if (['parent', 'loc', '_meta'].includes(key)) return []
    const values: unknown[] = Array.isArray(value) ? value : [value]
    return values.filter((item): item is Node => Boolean(item && typeof item === 'object' && 'type' in item))
  })
}

export function reference(node: Node | null | undefined): string | undefined {
  if (node?.type === 'Identifier') return node.name
  if (node?.type === 'ThisExpression') return 'this'
  if (node?.type !== 'MemberAccess') return undefined
  const object = reference(node.object)
  const property = propertyName(node.property, node.computed)
  return object && property !== undefined ? `${object}.${property}` : undefined
}

function propertyName(node: Node, computed = false): string | undefined {
  if (node.type === 'Literal' && ['string', 'number'].includes(typeof node.value)) return String(node.value)
  if (!computed && node.type === 'Identifier') return node.name
  return undefined
}

function literalAllowlist(node: Node): boolean {
  const primitive = (item: Node | null) =>
    item?.type === 'Literal' && ['string', 'number', 'boolean'].includes(typeof item.value)
  if (node.type === 'TupleExpression') return node.elements.length > 0 && node.elements.every(primitive)
  // The production JS parser lowers arrays to numeric ObjectProperty entries.
  return (
    node.type === 'ObjectExpression' &&
    node.properties.length > 0 &&
    node.properties.every(
      (property, index) =>
        property.type === 'ObjectProperty' &&
        property.key.type === 'Literal' &&
        property.key.value === index &&
        primitive(property.value)
    )
  )
}

function copy(context: Context): Context {
  return { facts: new Map(context.facts), shadowed: context.shadowed }
}

function isSanitizeCall(node: Node, context: Context): boolean {
  return (
    node.type === 'CallExpression' &&
    reference(node.callee) === 'mongoSanitize.sanitize' &&
    !context.shadowed.has('mongoSanitize') &&
    node.arguments.length === 1
  )
}

function isCoercion(node: Node, context: Context): boolean {
  if (node.type !== 'CallExpression' && node.type !== 'NewExpression') return false
  const name = reference(node.callee)
  if (!name || context.shadowed.has(name.split('.')[0]) || node.arguments.length !== 1) return false
  if (node.type === 'CallExpression' && (name === 'String' || name === 'Number')) return true
  return ['ObjectId', 'mongodb.ObjectId', 'mongoose.Types.ObjectId', 'Types.ObjectId'].includes(name)
}

function runtimeMember(value: unknown, key: string): unknown {
  return (value as RuntimeValue | undefined)?.getMemberValue?.(key)
}

function prove(node: Node | null | undefined, context: Context, value?: unknown): Proof {
  if (!node) return UNKNOWN
  if ((value as RuntimeValue | undefined)?.taint?.isTaintedRec === false) return CONSTANT
  if (node.type === 'Literal') return CONSTANT
  const name = reference(node)
  if (name) return context.facts.get(name) ?? UNKNOWN
  if (node.type === 'CastExpression') return prove(node.expression, context, value)
  if (isCoercion(node, context)) return PRIMITIVE
  if (isSanitizeCall(node, context)) return SANITIZED
  if (node.type === 'ObjectExpression') {
    let query = true
    let field = true
    let code = true
    for (const property of node.properties) {
      if (property.type !== 'ObjectProperty') return UNKNOWN
      // The JS parser drops `computed` for ObjectProperty. A computed key starts
      // after its property's opening bracket; retain that evidence from locations.
      const start = property.loc?.start
      const keyStart = property.key.loc?.start
      const computed =
        (property as typeof property & { computed?: boolean }).computed ??
        Boolean(start && keyStart && (start.line !== keyStart.line || start.column !== keyStart.column))
      const key = propertyName(property.key, computed)
      if (key === undefined) return UNKNOWN
      const proof = prove(property.value, context, runtimeMember(value, key))
      const safe = key === '$where' ? proof.code : proof.field
      query = query && safe
      field = field && (key === '$eq' || safe)
      code = code && proof.code
    }
    return { query, field, code, primitive: false }
  }
  if (node.type === 'TupleExpression') {
    const proofs = node.elements.map((element, index) => prove(element, context, runtimeMember(value, String(index))))
    return {
      query: proofs.every((proof) => proof.query),
      field: proofs.every((proof) => proof.field),
      code: proofs.every((proof) => proof.code),
      primitive: false,
    }
  }
  if (node.type === 'BinaryExpression' && ['+', '-', '*', '/', '%', '**'].includes(node.operator)) {
    const left = prove(node.left, context)
    const right = prove(node.right, context)
    return { ...PRIMITIVE, code: left.code && right.code }
  }
  if (node.type === 'UnaryExpression' && ['+', '-'].includes(node.operator)) {
    return { ...PRIMITIVE, code: prove(node.argument, context).code }
  }
  if (node.type === 'ConditionalExpression') {
    const yes = copy(context)
    const no = copy(context)
    refine(node.test, true, yes)
    refine(node.test, false, no)
    return intersect(prove(node.consequent, yes, value), prove(node.alternative, no, value))
  }
  return UNKNOWN
}

function intersect(left: Proof, right: Proof): Proof {
  return {
    query: left.query && right.query,
    field: left.field && right.field,
    code: left.code && right.code,
    primitive: left.primitive && right.primitive,
  }
}

function mutates(node: Node): boolean {
  if (node.type === 'FunctionDefinition') return false
  return (
    node.type === 'AssignmentExpression' ||
    (node.type === 'UnaryExpression' && ['++', '--', 'delete'].includes(node.operator)) ||
    children(node).some(mutates)
  )
}

function hasUnknownCall(node: Node, context: Context): boolean {
  if (node.type === 'FunctionDefinition') return false
  if (node.type === 'CallExpression' || node.type === 'NewExpression') {
    if (isCoercion(node, context)) {
      // Converting an object can invoke application-defined valueOf/toString.
      if (!prove(node.arguments[0], context).primitive) return true
    } else if (!isSanitizeCall(node, context) && !isReadOnlyPredicate(node)) return true
  }
  return children(node).some((child) => hasUnknownCall(child, context))
}

function refine(test: Node, truth: boolean, context: Context): void {
  if (mutates(test) || hasUnknownCall(test, context)) return
  if (test.type === 'UnaryExpression' && test.operator === '!') {
    refine(test.argument, !truth, context)
  } else if (test.type === 'BinaryExpression') {
    if ((test.operator === '&&' && truth) || (test.operator === '||' && !truth)) {
      refine(test.left, truth, context)
      refine(test.right, truth, context)
    } else if (['===', '!==', '==', '!='].includes(test.operator)) {
      const equal = truth === (test.operator === '===' || test.operator === '==')
      const pairs = [
        [test.left, test.right],
        [test.right, test.left],
      ]
      for (const [operand, literal] of pairs) {
        if (
          equal &&
          operand.type === 'UnaryExpression' &&
          operand.operator === 'typeof' &&
          literal.type === 'Literal' &&
          ['string', 'number', 'boolean', 'bigint'].includes(String(literal.value))
        ) {
          const name = reference(operand.argument)
          if (name) context.facts.set(name, PRIMITIVE)
        }
      }
    }
  } else if (
    truth &&
    test.type === 'CallExpression' &&
    test.callee.type === 'MemberAccess' &&
    propertyName(test.callee.property, test.callee.computed) === 'includes' &&
    literalAllowlist(test.callee.object) &&
    test.arguments.length === 1
  ) {
    const name = reference(test.arguments[0])
    if (name) context.facts.set(name, PRIMITIVE)
  }
}

function terminates(node: Node | null | undefined): boolean {
  if (!node) return false
  if (node.type === 'ReturnStatement' || node.type === 'ThrowStatement') return true
  if (node.type === 'ScopedStatement') return node.body.some(terminates)
  return node.type === 'IfStatement' && terminates(node.consequent) && terminates(node.alternative)
}

function merge(context: Context, yes: Context, no: Context): void {
  context.facts.clear()
  for (const [key, proof] of yes.facts) {
    const other = no.facts.get(key)
    if (other) context.facts.set(key, intersect(proof, other))
  }
}

function invalidate(node: Node, context: Context): void {
  const name = reference(node)
  if (!name || node.type === 'MemberAccess') {
    // An alias may mutate an object whose original name is unavailable here.
    for (const [key, proof] of context.facts) {
      if (key.includes('.') || !proof.primitive) context.facts.delete(key)
    }
  }
  if (name) {
    for (const key of context.facts.keys()) {
      if (key === name || key.startsWith(`${name}.`) || name.startsWith(`${key}.`)) context.facts.delete(key)
    }
  }
}

/** Follow only the lexical path to the sink; join other branches conservatively. */
function advance(node: Node, context: Context, target: Node, ancestors: Set<Node>): boolean {
  if (node === target) return true
  if (node.type === 'FunctionDefinition') return false
  if (node.type === 'ScopedStatement' || node.type === 'CompileUnit') {
    const before = new Map(context.facts)
    const declared = new Set<string>()
    for (const statement of node.body) {
      if (statement.type === 'VariableDeclaration' && statement.id.type === 'Identifier')
        declared.add(statement.id.name)
      if (advance(statement, context, target, ancestors)) return true
    }
    // Block-local declarations cannot certify a different binding outside the block.
    for (const name of declared) {
      invalidate({ type: 'Identifier', name } as Node, context)
      if (before.has(name)) context.facts.set(name, before.get(name)!)
    }
    return false
  }
  if (node.type === 'IfStatement' || node.type === 'ConditionalExpression') {
    if (advance(node.test, context, target, ancestors)) return true
    const yes = copy(context)
    const no = copy(context)
    refine(node.test, true, yes)
    refine(node.test, false, no)
    if (advance(node.consequent, yes, target, ancestors)) {
      context.facts = yes.facts
      return true
    }
    if (node.alternative && advance(node.alternative, no, target, ancestors)) {
      context.facts = no.facts
      return true
    }
    if (terminates(node.consequent)) context.facts = no.facts
    else if (terminates(node.alternative)) context.facts = yes.facts
    else merge(context, yes, no)
    return false
  }
  if (node.type === 'BinaryExpression' && ['&&', '||'].includes(node.operator)) {
    if (advance(node.left, context, target, ancestors)) return true
    const right = copy(context)
    refine(node.left, node.operator === '&&', right)
    if (advance(node.right, right, target, ancestors)) {
      context.facts = right.facts
      return true
    }
    merge(context, copy(context), right)
    return false
  }
  if (node.type === 'VariableDeclaration' || node.type === 'AssignmentExpression') {
    const left = node.type === 'VariableDeclaration' ? node.id : node.left
    const right = node.type === 'VariableDeclaration' ? node.init : node.right
    if (right && advance(right, context, target, ancestors)) return true
    const proof = prove(right, context)
    invalidate(left, context)
    if (left.type === 'Identifier' && (node.type === 'VariableDeclaration' || node.operator === '=')) {
      context.facts.set(left.name, proof)
    }
    return false
  }
  if (node.type === 'CallExpression' || node.type === 'NewExpression') {
    for (const child of children(node)) if (advance(child, context, target, ancestors)) return true
    if (isSanitizeCall(node, context)) {
      const name = reference(node.arguments[0])
      // Sanitization mutates the argument, so invalidate alias-derived proofs first.
      if (name) {
        invalidate(node.arguments[0], context)
        context.facts.set(name, SANITIZED)
      }
    } else if (hasUnknownCall(node, context)) {
      // Unknown calls may write captured variables or mutate aliased query objects.
      context.facts.clear()
    }
    return false
  }
  if (node.type === 'UnaryExpression' && ['++', '--', 'delete'].includes(node.operator)) {
    invalidate(node.argument, context)
    return false
  }
  if (['TryStatement', 'ForStatement', 'WhileStatement', 'SwitchStatement', 'RangeStatement'].includes(node.type)) {
    context.facts.clear()
    for (const child of children(node)) {
      if (ancestors.has(child) && advance(child, context, target, ancestors)) return true
    }
    return false
  }
  for (const child of children(node)) if (advance(child, context, target, ancestors)) return true
  return false
}

function isReadOnlyPredicate(node: Node): boolean {
  if (node.type !== 'CallExpression' || node.callee.type !== 'MemberAccess') return false
  const receiver = node.callee.object
  const method = propertyName(node.callee.property, node.callee.computed)
  return (method === 'test' && receiver.type === 'Literal') || (method === 'includes' && literalAllowlist(receiver))
}

function shadowedNames(sink: Node): Set<string> {
  const names = new Set<string>()
  const origins = new Map<string, string>()
  const scopes: Node[] = []
  for (let scope: Node | undefined = sink; scope; scope = scope.parent as Node | undefined) {
    if (scope.type === 'CompileUnit' || scope.type === 'FunctionDefinition') scopes.unshift(scope)
  }
  function declaresRequire(node: Node): boolean {
    if (node.type === 'FunctionDefinition') return node.id?.type === 'Identifier' && node.id.name === 'require'
    return (
      (node.type === 'VariableDeclaration' && node.id.type === 'Identifier' && node.id.name === 'require') ||
      children(node).some(declaresRequire)
    )
  }
  const requireShadowed = scopes.some((scope) =>
    scope.type === 'FunctionDefinition'
      ? scope.parameters.some(declaresRequire) || declaresRequire(scope.body)
      : declaresRequire(scope)
  )
  function origin(node: Node | null | undefined): string | undefined {
    if (node?.type === 'ImportExpression' && node.from.type === 'Literal' && typeof node.from.value === 'string')
      return node.from.value
    if (
      node?.type === 'CallExpression' &&
      reference(node.callee) === 'require' &&
      !requireShadowed &&
      node.arguments.length === 1 &&
      node.arguments[0].type === 'Literal' &&
      typeof node.arguments[0].value === 'string'
    )
      return node.arguments[0].value
    if (node?.type === 'Identifier') return origins.get(node.name)
    if (node?.type === 'MemberAccess') {
      const object = origin(node.object)
      const key = propertyName(node.property, node.computed)
      if (object && key) return `${object}.${key}`
    }
    return undefined
  }
  function trustedImport(name: string, source: string | undefined): boolean {
    if (!source) return false
    const imports: Record<string, string[]> = {
      ObjectId: ['mongodb.ObjectId', 'bson.ObjectId', 'mongoose.Types.ObjectId'],
      mongodb: ['mongodb', 'mongodb.default'],
      mongoose: ['mongoose', 'mongoose.default'],
      Types: ['mongoose.Types'],
      mongoSanitize: ['express-mongo-sanitize', 'express-mongo-sanitize.default'],
    }
    return imports[name]?.includes(source) === true
  }
  function collect(node: Node): void {
    if (node.type === 'FunctionDefinition' || node.type === 'ClassDefinition') {
      if (node.id?.type === 'Identifier') names.add(node.id.name)
      return
    }
    if (node.type === 'VariableDeclaration' && node.id.type === 'Identifier') {
      const source = origin(node.init)
      if (source) origins.set(node.id.name, source)
      else origins.delete(node.id.name)
      if (!trustedImport(node.id.name, source)) names.add(node.id.name)
    }
    if (node.type === 'AssignmentExpression') {
      const name = reference(node.left)?.split('.')[0]
      if (name) names.add(name)
    }
    for (const child of children(node)) collect(child)
  }
  for (const scope of scopes) {
    if (scope.type === 'CompileUnit') collect(scope)
    if (scope.type === 'FunctionDefinition') {
      for (const parameter of scope.parameters) collect(parameter)
      collect(scope.body)
    }
  }
  return names
}

/** True only when every potentially tainted query component has a local proof. */
export function isNoSqlArgumentSafe(argument: Node, sink: Node, code = false, value?: unknown): boolean {
  const ancestors = new Set<Node>()
  let root = sink
  for (let node: Node | undefined = sink; node; node = node.parent as Node | undefined) {
    ancestors.add(node)
    root = node
    if (node.type === 'FunctionDefinition') {
      root = node.body
      break
    }
  }
  const context: Context = { facts: new Map(), shadowed: shadowedNames(sink) }
  advance(root, context, sink, ancestors)
  if (mutates(argument) || hasUnknownCall(argument, context)) context.facts.clear()
  const proof = prove(argument, context, value)
  return code ? proof.code : proof.query
}
