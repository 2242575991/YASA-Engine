/** Local, structural proofs used only by the opt-in Java SSTI checker. */
export interface SstiNode {
  type: string
  [key: string]: unknown
}

type Fact = {
  kind: 'key' | 'set' | 'configuration' | 'loader' | 'unknown'
  safe?: boolean
  resolver?: boolean
  loader?: Fact
  identity?: SstiNode
}

type Environment = Map<string, Fact>

const STRICT_KEYS = new Set(['^[a-zA-Z0-9_-]+$', '^[A-Za-z0-9_-]+$', '^[a-zA-Z0-9_\\-]+$', '^[A-Za-z0-9_\\-]+$'])

export function asSstiNode(value: unknown): SstiNode | undefined {
  if (!value || typeof value !== 'object') return undefined
  return typeof (value as SstiNode).type === 'string' ? (value as SstiNode) : undefined
}

export function sstiChildren(value: unknown): SstiNode[] {
  const node = asSstiNode(value)
  if (!node) return []
  const result: SstiNode[] = []
  for (const [key, child] of Object.entries(node)) {
    if (['parent', '_meta', 'loc'].includes(key)) continue
    for (const item of Array.isArray(child) ? child : [child]) {
      const childNode = asSstiNode(item)
      if (childNode) result.push(childNode)
    }
  }
  return result
}

export function sstiName(value: unknown): string {
  const node = asSstiNode(value)
  if (node?.type === 'Identifier') return String(node.name ?? '')
  if (node?.type === 'ThisExpression') return 'this'
  if (node?.type === 'MemberAccess' && !node.computed) {
    const object = sstiName(node.object)
    const property = sstiName(node.property)
    return object && property ? `${object}.${property}` : ''
  }
  return ''
}

export function sstiArguments(value: unknown): SstiNode[] {
  const args = asSstiNode(value)?.arguments
  return Array.isArray(args) ? args.filter((arg): arg is SstiNode => !!asSstiNode(arg)) : []
}

function literal(value: unknown): boolean {
  const node = asSstiNode(value)
  return node?.type === 'Literal' && typeof node.value === 'string'
}

function statements(value: unknown): SstiNode[] {
  const node = asSstiNode(value)
  if (!node) return []
  if (Array.isArray(node.body)) return node.body.filter((item): item is SstiNode => !!asSstiNode(item))
  if (node.type === 'ExpressionStatement') return statements(node.expression)
  return [node]
}

function pathTo(root: SstiNode, target: SstiNode, seen = new Set<SstiNode>()): SstiNode[] | undefined {
  if (root === target) return [root]
  if (seen.has(root)) return undefined
  seen.add(root)
  for (const child of sstiChildren(root)) {
    const found = pathTo(child, target, seen)
    if (found) return [root, ...found]
  }
  return undefined
}

function fact(value: unknown, env: Environment): Fact {
  const node = asSstiNode(value)
  if (!node) return { kind: 'unknown' }
  if (literal(node)) return { kind: 'key', safe: true }
  const name = sstiName(node)
  if (name) return env.get(name) ?? { kind: 'unknown' }
  if (node.type === 'CallExpression') {
    const callee = sstiName(node.callee)
    if (
      /^(?:java\.util\.)?(?:Set|List)\.of$/.test(callee) &&
      !env.has(callee.split('.')[0]) &&
      sstiArguments(node).every(literal)
    ) {
      return { kind: 'set' }
    }
  }
  if (node.type === 'NewExpression') {
    const callee = sstiName(node.callee)
    if (['Configuration', 'freemarker.template.Configuration'].includes(callee))
      return { kind: 'configuration', identity: node }
    if (['StringTemplateLoader', 'freemarker.cache.StringTemplateLoader'].includes(callee)) return { kind: 'loader' }
  }
  return { kind: 'unknown' }
}

/** Only return/throw on every path is a rejecting branch. A break is not one. */
function terminates(value: unknown): boolean {
  const node = asSstiNode(value)
  if (!node) return false
  if (['ReturnStatement', 'ThrowStatement'].includes(node.type)) return true
  if (node.type === 'IfStatement') return terminates(node.consequent) && terminates(node.alternative)
  if (['ScopedStatement', 'BlockStatement'].includes(node.type)) return statements(node).some(terminates)
  return false
}

function validation(value: unknown, env: Environment): string | undefined {
  const node = asSstiNode(value)
  if (node?.type !== 'CallExpression') return undefined
  const callee = asSstiNode(node.callee)
  const args = sstiArguments(node)
  if (callee?.type !== 'MemberAccess') return undefined
  const method = sstiName(callee.property)
  const localKey = (value: unknown): string | undefined => {
    const key = asSstiNode(value)
    const name = sstiName(key)
    return key?.type === 'Identifier' && env.has(name) && ['key', 'unknown'].includes(env.get(name)!.kind)
      ? name
      : undefined
  }
  if (method === 'contains' && args.length === 1 && fact(callee.object, env).kind === 'set') {
    return localKey(args[0])
  }
  if (method === 'matches' && args.length === 1 && literal(args[0]) && STRICT_KEYS.has(String(args[0].value))) {
    return localKey(callee.object)
  }
  if (
    ['Pattern.matches', 'java.util.regex.Pattern.matches'].includes(sstiName(callee)) &&
    !env.has(sstiName(callee).split('.')[0]) &&
    args.length === 2 &&
    literal(args[0]) &&
    STRICT_KEYS.has(String(args[0].value))
  ) {
    return localKey(args[1])
  }
  return undefined
}

function acceptCondition(value: unknown, truth: boolean, env: Environment): void {
  const node = asSstiNode(value)
  if (!node) return
  if (node.type === 'UnaryExpression' && node.operator === '!') {
    acceptCondition(node.argument, !truth, env)
    return
  }
  // A conjunction being true, or a disjunction being false, proves both operands.
  if (
    (node.type === 'BinaryExpression' || node.type === 'LogicalExpression') &&
    ((node.operator === '&&' && truth) || (node.operator === '||' && !truth))
  ) {
    acceptCondition(node.left, truth, env)
    acceptCondition(node.right, truth, env)
    return
  }
  if (truth) {
    const key = validation(node, env)
    if (key) env.set(key, { kind: 'key', safe: true })
  }
}

/** Unknown control flow cannot establish a fact; its possible writes invalidate existing facts. */
function invalidate(value: unknown, env: Environment): void {
  const node = asSstiNode(value)
  if (!node) return
  if (['AssignmentExpression', 'VariableDeclaration', 'UpdateExpression'].includes(node.type)) {
    const name = sstiName(node.left ?? node.id ?? node.argument)
    if (name) env.set(name, { kind: 'unknown' })
  }
  if (node.type === 'CallExpression' || node.type === 'NewExpression') {
    const callee = asSstiNode(node.callee)
    const receiver = env.get(sstiName(callee?.object))
    if (receiver?.kind === 'configuration' && sstiName(callee?.property) !== 'getTemplate') receiver.resolver = false
    const knownConstructor =
      node.type === 'NewExpression' && ['Template', 'freemarker.template.Template'].includes(sstiName(node.callee))
    for (const arg of knownConstructor ? [] : sstiArguments(node)) {
      const passed = env.get(sstiName(arg))
      if (passed?.kind === 'configuration') passed.resolver = false
      if (passed?.kind === 'loader') passed.safe = false
    }
  }
  // A nested method's writes are not part of execution of its containing statement.
  if (['FunctionDefinition', 'ClassDefinition', 'LambdaExpression'].includes(node.type)) return
  for (const child of sstiChildren(node)) invalidate(child, env)
}

function switchDispatch(node: SstiNode, env: Environment): boolean {
  const cases = Array.isArray(node.cases) ? node.cases.map(asSstiNode).filter((item): item is SstiNode => !!item) : []
  if (!cases.length || !cases.some((item) => !item.test || asSstiNode(item.test)?.type === 'Noop')) return false
  const reaching: Array<Set<string>> = []
  let defaultRejects = false
  for (const clause of cases) {
    const isDefault = !clause.test || asSstiNode(clause.test)?.type === 'Noop'
    if (!isDefault && !literal(clause.test)) return false
    if (terminates(clause.body)) {
      if (isDefault) defaultRejects = true
      continue
    }
    const body = statements(clause.body)
    const assigned = new Set<string>()
    if (body[body.length - 1]?.type !== 'BreakStatement') return false
    for (const statement of body.slice(0, -1)) {
      const assignment = statement.type === 'ExpressionStatement' ? asSstiNode(statement.expression) : statement
      if (assignment?.type !== 'AssignmentExpression' || assignment.operator !== '=' || !literal(assignment.right))
        return false
      const name = sstiName(assignment.left)
      if (!name) return false
      assigned.add(name)
    }
    reaching.push(assigned)
  }
  invalidate(node, env)
  for (const key of reaching[0] ?? []) {
    if (reaching.every((assigned) => assigned.has(key))) env.set(key, { kind: 'key', safe: true })
  }
  if (defaultRejects) {
    const discriminant = sstiName(node.discriminant)
    if (discriminant) env.set(discriminant, { kind: 'key', safe: true })
  }
  return true
}

function execute(value: unknown, env: Environment): void {
  const node = asSstiNode(value)
  if (!node) return
  if (['ScopedStatement', 'BlockStatement'].includes(node.type)) {
    for (const statement of statements(node)) execute(statement, env)
  } else if (node.type === 'ExpressionStatement') {
    execute(node.expression, env)
  } else if (node.type === 'VariableDeclaration' || node.type === 'AssignmentExpression') {
    const name = sstiName(node.id ?? node.left)
    const init = node.init ?? node.right
    // Initializers may themselves change an existing configuration.
    invalidate(init, env)
    if (name) env.set(name, node.operator && node.operator !== '=' ? { kind: 'unknown' } : fact(init, env))
  } else if (node.type === 'IfStatement') {
    invalidate(node, env)
    if (terminates(node.consequent)) acceptCondition(node.test, false, env)
    if (terminates(node.alternative)) acceptCondition(node.test, true, env)
  } else if (node.type === 'SwitchStatement') {
    if (!switchDispatch(node, env)) invalidate(node, env)
  } else if (node.type === 'CallExpression') {
    const callee = asSstiNode(node.callee)
    const receiver = env.get(sstiName(callee?.object))
    const method = sstiName(callee?.property)
    const args = sstiArguments(node)
    if (receiver?.kind === 'configuration' && method === 'setNewBuiltinClassResolver') {
      const resolverName = sstiName(args[0])
      receiver.resolver =
        args.length === 1 &&
        !env.has(resolverName.split('.')[0]) &&
        /^(?:freemarker\.core\.)?TemplateClassResolver\.(SAFER_RESOLVER|ALLOWS_NOTHING_RESOLVER)$/.test(resolverName)
    } else if (receiver?.kind === 'configuration' && method === 'setTemplateLoader') {
      const loader = fact(args[0], env)
      receiver.loader = loader.kind === 'loader' ? loader : undefined
    } else {
      invalidate(node, env)
    }
  } else {
    invalidate(node, env)
  }
}

function environmentAt(rootValue: unknown, sinkValue: unknown): Environment | undefined {
  const root = asSstiNode(rootValue)
  const sink = asSstiNode(sinkValue)
  if (!root || !sink) return undefined
  const path = pathTo(root, sink)
  if (!path) return undefined
  const functionIndex = path.map((node) => node.type).lastIndexOf('FunctionDefinition')
  if (functionIndex < 0) return undefined
  const env: Environment = new Map()
  // Read immutable literal collection initializers in the containing class only.
  const owner = path
    .slice(0, functionIndex)
    .reverse()
    .find((node) => node.type === 'ClassDefinition')
  if (owner) {
    for (const declaration of statements(owner)) {
      if (declaration.type !== 'VariableDeclaration' || fact(declaration.init, env).kind !== 'set') continue
      const name = sstiName(declaration.id)
      const writes = (value: SstiNode): boolean => {
        if (
          ['AssignmentExpression', 'UpdateExpression'].includes(value.type) &&
          [name, `this.${name}`].includes(sstiName(value.left ?? value.argument))
        )
          return true
        return sstiChildren(value).some(writes)
      }
      if (name && !writes(owner)) {
        env.set(name, { kind: 'set' })
        env.set(`this.${name}`, { kind: 'set' })
      }
    }
  }
  const method = path[functionIndex]
  if (Array.isArray(method.parameters)) {
    for (const param of method.parameters) {
      const declaration = asSstiNode(param)
      const type = asSstiNode(declaration?.varType)
      const typeName = sstiName(type?.id)
      env.set(sstiName(declaration?.id), { kind: 'unknown' })
      if (['Configuration', 'freemarker.template.Configuration'].includes(typeName)) {
        env.set(sstiName(declaration?.id), { kind: 'configuration', identity: declaration })
      }
    }
  }
  for (let index = functionIndex; index < path.length - 1; index++) {
    const current = path[index]
    const next = path[index + 1]
    if (['ScopedStatement', 'BlockStatement'].includes(current.type)) {
      for (const statement of statements(current)) {
        if (statement === next) break
        execute(statement, env)
      }
    } else if (current.type === 'IfStatement') {
      if (next === current.consequent) acceptCondition(current.test, true, env)
      if (next === current.alternative) acceptCondition(current.test, false, env)
    } else if (
      ['ForStatement', 'WhileStatement', 'DoWhileStatement', 'TryStatement', 'CaseClause'].includes(current.type)
    ) {
      // No dominance proof across loop back-edges, exception handlers or fallthrough.
      invalidate(current, env)
    } else if (current.type === 'CallExpression' || current.type === 'NewExpression') {
      // Earlier argument evaluation can invalidate a configuration before the sink.
      for (const argument of sstiArguments(current)) {
        if (argument === next) break
        invalidate(argument, env)
      }
    }
  }
  for (const argument of sstiArguments(sink)) invalidate(argument, env)
  return env
}

export function isSstiTemplateNameGuarded(root: unknown, sink: unknown, argument: unknown): boolean {
  if (literal(argument)) return true
  const env = environmentAt(root, sink)
  return !!env && fact(argument, env).kind === 'key' && fact(argument, env).safe === true
}

export function isSstiFreemarkerSandboxed(root: unknown, sink: unknown, configuration: unknown): boolean {
  const env = environmentAt(root, sink)
  if (!env) return false
  const config = fact(configuration, env)
  return config.kind === 'configuration' && config.resolver === true
}

/** Stable local allocation/parameter identity, without retaining an engine scope. */
export function sstiConfigurationIdentity(root: unknown, sink: unknown, configuration: unknown): string | undefined {
  const rootNode = asSstiNode(root)
  const sinkNode = asSstiNode(sink)
  if (!rootNode || !sinkNode) return undefined
  const path = pathTo(rootNode, sinkNode)
  if (
    path?.some((node) => ['ForStatement', 'WhileStatement', 'DoWhileStatement', 'RangeStatement'].includes(node.type))
  )
    return undefined
  const env = environmentAt(root, sink)
  const identity = env ? fact(configuration, env).identity : undefined
  const loc = identity?.loc as { sourcefile?: string; start?: { line?: number; column?: number } } | undefined
  if (loc?.start?.line === undefined || loc.start.column === undefined) return undefined
  return JSON.stringify([identity?.type, loc.sourcefile, loc.start.line, loc.start.column])
}

export function isSstiLoaderSandboxed(root: unknown, sink: unknown, loaderValue: unknown): boolean {
  const env = environmentAt(root, sink)
  if (!env) return false
  const loader = fact(loaderValue, env)
  if (loader.kind !== 'loader' || loader.safe === false) return false
  const configurations = [...new Set(env.values())].filter(
    (item) => item.kind === 'configuration' && item.loader === loader
  )
  return configurations.length > 0 && configurations.every((item) => item.resolver === true)
}
