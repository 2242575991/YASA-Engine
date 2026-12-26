/** A deliberately small, intraprocedural proof system; unknown syntax is never a sanitizer. */
export interface JavaSqlNode {
  type?: string
  name?: string
  value?: unknown
  operator?: string
  parent?: JavaSqlNode
  [key: string]: any
}

type Proof = { safe: true; literals?: string[]; members?: string[] } | undefined
type Environment = Map<string, Proof>
type Flow = { env: Environment; exit?: 'return' | 'break'; safe?: boolean }

const scalar: Proof = { safe: true }
const primitiveTypes = new Set(['byte', 'short', 'int', 'long', 'float', 'double', 'boolean'])
const identifier = /^[A-Za-z_][A-Za-z0-9_]*$/
const callTypes = new Set(['CallExpression', 'FunctionCall'])

function children(node: JavaSqlNode): JavaSqlNode[] {
  return Object.entries(node).flatMap(([key, value]) => {
    if (['parent', 'loc', '_meta'].includes(key)) return []
    const values = Array.isArray(value) ? value : [value]
    return values.filter((child) => child && typeof child === 'object' && typeof child.type === 'string')
  })
}

function qualifiedName(node?: JavaSqlNode): string {
  if (node?.type === 'ThisExpression') return 'this'
  if (node?.type === 'Identifier') return node.name || ''
  if (node?.type === 'MemberAccess' && !node.computed) {
    return `${qualifiedName(node.object)}.${qualifiedName(node.property)}`
  }
  return ''
}

function isScalar(proof: Proof): boolean {
  return !!proof && !proof.members
}

function joinProof(left: Proof, right: Proof): Proof {
  if (!left || !right || !!left.members !== !!right.members) return undefined
  if (left.members && right.members) {
    // The union is still a finite constant allowlist on every reaching path.
    return { safe: true, members: [...new Set([...left.members, ...right.members])] }
  }
  return left.literals && right.literals
    ? { safe: true, literals: [...new Set([...left.literals, ...right.literals])] }
    : scalar
}

function joinEnvironments(left: Environment, right: Environment): Environment {
  return new Map(
    [...new Set([...left.keys(), ...right.keys()])].map((name) => [name, joinProof(left.get(name), right.get(name))])
  )
}

function mergeFlows(left: Flow, right: Flow): Flow {
  if (left.safe !== undefined) return left
  if (right.safe !== undefined) return right
  if (left.exit && !right.exit) return right
  if (right.exit && !left.exit) return left
  return { env: joinEnvironments(left.env, right.env), exit: left.exit === right.exit ? left.exit : undefined }
}

/**
 * Prove the value of the SQL argument at this exact call. Taint propagation and sink
 * matching remain the Java checker's responsibility. No source text or regex scan
 * is used to infer ordering, dominance, or variable identity.
 */
export function isSafeJavaSqlCall(call: JavaSqlNode, fallbackFunction?: JavaSqlNode): boolean {
  const sql = call.arguments?.[0] as JavaSqlNode | undefined
  if (!sql) return false

  let functionNode: JavaSqlNode | undefined
  let unit: JavaSqlNode = call
  const ancestors = new Set<JavaSqlNode>()
  while (unit.parent && !ancestors.has(unit)) {
    ancestors.add(unit)
    unit = unit.parent
    if (!functionNode && unit.type === 'FunctionDefinition') functionNode = unit
  }
  functionNode ||= fallbackFunction?.type === 'FunctionDefinition' ? fallbackFunction : undefined

  // Imported or user-defined lookalikes must not inherit java.lang/java.util semantics.
  const blockedTypes = new Set<string>()
  const inspectTypes = (node: JavaSqlNode): void => {
    if (node.type === 'ClassDefinition' && node.id?.name) blockedTypes.add(node.id.name)
    if (node.type === 'VariableDeclaration' && node.init?.type === 'ImportExpression') {
      const local = node.id?.name
      const from = node.init.from?.value
      if (local && !['java.lang', 'java.util'].includes(from)) blockedTypes.add(local)
    }
    children(node).forEach(inspectTypes)
  }
  inspectTypes(unit)

  const trustedType = (name: string, expected: string, env: Environment): boolean => {
    const short = expected.slice(expected.lastIndexOf('.') + 1)
    return (
      (name === expected && !env.has(name.split('.')[0])) ||
      (name === short && !env.has(short) && !blockedTypes.has(short))
    )
  }

  const evaluate = (node: JavaSqlNode | undefined, env: Environment): Proof => {
    if (!node) return undefined
    if (node.type === 'Literal') {
      return typeof node.value === 'string' ? { safe: true, literals: [node.value] } : scalar
    }
    if (node.type === 'Identifier') return env.get(node.name || '')
    if (node.type === 'MemberAccess' && qualifiedName(node.object) === 'this')
      return env.get(`this.${node.property?.name}`)
    if (node.type === 'BinaryExpression' && node.operator === '+') {
      return isScalar(evaluate(node.left, env)) && isScalar(evaluate(node.right, env)) ? scalar : undefined
    }
    if (node.type === 'ConditionalExpression') {
      return joinProof(evaluate(node.consequent, env), evaluate(node.alternative ?? node.alternate, env))
    }
    if (node.type === 'CastExpression') {
      // A String/Object cast preserves input; numeric primitive casts cannot emit SQL syntax.
      return primitiveTypes.has(node.as?.id?.name) ? scalar : evaluate(node.expression, env)
    }
    if (!callTypes.has(node.type || '') || node.callee?.type !== 'MemberAccess') return undefined
    const owner = qualifiedName(node.callee.object)
    const method = node.callee.property?.name
    const args: JavaSqlNode[] = node.arguments || []
    if (
      (trustedType(owner, 'java.lang.Integer', env) && ['parseInt', 'valueOf'].includes(method)) ||
      (trustedType(owner, 'java.lang.Long', env) && ['parseLong', 'valueOf'].includes(method)) ||
      (trustedType(owner, 'java.util.UUID', env) && method === 'fromString')
    ) {
      return args.length === 1 || (method !== 'fromString' && args.length === 2) ? scalar : undefined
    }
    if (trustedType(owner, 'java.util.Set', env) && method === 'of' && args.length > 0) {
      const values = args.map((arg) => evaluate(arg, env))
      if (values.every((value) => value?.literals?.length && value.literals.every((text) => identifier.test(text)))) {
        return { safe: true, members: values.flatMap((value) => value!.literals!) }
      }
    }
    return undefined
  }

  const refine = (test: JavaSqlNode | undefined, truth: boolean, env: Environment): void => {
    if (!test) return
    if (test.type === 'UnaryExpression' && test.operator === '!') return refine(test.argument, !truth, env)
    if ((test.operator === '&&' && truth) || (test.operator === '||' && !truth)) {
      refine(test.left, truth, env)
      refine(test.right, truth, env)
      return
    }
    if (!truth || !callTypes.has(test.type || '') || test.callee?.property?.name !== 'contains') return
    const arg = test.arguments?.[0]
    const set = evaluate(test.callee.object, env)?.members
    if (test.arguments?.length === 1 && arg?.type === 'Identifier' && env.has(`@local:${arg.name}`) && set?.length) {
      env.set(arg.name, { safe: true, literals: set })
    }
  }

  const path = new Set<JavaSqlNode>()
  const findPath = (node: JavaSqlNode): boolean => {
    if (node === call || children(node).some(findPath)) {
      path.add(node)
      return true
    }
    return false
  }
  const env: Environment = new Map()
  if (!functionNode || !findPath(functionNode)) {
    // Without an enclosing method, only context-free literal proofs are reliable.
    return sql.type === 'Literal'
  }

  // Only immutable, final class constants are available at method entry.
  let owner = functionNode.parent
  while (owner && owner.type !== 'ClassDefinition') owner = owner.parent
  for (const field of Array.isArray(owner?.body) ? owner.body : []) {
    if (field.type !== 'VariableDeclaration') continue
    const proof = field._meta?.isFinal ? evaluate(field.init, env) : undefined
    env.set(field.id?.name, proof)
    env.set(`this.${field.id?.name}`, proof)
  }
  for (const param of functionNode.parameters || []) {
    const name = param.id?.name ?? param.name
    env.set(name, primitiveTypes.has(param.varType?.id?.name) ? scalar : undefined)
    env.set(`@local:${name}`, scalar)
  }

  const forget = (input: Environment): Environment => new Map([...input.keys()].map((name) => [name, undefined]))
  const invalidateWrites = (node: JavaSqlNode | undefined, input: Environment): boolean => {
    if (!node || ['FunctionDefinition', 'ClassDefinition'].includes(node.type || '')) return false
    let mutated = false
    if (
      node.type === 'AssignmentExpression' ||
      (node.type === 'UnaryExpression' && ['++', '--'].includes(node.operator || ''))
    ) {
      const name = qualifiedName(node.left ?? node.argument)
      if (name) input.set(name, undefined)
      mutated = true
    }
    for (const child of children(node)) mutated = invalidateWrites(child, input) || mutated
    return mutated
  }

  const visit = (node: JavaSqlNode | undefined, input: Environment): Flow => {
    if (!node) return { env: input }
    if (node === call) {
      invalidateWrites(sql, input)
      return { env: input, safe: isScalar(evaluate(sql, input)) }
    }
    if (['FunctionDefinition', 'ClassDefinition'].includes(node.type || '')) return { env: input }
    if (['ScopedStatement', 'BlockStatement'].includes(node.type || '')) {
      const before = new Map(input)
      let result: Flow = { env: input }
      for (const statement of node.body || []) {
        result = visit(statement, result.env)
        if (result.safe !== undefined || result.exit) return result
      }
      // A declaration in a nested block must not replace an outer binding after that block.
      for (const statement of node.body || []) {
        if (statement.type === 'VariableDeclaration') {
          const name = statement.id?.name
          for (const key of [name, `@local:${name}`]) {
            if (before.has(key)) result.env.set(key, before.get(key))
            else result.env.delete(key)
          }
        }
      }
      return result
    }
    if (node.type === 'IfStatement') {
      const mutated = invalidateWrites(node.test, input)
      const yes = new Map(input)
      const no = new Map(input)
      if (!mutated) {
        refine(node.test, true, yes)
        refine(node.test, false, no)
      }
      return mergeFlows(visit(node.consequent, yes), visit(node.alternative ?? node.alternate, no))
    }
    if (node.type === 'SwitchStatement') {
      invalidateWrites(node.discriminant, input)
      const cases: JavaSqlNode[] = node.cases || []
      const bodies = cases.map((clause) => clause.body?.body || clause.consequent || [])
      // Nonempty fallthrough and conditional breaks require a CFG; keep those unknown.
      const hasBreak = (part: JavaSqlNode): boolean => part.type === 'BreakStatement' || children(part).some(hasBreak)
      const simple = bodies.every(
        (body: JavaSqlNode[], index) =>
          !body.length ||
          (!body.slice(0, -1).some(hasBreak) &&
            (index === bodies.length - 1 ||
              ['BreakStatement', 'ReturnStatement', 'ThrowStatement'].includes(body[body.length - 1].type || '')))
      )
      if (simple && !path.has(node)) {
        const outcomes: Flow[] = []
        for (let index = 0; index < cases.length; index++) {
          let next = index
          while (next < cases.length && !bodies[next].length) next++
          if (next === cases.length) {
            outcomes.push({ env: input })
            continue
          }
          const result = visit(cases[next].body ?? { type: 'BlockStatement', body: bodies[next] }, new Map(input))
          if (result.exit === 'break') delete result.exit
          outcomes.push(result)
        }
        if (!cases.some((clause) => !clause.test || clause.test.type === 'Noop')) outcomes.push({ env: input })
        return outcomes.reduce(mergeFlows, { env: input, exit: 'return' })
      }
    }
    if (node.type === 'VariableDeclaration' || node.type === 'AssignmentExpression') {
      const expression = node.type === 'VariableDeclaration' ? node.init : node.right
      if (expression && path.has(expression)) return visit(expression, input)
      const name = qualifiedName(node.type === 'VariableDeclaration' ? node.id : node.left)
      if (node.type === 'VariableDeclaration' && name) input.set(`@local:${name}`, scalar)
      invalidateWrites(expression, input)
      let proof = evaluate(expression, input)
      if (node.type === 'AssignmentExpression' && node.operator !== '=') {
        proof = node.operator === '+=' && isScalar(input.get(name)) && isScalar(proof) ? scalar : undefined
      }
      if (name) input.set(name, input.has(`@local:${name}`) ? proof : undefined)
      return { env: input }
    }
    if (['ReturnStatement', 'ThrowStatement', 'BreakStatement'].includes(node.type || '')) {
      if (node.argument && path.has(node.argument)) return visit(node.argument, input)
      return { env: input, exit: node.type === 'BreakStatement' ? 'break' : 'return' }
    }
    if (
      [
        'TryStatement',
        'ForStatement',
        'WhileStatement',
        'DoWhileStatement',
        'SwitchStatement',
        'ForInStatement',
      ].includes(node.type || '')
    ) {
      if (path.has(node)) return { env: input, safe: isScalar(evaluate(sql, forget(input))) }
      invalidateWrites(node, input)
      return { env: input }
    }
    // Unknown expression ordering/control flow cannot establish a proof. Still
    // invalidate writes (including a nested assignment in a call argument).
    invalidateWrites(node, input)
    if (path.has(node)) return { env: input, safe: isScalar(evaluate(sql, input)) }
    return { env: input }
  }
  return visit(functionNode.body, env).safe === true
}
