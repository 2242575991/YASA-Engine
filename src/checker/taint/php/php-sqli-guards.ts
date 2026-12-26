/** Local, conservative PHP SQL-template proofs. No shared taint is removed. */
export interface PhpSqlNode {
  type: string
  [key: string]: any
}

export interface PhpSqlSinkRule {
  fsig: string
  calleeType?: string
  args: string[]
  attribute?: string
}

interface Fact {
  safe: boolean
  receiver?: string
  aliased?: boolean
}

type Environment = Map<string, Fact>

export function builtInPhpSqlSinks(): PhpSqlSinkRule[] {
  const methods: Record<string, string[]> = {
    PDO: ['query', 'exec', 'prepare'],
    mysqli: ['query', 'real_query', 'multi_query', 'prepare'],
    wpdb: ['query', 'get_results', 'get_var'],
    Db: ['query', 'execute'],
    DB: ['select', 'statement'],
  }
  return [
    ...['mysqli_query', 'mysqli_real_query', 'mysqli_multi_query', 'mysqli_prepare'].map((fsig) => ({
      fsig,
      args: ['1'],
      attribute: 'CWE-89',
    })),
    ...Object.entries(methods).flatMap(([calleeType, names]) =>
      names.map((fsig) => ({
        fsig,
        calleeType,
        args: ['0'],
        attribute: 'CWE-89',
      }))
    ),
  ]
}

function globalName(node?: PhpSqlNode): string {
  return node?.type === 'Identifier' ? String(node.name).replace(/^\\/, '').toLowerCase() : ''
}

function reference(node?: PhpSqlNode): string | undefined {
  if (node?.type === 'Identifier') return node.name
  if (node?.type === 'MemberAccess' && node.computed) {
    const base = reference(node.object)
    if (base && node.property?.type === 'Literal') {
      return `${base}[${JSON.stringify(node.property.value)}]`
    }
  }
  return undefined
}

function children(node: PhpSqlNode): PhpSqlNode[] {
  return Object.entries(node).flatMap(([key, value]) => {
    if (['parent', 'loc', '_meta', 'rrefs'].includes(key)) return []
    const values = Array.isArray(value) ? value : [value]
    return values.filter((v) => v && typeof v.type === 'string')
  })
}

function forget(env: Environment, key: string): void {
  for (const known of env.keys()) {
    if (known === key || known.startsWith(`${key}[`)) {
      if (env.get(known)?.aliased) env.set(known, { safe: false, aliased: true })
      else env.delete(known)
    }
  }
}

function writtenReference(node?: PhpSqlNode): string | undefined {
  return reference(node) || reference(node?.object)
}

/** Unknown control flow cannot establish a proof; writes invalidate old ones. */
function invalidateWrites(node: PhpSqlNode, env: Environment): void {
  if (['FunctionDefinition', 'ClassDefinition'].includes(node.type)) return
  if (
    ['AssignmentExpression', 'UpdateExpression'].includes(node.type) ||
    (node.type === 'UnaryExpression' && ['++', '--'].includes(node.operator))
  ) {
    const key = writtenReference(node.left || node.argument)
    if (key) forget(env, key)
  }
  if (node.type === 'CallExpression' && !isPureBuiltin(node)) {
    for (const argument of node.arguments || []) {
      const key = writtenReference(argument)
      if (key) forget(env, key)
    }
  }
  for (const child of children(node)) invalidateWrites(child, env)
}

function isPureBuiltin(node: PhpSqlNode): boolean {
  return (
    node._meta?.isCast === true ||
    [
      'ctype_digit',
      'is_numeric',
      'filter_var',
      'in_array',
      'intval',
      'floatval',
      'addslashes',
      'str_replace',
      'mysqli_real_escape_string',
      'sprintf',
      'echo',
      'print',
      'error_log',
    ].includes(globalName(node.callee)) ||
    (globalName(node.callee) === 'match' && node._meta?.synthetic === true)
  )
}

function merge(environments: Environment[]): Environment {
  if (!environments.length) return new Map()
  const result: Environment = new Map()
  const keys = new Set(environments.flatMap((env) => [...env.keys()]))
  for (const key of keys) {
    const fact = environments[0].get(key)
    const aliased = environments.some((env) => env.get(key)?.aliased)
    const safe = !aliased && environments.every((env) => env.get(key)?.safe)
    const receiver = environments.every((env) => env.get(key)?.receiver === fact?.receiver) ? fact?.receiver : undefined
    if (safe || receiver || aliased) result.set(key, { safe, receiver, aliased })
  }
  return result
}

function isIntegerFilter(node: PhpSqlNode): boolean {
  return (
    globalName(node.callee) === 'filter_var' &&
    node.arguments?.[1]?.type === 'Identifier' &&
    node.arguments[1].name === 'FILTER_VALIDATE_INT'
  )
}

function safeExpression(node: PhpSqlNode | undefined, env: Environment): boolean {
  if (!node) return false
  const key = reference(node)
  if (key && env.get(key)?.safe) return true
  switch (node.type) {
    case 'Literal':
      return ['string', 'number', 'boolean'].includes(typeof node.value) || node.value === null
    case 'BinaryExpression':
      return ['+', '.'].includes(node.operator) && safeExpression(node.left, env) && safeExpression(node.right, env)
    case 'ConditionalExpression':
      return safeExpression(node.consequent, env) && safeExpression(node.alternative || node.alternate, env)
    case 'CallExpression': {
      const name = globalName(node.callee)
      if (['intval', 'floatval'].includes(name)) return true
      if (node._meta?.isCast && ['int', 'integer', 'float', 'double', 'real'].includes(name)) return true
      if (isIntegerFilter(node)) return true
      if (name === 'match' && node._meta?.synthetic) {
        const arms = node.arguments?.[1]?.elements
        return (
          Array.isArray(arms) &&
          arms.length > 0 &&
          arms.every((arm) => {
            const body = arm.properties?.find((property: PhpSqlNode) => property.key?.name === 'body')?.value
            return safeExpression(body, env)
          })
        )
      }
      return false
    }
    default:
      return false
  }
}

function validate(test: PhpSqlNode | undefined, truth: boolean, env: Environment): void {
  if (!test) return
  if (test.type === 'UnaryExpression' && test.operator === '!') {
    validate(test.argument, !truth, env)
    return
  }
  if (test.type === 'BinaryExpression') {
    if ((test.operator === '&&' && truth) || (test.operator === '||' && !truth)) {
      validate(test.left, truth, env)
      validate(test.right, truth, env)
    } else if (['===', '!=='].includes(test.operator)) {
      const literal = test.right?.type === 'Literal' ? test.right : test.left
      const expression = literal === test.right ? test.left : test.right
      if (typeof literal?.value === 'boolean') {
        // !== false is success for filter_var; === false is failure.
        validate(expression, truth === (test.operator === '===') ? literal.value : !literal.value, env)
      }
    }
    return
  }
  if (test.type !== 'CallExpression' || !truth) return
  const name = globalName(test.callee)
  let valid = ['ctype_digit', 'is_numeric'].includes(name) || isIntegerFilter(test)
  if (name === 'in_array') {
    const list = test.arguments?.[1]
    valid =
      list?.type === 'ObjectExpression' &&
      list._meta?.isArray === true &&
      list.properties?.length > 0 &&
      list.properties.every((property: PhpSqlNode) => property.value?.type === 'Literal') &&
      test.arguments?.[2]?.type === 'Literal' &&
      test.arguments[2].value === true
  }
  const key = reference(test.arguments?.[0])
  if (valid && key && !env.get(key)?.aliased) env.set(key, { ...env.get(key), safe: true })
}

function assume(test: PhpSqlNode, truth: boolean, env: Environment): void {
  validate(test, truth, env)
  // A later operand may mutate a value after an earlier operand validated it.
  invalidateWrites(test, env)
}

function receiverType(node: PhpSqlNode | undefined, env: Environment): string | undefined {
  if (node?.type === 'NewExpression') return node.callee?.name
  const key = reference(node)
  return key ? env.get(key)?.receiver : undefined
}

function transferExpression(node: PhpSqlNode, env: Environment): void {
  if (['FunctionDefinition', 'ClassDefinition'].includes(node.type)) return
  if (node.type === 'AssignmentExpression') {
    if (node.right) transferExpression(node.right, env)
    const key = writtenReference(node.left)
    if (!key) return
    const aliased = env.get(key)?.aliased || node._meta?.byref === true
    const fact = {
      safe: !aliased && node.operator === '=' && safeExpression(node.right, env),
      receiver: node.operator === '=' ? receiverType(node.right, env) : undefined,
      aliased,
    }
    forget(env, key)
    // References can change through either alias: never certify a by-ref copy.
    if (node._meta?.byref) {
      const source = reference(node.right)
      if (source) env.set(source, { safe: false, aliased: true })
    }
    env.set(key, fact)
    return
  }
  invalidateWrites(node, env)
}

function block(node?: PhpSqlNode): PhpSqlNode[] {
  if (!node) return []
  return Array.isArray(node.body) ? node.body : [node]
}

function isExit(node: PhpSqlNode): boolean {
  const expression = node.type === 'ExpressionStatement' ? node.expression : node
  return expression?.type === 'CallExpression' && ['exit', 'die'].includes(globalName(expression.callee))
}

function transferBlock(nodes: PhpSqlNode[], env: Environment): Environment | undefined {
  let current: Environment | undefined = env
  for (const node of nodes) {
    if (!current) break
    current = transfer(node, current)
  }
  return current
}

/** Each possible switch entry is followed through fallthrough to its break. */
function transferSwitch(node: PhpSqlNode, env: Environment): Environment {
  const cases: PhpSqlNode[] = node.cases || []
  const supported = cases.every(
    (clause) =>
      (!clause.test || clause.test.type === 'Literal') &&
      block(clause.body).every((statement) =>
        ['ExpressionStatement', 'AssignmentExpression', 'BreakStatement', 'ReturnStatement', 'ThrowStatement'].includes(
          statement.type
        )
      )
  )
  if (!supported) {
    invalidateWrites(node, env)
    return env
  }
  const paths: Environment[] = cases.some((clause) => !clause.test) ? [] : [env]
  for (let start = 0; start < cases.length; start++) {
    let current: Environment | undefined = new Map(env)
    let stopped = false
    for (let index = start; index < cases.length && current && !stopped; index++) {
      for (const statement of block(cases[index].body)) {
        if (statement.type === 'BreakStatement') {
          stopped = true
          break
        }
        current = transfer(statement, current)
        if (!current) break
      }
    }
    if (current) paths.push(current)
  }
  return merge(paths)
}

function transfer(node: PhpSqlNode, env: Environment): Environment | undefined {
  if (['FunctionDefinition', 'ClassDefinition'].includes(node.type)) return env
  if (['ReturnStatement', 'ThrowStatement'].includes(node.type) || isExit(node)) {
    return undefined
  }
  if (node.type === 'IfStatement') {
    invalidateWrites(node.test, env)
    const yes = new Map(env)
    const no = new Map(env)
    assume(node.test, true, yes)
    assume(node.test, false, no)
    const paths = [
      transferBlock(block(node.consequent), yes),
      transferBlock(block(node.alternative || node.alternate), no),
    ].filter((path): path is Environment => !!path)
    return paths.length ? merge(paths) : undefined
  }
  if (node.type === 'SwitchStatement') return transferSwitch(node, env)
  if (['ScopedStatement', 'BlockStatement'].includes(node.type)) {
    return transferBlock(block(node), env)
  }
  if (node.type === 'ExpressionStatement') transferExpression(node.expression, env)
  else transferExpression(node, env)
  return env
}

/** Walk only dominating statements, stopping at the nearest function boundary. */
function environmentAt(node: PhpSqlNode, initial: Environment = new Map()): Environment {
  const path = [node]
  const seen = new Set([node])
  let parent = node.parent as PhpSqlNode | undefined
  while (parent && !seen.has(parent)) {
    path.unshift(parent)
    seen.add(parent)
    if (['FunctionDefinition', 'CompileUnit'].includes(parent.type)) break
    parent = parent.parent
  }
  let env: Environment = new Map(initial)
  for (let index = 0; index < path.length - 1; index++) {
    const ancestor = path[index]
    const next = path[index + 1]
    if (Array.isArray(ancestor.body)) {
      const position = ancestor.body.indexOf(next)
      if (position >= 0) {
        env = transferBlock(ancestor.body.slice(0, position), env) || new Map()
      }
    }
    if (ancestor.type === 'IfStatement') {
      invalidateWrites(ancestor.test, env)
      if (next === ancestor.consequent) assume(ancestor.test, true, env)
      if (next === ancestor.alternative || next === ancestor.alternate) {
        assume(ancestor.test, false, env)
      }
    }
    // A previous iteration, caught exception or switch fallthrough can change values.
    if (
      [
        'ForStatement',
        'ForInStatement',
        'WhileStatement',
        'DoWhileStatement',
        'TryStatement',
        'SwitchStatement',
      ].includes(ancestor.type)
    ) {
      invalidateWrites(ancestor, env)
    }
    // Earlier argument / operand side effects must invalidate a dominating guard.
    if (ancestor.type === 'CallExpression') {
      const position = ancestor.arguments?.indexOf(next)
      if (position >= 0) {
        for (const argument of ancestor.arguments.slice(0, position)) {
          invalidateWrites(argument, env)
        }
      }
    }
  }
  return env
}

export function isSafePhpSqlTemplate(sql: PhpSqlNode, call: PhpSqlNode): boolean {
  const env = environmentAt(call)
  invalidateWrites(sql, env)
  return safeExpression(sql, env)
}

/** Older PHP SDKs discard parameter type nodes but retain exact source ranges. */
function declaredReceivers(call: PhpSqlNode, sourceLines?: readonly string[]): Environment {
  let owner: PhpSqlNode | undefined = call.parent
  while (owner && !['FunctionDefinition', 'CompileUnit'].includes(owner.type)) owner = owner.parent
  const result: Environment = new Map()
  for (const parameter of owner?.parameters || []) {
    let type = parameter.varType?.id?.name || parameter.varType?.name
    const start = (parameter.loc || parameter._meta?.loc)?.start
    const end = (parameter.id?.loc || parameter.id?._meta?.loc)?.start
    if (!type && sourceLines && start?.line && end?.line) {
      const lines = sourceLines.slice(start.line - 1, end.line)
      if (lines.length) {
        lines[lines.length - 1] = lines[lines.length - 1].slice(0, end.column - 1)
        lines[0] = lines[0].slice(start.column - 1)
        const prefix = lines
          .join('\n')
          .trim()
          .replace(/\s*(?:&|\.\.\.)\s*$/, '')
          .trim()
        if (/^\??\\?[A-Za-z_]\w*(?:\\[A-Za-z_]\w*)*$/.test(prefix)) type = prefix.replace(/^\?/, '')
      }
    }
    if (typeof type === 'string' && parameter.id?.name) {
      result.set(parameter.id.name, { safe: false, receiver: type })
    }
  }
  return result
}

/** Resolve exact SQL APIs; a method merely named query/execute is not sufficient. */
export function matchPhpSqlSink(
  call: PhpSqlNode,
  rules: PhpSqlSinkRule[],
  resolvedTypes: string[] = [],
  sourceLines?: readonly string[]
): PhpSqlSinkRule | undefined {
  const callee = call.callee
  if (callee?.type === 'Identifier') {
    return rules.find((rule) => !rule.calleeType && rule.fsig.toLowerCase() === globalName(callee))
  }
  if (callee?.type !== 'MemberAccess') return undefined
  const method = callee.property?.name || callee.property?.value
  if (typeof method !== 'string') return undefined
  const env = environmentAt(call, declaredReceivers(call, sourceLines))
  const receiver = receiverType(callee.object, env)
  const name = callee.object?.name
  // wpdb is the documented WordPress global; classes used statically have no '$'.
  const syntaxType = callee._meta?.isStatic || (name === 'wpdb' && !env.has(name)) ? name : undefined
  const types = [...resolvedTypes, receiver, syntaxType]
    .filter((type): type is string => typeof type === 'string')
    .map((type) => type.replace(/^\\/, '').toLowerCase())
  return rules.find(
    (rule) =>
      rule.calleeType &&
      rule.fsig.toLowerCase() === method.toLowerCase() &&
      (rule.calleeType === '*' || types.includes(rule.calleeType.toLowerCase()))
  )
}
