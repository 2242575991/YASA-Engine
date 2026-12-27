/** Structural, function-local proofs. Missing or unsupported AST evidence never sanitizes a value. */
export interface GoGuardNode {
  type?: string
  parent?: GoGuardNode | null
  [key: string]: unknown
}

interface Fact {
  kind: 'allowlist' | 'numeric' | 'regex' | 'sql' | 'argument' | 'map' | 'matcher' | 'predicate' | 'unknown'
  values?: string[]
  trueValues?: string[]
  pattern?: string
  checks?: Map<string, Fact>
  dependencies?: string[]
}

export interface GoGuardContext {
  bindings: Map<string, Fact>
  imports: Map<string, string>
}

interface Flow {
  context: GoGuardContext
  stopped?: boolean
  atSink?: GoGuardContext
}

const UNKNOWN: Fact = { kind: 'unknown' }
const NUMERIC: Fact = { kind: 'numeric' }
const PACKAGES = ['os/exec', 'syscall', 'strconv', 'regexp', 'fmt', 'strings', 'os']

function ast(value: unknown): GoGuardNode | undefined {
  return value && typeof value === 'object' && typeof (value as GoGuardNode).type === 'string'
    ? (value as GoGuardNode)
    : undefined
}

function nodes(value: unknown): GoGuardNode[] {
  return Array.isArray(value) ? value.map(ast).filter((n): n is GoGuardNode => !!n) : []
}

function name(value: unknown): string | undefined {
  const node = ast(value)
  return node?.type === 'Identifier' && typeof node.name === 'string' ? node.name : undefined
}

function literal(value: unknown): string | undefined {
  const node = ast(value)
  return node?.type === 'Literal' && typeof node.value === 'string' ? node.value : undefined
}

function children(node: GoGuardNode): GoGuardNode[] {
  return Object.entries(node)
    .filter(([key]) => !['parent', '_meta', 'loc', 'varType', 'returnType'].includes(key))
    .flatMap(([, value]) => (Array.isArray(value) ? nodes(value) : ast(value) ? [ast(value)!] : []))
}

function copy(context: GoGuardContext): GoGuardContext {
  return { bindings: new Map(context.bindings), imports: context.imports }
}

function finite(values: string[]): Fact {
  return { kind: 'allowlist', values: [...new Set(values)] }
}

function joinFact(left: Fact | undefined, right: Fact | undefined): Fact {
  if (!left || !right || left.kind !== right.kind) return UNKNOWN
  if (left.kind === 'allowlist') return finite([...(left.values || []), ...(right.values || [])])
  if (left.kind === 'numeric') return NUMERIC
  if (left.kind === 'sql' || left.kind === 'argument') return left
  if (left.kind === 'regex' && left.pattern === right.pattern) return left
  // Maps, matchers and predicates retain identity only while untouched on every path.
  return left === right ? left : UNKNOWN
}

function join(contexts: GoGuardContext[], fallback: GoGuardContext): GoGuardContext {
  if (!contexts.length) return copy(fallback)
  const result = copy(contexts[0])
  const names = new Set(contexts.flatMap((context) => [...context.bindings.keys()]))
  for (const key of names) {
    let fact = contexts[0].bindings.get(key)
    for (const context of contexts.slice(1)) fact = joinFact(fact, context.bindings.get(key))
    result.bindings.set(key, fact || UNKNOWN)
  }
  return result
}

function invalidate(context: GoGuardContext, key?: string): void {
  const invalid = new Set(key ? [key] : context.bindings.keys())
  let changed = true
  while (changed) {
    changed = false
    for (const [binding, fact] of context.bindings) {
      if (!invalid.has(binding) && fact.dependencies?.some((dep) => invalid.has(dep))) {
        invalid.add(binding)
        changed = true
      }
    }
  }
  for (const binding of invalid) context.bindings.set(binding, UNKNOWN)
}

function rootName(value: unknown): string | undefined {
  const node = ast(value)
  if (node?.type === 'Identifier') return name(node)
  if (node?.type === 'MemberAccess') return rootName(node.object)
  if (node?.type === 'ReferenceExpression' || node?.type === 'DereferenceExpression') return rootName(node.argument)
  return undefined
}

/** Resolve package aliases, while rejecting locally shadowed package names. */
export function goGuardCallName(node: GoGuardNode, context: GoGuardContext): string {
  const callee = ast(node.callee)
  if (callee?.type !== 'MemberAccess' || callee.computed === true) return ''
  const receiver = name(callee.object)
  const method = name(callee.property)
  if (!receiver || !method || context.bindings.has(receiver)) return ''
  const pkg = context.imports.get(receiver)
  return pkg ? `${pkg}.${method}` : ''
}

/** Only a deliberately small, anchored alphabet grammar is accepted; Go regexes are never executed. */
export function isStrictGoArgumentRegex(pattern: string): boolean {
  return /^\^\[(?:0-9|a-z|A-Z|A-Za-z|a-zA-Z|A-Za-z0-9|a-zA-Z0-9|A-Za-z0-9_|a-zA-Z0-9_)\](?:\+|\{[1-9][0-9]*(?:,[1-9][0-9]*)?\})\$$/.test(
    pattern
  )
}

export function isGoShellExecutable(value: string): boolean {
  const executable = value
    .replace(/\\/g, '/')
    .split('/')
    .pop()!
    .toLowerCase()
    .replace(/\.exe$/, '')
  return new Set(['sh', 'bash', 'dash', 'ash', 'zsh', 'ksh', 'fish', 'cmd', 'powershell', 'pwsh']).has(executable)
}

function mapAccess(node: GoGuardNode, context: GoGuardContext, exists = false): Map<string, Fact> {
  if (node.type !== 'MemberAccess' || node.computed !== true) return new Map()
  const mapName = name(node.object)
  const key = name(node.property)
  const map = mapName && context.bindings.get(mapName)
  const values = map && map.kind === 'map' ? (exists ? map.values : map.trueValues) : undefined
  return key && values?.length ? new Map([[key, finite(values)]]) : new Map()
}

function combineChecks(left: Map<string, Fact>, right: Map<string, Fact>, alternatives: boolean): Map<string, Fact> {
  const result = new Map<string, Fact>()
  for (const key of new Set([...left.keys(), ...right.keys()])) {
    const a = left.get(key)
    const b = right.get(key)
    if (alternatives) {
      if (a && b) {
        const fact = joinFact(a, b)
        if (fact.kind !== 'unknown') result.set(key, fact)
      }
    } else if (a?.kind === 'allowlist' && b?.kind === 'allowlist') {
      result.set(key, finite(a.values!.filter((value) => b.values!.includes(value))))
    } else if (a || b) result.set(key, a || b!)
  }
  return result
}

function condition(node: GoGuardNode | undefined, truth: boolean, context: GoGuardContext): Map<string, Fact> {
  if (!node) return new Map()
  if (node.type === 'UnaryExpression' && node.operator === '!') return condition(ast(node.argument), !truth, context)
  if (node.type === 'Identifier') {
    const fact = context.bindings.get(name(node)!)
    return truth && fact?.kind === 'predicate' ? new Map(fact.checks) : new Map()
  }
  if (node.type === 'BinaryExpression') {
    const op = node.operator
    if (op === '&&' || op === '||') {
      return combineChecks(
        condition(ast(node.left), truth, context),
        condition(ast(node.right), truth, context),
        (op === '||' && truth) || (op === '&&' && !truth)
      )
    }
    if (op === '==' || op === '!=') {
      const equal = op === '==' ? truth : !truth
      for (const [a, b] of [
        [node.left, node.right],
        [node.right, node.left],
      ]) {
        const right = ast(b)
        if (right?.type === 'Literal' && typeof right.value === 'boolean') {
          return condition(ast(a), equal === right.value, context)
        }
        const variable = name(a)
        const value = literal(b)
        if (equal && variable && value !== undefined) return new Map([[variable, finite([value])]])
      }
    }
  }
  if (!truth) return new Map()
  if (node.type === 'MemberAccess') return mapAccess(node, context)
  if (node.type === 'CallExpression') {
    const callee = ast(node.callee)
    const args = nodes(node.arguments)
    const canonical = goGuardCallName(node, context)
    let pattern: string | undefined
    let input: GoGuardNode | undefined
    if (canonical === 'regexp.MatchString') {
      pattern = literal(args[0])
      input = args[1]
    } else if (callee?.type === 'MemberAccess' && name(callee.property) === 'MatchString') {
      const matcher = expressionFact(ast(callee.object), context)
      if (matcher.kind === 'matcher') pattern = matcher.pattern
      input = args[0]
    }
    const variable = name(input)
    if (variable && pattern && isStrictGoArgumentRegex(pattern)) {
      return new Map([[variable, { kind: 'regex', pattern }]])
    }
  }
  return new Map()
}

function refine(context: GoGuardContext, checks: Map<string, Fact>): GoGuardContext {
  const result = copy(context)
  for (const [key, fact] of checks) result.bindings.set(key, fact)
  return result
}

function staticMap(node: GoGuardNode): Fact | undefined {
  if (node.type !== 'ObjectExpression') return undefined
  const properties = nodes(node.properties)
  if (!properties.length) return undefined
  const values: string[] = []
  const trueValues: string[] = []
  for (const property of properties) {
    const key = literal(property.key)
    const value = ast(property.value)
    if (
      property.type !== 'ObjectProperty' ||
      key === undefined ||
      value?.type !== 'Literal' ||
      typeof value.value !== 'boolean'
    ) {
      return undefined
    }
    values.push(key)
    if (value.value) trueValues.push(key)
  }
  return { kind: 'map', values, trueValues }
}

function expressionFact(node: GoGuardNode | undefined, context: GoGuardContext): Fact {
  if (!node) return UNKNOWN
  const value = literal(node)
  if (value !== undefined) return finite([value])
  if (node.type === 'Literal' && typeof node.value === 'number' && Number.isFinite(node.value)) return NUMERIC
  if (node.type === 'Identifier') return context.bindings.get(name(node)!) || UNKNOWN
  const map = staticMap(node)
  if (map) return map
  if (node.type === 'BinaryExpression' && node.operator === '+') {
    const parts = [expressionFact(ast(node.left), context), expressionFact(ast(node.right), context)]
    if (parts.every((part) => factSafe(part, 'sql'))) return { kind: 'sql' }
    if (parts.every((part) => factSafe(part, 'command'))) return { kind: 'argument' }
  }
  if (node.type === 'CallExpression') {
    const canonical = goGuardCallName(node, context)
    const args = nodes(node.arguments)
    if (canonical === 'regexp.MustCompile' && literal(args[0]) !== undefined) {
      return { kind: 'matcher', pattern: literal(args[0]) }
    }
    if (['strconv.Itoa', 'strconv.FormatInt', 'strconv.FormatUint'].includes(canonical)) {
      if (
        expressionFact(args[0], context).kind === 'numeric' &&
        (canonical === 'strconv.Itoa' || ast(args[1])?.value === 10)
      )
        return NUMERIC
    }
    if (canonical === 'fmt.Sprintf' && args.length && literal(args[0]) !== undefined) {
      const parts = args.slice(1).map((arg) => expressionFact(arg, context))
      if (parts.every((part) => factSafe(part, 'sql'))) return { kind: 'sql' }
      if (parts.every((part) => factSafe(part, 'command'))) return { kind: 'argument' }
    }
  }
  return UNKNOWN
}

function identifiers(node: GoGuardNode): string[] {
  return node.type === 'Identifier' ? [name(node)!] : children(node).flatMap(identifiers)
}

function assign(node: GoGuardNode, context: GoGuardContext): void {
  const lhs = ast(node.type === 'VariableDeclaration' ? node.id : node.left)
  const rhs = ast(node.type === 'VariableDeclaration' ? node.init : node.right)
  if (!lhs) return
  const targets = lhs.type === 'TupleExpression' ? nodes(lhs.elements) : [lhs]
  const rhsElements = rhs?.type === 'TupleExpression' ? nodes(rhs.elements) : []
  const canonical = rhs?.type === 'CallExpression' ? goGuardCallName(rhs, context) : ''
  const converted =
    canonical === 'strconv.Atoi' || canonical === 'strconv.ParseInt' || canonical === 'strconv.ParseUint'
  const facts = targets.map((_, index) => {
    if (converted && targets.length > 1) return index === 0 ? NUMERIC : UNKNOWN
    if (rhs?.type === 'MemberAccess' && targets.length === 2 && index === 1) {
      const checks = mapAccess(rhs, context, true)
      return checks.size ? { kind: 'predicate' as const, checks, dependencies: identifiers(rhs) } : UNKNOWN
    }
    const value = rhsElements.length ? rhsElements[index] : targets.length === 1 ? rhs : undefined
    const fact = expressionFact(value, context)
    // Mutable map/regexp aliases are deliberately unsupported.
    if (value?.type === 'Identifier' && (fact.kind === 'map' || fact.kind === 'matcher')) {
      invalidate(context, name(value))
      return UNKNOWN
    }
    if (fact.kind !== 'unknown') return fact
    const checks = condition(value, true, context)
    return checks.size ? { kind: 'predicate' as const, checks, dependencies: value ? identifiers(value) : [] } : UNKNOWN
  })
  const writes = new Set(targets.map(rootName).filter((key): key is string => !!key))
  targets.forEach((target, index) => {
    const key = name(target)
    invalidate(context, key || rootName(target))
    if (key) {
      const compound = node.type === 'AssignmentExpression' && !['=', ':='].includes(String(node.operator))
      const stale = facts[index].dependencies?.some((dependency) => writes.has(dependency))
      context.bindings.set(key, compound || stale ? UNKNOWN : facts[index])
    }
  })
}

function pureCall(node: GoGuardNode, context: GoGuardContext): boolean {
  const canonical = goGuardCallName(node, context)
  if (
    new Set([
      'strconv.Atoi',
      'strconv.ParseInt',
      'strconv.ParseUint',
      'strconv.Itoa',
      'strconv.FormatInt',
      'strconv.FormatUint',
      'regexp.MustCompile',
      'regexp.MatchString',
      'fmt.Sprintf',
      'strings.ReplaceAll',
      'strings.Replace',
    ]).has(canonical)
  )
    return true
  const callee = ast(node.callee)
  if (callee?.type === 'MemberAccess' && name(callee.property) === 'MatchString') {
    return expressionFact(ast(callee.object), context).kind === 'matcher'
  }
  return false
}

function sequence(node: GoGuardNode): GoGuardNode[] | undefined {
  if (['ScopedStatement', 'BlockStatement', 'CompileUnit'].includes(node.type || '')) return nodes(node.body)
  if (node.type === 'Sequence') return nodes(node.expressions)
  return undefined
}

function declaredNames(node: GoGuardNode): string[] {
  if (node.type === 'Sequence') return nodes(node.expressions).flatMap(declaredNames)
  const lhs =
    node.type === 'VariableDeclaration'
      ? ast(node.id)
      : node.type === 'AssignmentExpression' && node.operator === ':='
        ? ast(node.left)
        : undefined
  return lhs ? identifiers(lhs) : []
}

function hasFallthrough(node: GoGuardNode): boolean {
  return (
    /fallthrough/i.test(node.type || '') || name(node.label) === 'fallthrough' || children(node).some(hasFallthrough)
  )
}

function scan(node: GoGuardNode, context: GoGuardContext, sink: GoGuardNode): Flow {
  if (node === sink) {
    // Argument evaluation can invalidate earlier facts (e.g. a call receiving &arg).
    for (const argument of nodes(node.arguments)) context = scan(argument, context, sink).context
    return { context, atSink: context }
  }
  if (node.type === 'FunctionDefinition') return { context }
  const statements = sequence(node)
  if (statements) {
    const scoped = node.type === 'ScopedStatement' || node.type === 'BlockStatement'
    const locals = scoped ? new Set(statements.flatMap(declaredNames)) : new Set<string>()
    const outer = new Set(context.bindings.keys())
    for (const statement of statements) {
      const result = scan(statement, context, sink)
      if (result.atSink || result.stopped) return result
      context = result.context
    }
    for (const local of locals) {
      invalidate(context, local)
      if (!outer.has(local)) context.bindings.delete(local)
    }
    return { context }
  }
  if (node.type === 'IfStatement') {
    const test = ast(node.test)
    if (test) {
      const result = scan(test, context, sink)
      if (result.atSink) return result
      context = result.context
    }
    const branches = [ast(node.consequent), ast(node.alternative)]
    const flows = branches.map((branch, index) => {
      const branchContext = refine(context, condition(test, index === 0, context))
      return branch ? scan(branch, branchContext, sink) : { context: branchContext }
    })
    const at = flows.find((flow) => flow.atSink)
    if (at) return at
    const live = flows.filter((flow) => !flow.stopped).map((flow) => flow.context)
    return { context: join(live, context), stopped: live.length === 0 }
  }
  if (node.type === 'SwitchStatement') {
    const discriminant = ast(node.discriminant)
    if (discriminant) {
      const flow = scan(discriminant, context, sink)
      if (flow.atSink) return flow
      context = flow.context
    }
    const variable = name(discriminant)
    const cases = nodes(node.cases)
    const fallthrough = cases.some(hasFallthrough)
    if (fallthrough) invalidate(context)
    const flows: Flow[] = []
    if (!cases.some((clause) => !ast(clause.test))) flows.push({ context: copy(context) })
    for (const clause of cases) {
      const test = ast(clause.test)
      const tests = test?.type === 'TupleExpression' ? nodes(test.elements) : test ? [test] : []
      const values = tests.map(literal)
      const checks =
        !fallthrough && variable && values.length && values.every((value) => value !== undefined)
          ? new Map([[variable, finite(values as string[])]])
          : new Map<string, Fact>()
      const body = ast(clause.body)
      const flow = body ? scan(body, refine(context, checks), sink) : { context: copy(context) }
      if (flow.atSink) return flow
      flows.push(flow)
    }
    const live = flows.filter((flow) => !flow.stopped).map((flow) => flow.context)
    return { context: join(live, context), stopped: live.length === 0 }
  }
  if (
    ['ForStatement', 'WhileStatement', 'RangeStatement', 'TryStatement', 'LabeledStatement'].includes(node.type || '')
  ) {
    invalidate(context)
    for (const child of children(node)) {
      const flow = scan(child, copy(context), sink)
      if (flow.atSink) return flow
    }
    return { context }
  }
  for (const child of children(node)) {
    const flow = scan(child, context, sink)
    if (flow.atSink) return flow
    context = flow.context
  }
  if (node.type === 'VariableDeclaration' || node.type === 'AssignmentExpression') assign(node, context)
  if (node.type === 'UnaryExpression' && ['++', '--'].includes(String(node.operator)))
    invalidate(context, rootName(node.argument))
  if (node.type === 'CallExpression' && !pureCall(node, context)) invalidate(context)
  return { context, stopped: node.type === 'ReturnStatement' || node.type === 'ThrowStatement' }
}

/** Each sink gets fresh facts; no guard state is shared across functions, paths or entrypoints. */
export function goGuardContextAt(sink: GoGuardNode, functionRoot?: GoGuardNode): GoGuardContext {
  let current: GoGuardNode | undefined = sink
  let fn: GoGuardNode | undefined
  let top = sink
  const seen = new Set<GoGuardNode>()
  while (current && !seen.has(current)) {
    seen.add(current)
    if (!fn && current.type === 'FunctionDefinition') fn = current
    top = current
    current = current.parent || undefined
  }
  fn ||= functionRoot
  const imports = new Map(PACKAGES.map((pkg) => [pkg.split('/').pop()!, pkg]))
  const globals = new Set<string>()
  const importWalk = (node: GoGuardNode): void => {
    if (node.type === 'FunctionDefinition') return
    if (node.type === 'VariableDeclaration' && ast(node.init)?.type !== 'ImportExpression') {
      for (const key of declaredNames(node)) globals.add(key)
    }
    if (node.type === 'ImportExpression') {
      const pkg = literal(node.from)
      const declarationAlias = node.parent?.type === 'VariableDeclaration' ? name(node.parent.id) : undefined
      const alias = name(node.local) || declarationAlias || pkg?.split('/').pop()
      if (pkg && alias) imports.set(alias, pkg)
    }
    for (const child of children(node)) importWalk(child)
  }
  importWalk(top)
  const context: GoGuardContext = { bindings: new Map([...globals].map((key) => [key, UNKNOWN])), imports }
  for (const parameter of nodes(fn?.parameters)) {
    const key = name(parameter.id) || name(parameter)
    if (key) context.bindings.set(key, UNKNOWN)
  }
  const body = ast(fn?.body)
  return body ? scan(body, context, sink).atSink || { ...context, bindings: new Map() } : context
}

export function goExecutableLiterals(
  expression: GoGuardNode | undefined,
  context: GoGuardContext
): string[] | undefined {
  const fact = expressionFact(expression, context)
  return fact.kind === 'allowlist' && fact.values?.length ? fact.values : undefined
}

function factSafe(fact: Fact, kind: 'command' | 'sql'): boolean {
  if (fact.kind === 'allowlist') return !!fact.values?.length
  if (fact.kind === 'sql') return true
  return kind === 'command' && ['numeric', 'regex', 'argument'].includes(fact.kind)
}

/** SQL accepts only finite constant choices; regex/numeric guards apply only to command arguments. */
export function isGoGuardedExpression(
  expression: GoGuardNode | undefined,
  context: GoGuardContext,
  kind: 'command' | 'sql'
): boolean {
  if (!expression) return false
  const fact = expressionFact(expression, context)
  if (factSafe(fact, kind)) return true
  if (kind === 'command' && expression.type === 'TupleExpression') {
    const elements = nodes(expression.elements)
    return elements.length > 0 && elements.every((element) => isGoGuardedExpression(element, context, kind))
  }
  return false
}
