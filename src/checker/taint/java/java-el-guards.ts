/** Conservative, method-local proofs. Unknown control flow never establishes a guard. */
export interface ElNode {
  type?: string
  name?: string
  value?: unknown
  operator?: string
  id?: ElNode
  init?: ElNode
  varType?: ElNode
  callee?: ElNode
  object?: ElNode
  property?: ElNode
  arguments?: ElNode[]
  argument?: ElNode
  left?: ElNode
  right?: ElNode
  test?: ElNode
  consequent?: ElNode
  alternative?: ElNode
  body?: ElNode | ElNode[]
  parameters?: ElNode[]
  parent?: ElNode | null
  [key: string]: unknown
}

interface Fact {
  owner?: string
  simple?: boolean
  sandbox?: boolean
  denyByDefault?: boolean
  builder?: boolean
  validated?: boolean
  strings?: string[]
}

interface Flow {
  bindings: Map<string, Fact>
  alive: boolean
}

export const EL_TYPES = [
  'org.springframework.expression.ExpressionParser',
  'org.springframework.expression.spel.standard.SpelExpressionParser',
  'org.springframework.expression.Expression',
  'org.springframework.expression.spel.standard.SpelExpression',
  'org.springframework.expression.spel.support.SimpleEvaluationContext',
  'org.springframework.expression.spel.support.StandardEvaluationContext',
  'ognl.Ognl',
  'org.mvel2.MVEL',
  'org.apache.commons.jexl3.JexlBuilder',
  'org.apache.commons.jexl3.introspection.JexlSandbox',
  'org.apache.commons.jexl3.JexlEngine',
  'org.apache.commons.jexl3.JexlExpression',
  'org.apache.commons.jexl3.JexlScript',
  'jakarta.el.ExpressionFactory',
  'javax.el.ExpressionFactory',
  'jakarta.el.ValueExpression',
  'javax.el.ValueExpression',
  'jakarta.el.ELProcessor',
  'javax.el.ELProcessor',
  'java.util.Set',
  'java.util.regex.Pattern',
  'java.lang.String',
]

const SIMPLE = 'org.springframework.expression.spel.support.SimpleEvaluationContext'
const BUILDER = 'org.apache.commons.jexl3.JexlBuilder'
const SANDBOX = 'org.apache.commons.jexl3.introspection.JexlSandbox'
const ENGINE = 'org.apache.commons.jexl3.JexlEngine'

export function javaName(node: ElNode | undefined): string {
  if (!node) return ''
  if (node.type === 'Identifier') return node.name ?? ''
  if (node.type === 'MemberAccess') {
    const object = javaName(node.object)
    const property = javaName(node.property)
    return object && property ? `${object}.${property}` : ''
  }
  return node.id ? javaName(node.id) : ''
}

export function javaMethod(node: ElNode): string {
  return javaName(node.callee?.property ?? node.callee)
}

function children(node: ElNode): ElNode[] {
  const result: ElNode[] = []
  for (const [key, value] of Object.entries(node)) {
    if (['parent', 'loc', '_meta', 'comments', 'annotations'].includes(key)) continue
    const values = Array.isArray(value) ? value : [value]
    for (const child of values) {
      if (child && typeof child === 'object' && typeof (child as ElNode).type === 'string') result.push(child as ElNode)
    }
  }
  return result
}

function clone(flow: Flow): Flow {
  return { bindings: new Map(flow.bindings), alive: flow.alive }
}

function merge(left: Flow, right: Flow): Flow {
  if (!left.alive) return right
  if (!right.alive) return left
  const bindings = new Map<string, Fact>()
  for (const [key, a] of left.bindings) {
    const b = right.bindings.get(key)
    if (!b) continue
    bindings.set(key, {
      owner: a.owner === b.owner ? a.owner : undefined,
      simple: a.simple === true && b.simple === true,
      sandbox: a.sandbox === true && b.sandbox === true,
      denyByDefault: a.denyByDefault === true && b.denyByDefault === true,
      builder: a.builder === true && b.builder === true,
      validated: a.validated === true && b.validated === true,
      strings: JSON.stringify(a.strings) === JSON.stringify(b.strings) ? a.strings : undefined,
    })
  }
  return { bindings, alive: true }
}

export function isStrictIdentifierRegex(value: unknown): boolean {
  if (typeof value !== 'string' || !value.startsWith('^[') || !value.endsWith(']+$')) return false
  const characters = value.slice(2, -3)
  return characters.length > 0 && characters.replace(/a-z|A-Z|0-9|_|\\\.|\./g, '') === ''
}

/** AST identity and structured dominance, rather than source text or line-number guesses. */
export class JavaElGuardProof {
  private readonly root: ElNode | undefined
  private readonly unit: ElNode | undefined
  private readonly flow: Flow
  private readonly imports = new Map<string, string>()
  private readonly containsCache = new WeakMap<ElNode, boolean>()

  constructor(
    private readonly target: ElNode,
    scope?: unknown
  ) {
    let current: ElNode | undefined = target
    const visited = new Set<ElNode>()
    while (current && !visited.has(current)) {
      visited.add(current)
      if (!this.root && current.type === 'FunctionDefinition') this.root = current
      if (current.type === 'CompileUnit') this.unit = current
      current = current.parent ?? undefined
    }
    if (!this.root && scope && typeof scope === 'object') {
      const ast = (scope as { ast?: { node?: ElNode; fdef?: ElNode } }).ast
      this.root = ast?.fdef ?? ast?.node
      current = this.root
      while (current && !visited.has(current)) {
        visited.add(current)
        if (current.type === 'CompileUnit') this.unit = current
        current = current.parent ?? undefined
      }
    }
    const unitBody = this.unit?.body
    for (const declaration of Array.isArray(unitBody) ? unitBody : []) {
      const init = declaration.init
      if (init?.type !== 'ImportExpression') continue
      const from = (init.from as ElNode | undefined)?.value
      const imported = javaName(init.imported as ElNode | undefined)
      if (typeof from === 'string') this.imports.set(javaName(declaration.id), `${from}.${imported}`)
    }
    const initial: Flow = { bindings: new Map(), alive: true }
    for (const param of this.root?.parameters ?? []) {
      initial.bindings.set(javaName(param.id), { owner: this.resolveType(javaName(param.varType)) })
    }
    this.flow = this.root ? (this.seek(this.root, initial) ?? initial) : initial
  }

  resolveType(name: string): string | undefined {
    if (name === 'String') return 'java.lang.String'
    if (EL_TYPES.includes(name)) return name
    const imported = this.imports.get(name)
    if (imported && EL_TYPES.includes(imported)) return imported
    // Resolve wildcard imports without guessing an unimported short type name.
    for (const [local, path] of this.imports) {
      if (local === '*' && EL_TYPES.includes(`${path.slice(0, -1)}${name}`)) return `${path.slice(0, -1)}${name}`
    }
    return undefined
  }

  owner(node: ElNode | undefined): string | undefined {
    return this.fact(node, this.flow).owner
  }

  isSimpleContext(node: ElNode | undefined): boolean {
    return this.fact(node, this.flow).simple === true
  }

  isSandboxedEngine(node: ElNode | undefined): boolean {
    return this.fact(node, this.flow).sandbox === true
  }

  isValidated(node: ElNode | undefined): boolean {
    return node?.type === 'Identifier' && this.flow.bindings.get(javaName(node))?.validated === true
  }

  private fact(node: ElNode | undefined, flow: Flow): Fact {
    if (!node) return {}
    if (node.type === 'Identifier') {
      const binding = flow.bindings.get(javaName(node))
      return binding ?? { owner: this.resolveType(javaName(node)) }
    }
    if (node.type === 'MemberAccess') return { owner: this.resolveType(javaName(node)) }
    if (node.type === 'NewExpression') {
      const owner = this.resolveType(javaName(node.callee))
      return {
        owner,
        simple: owner === SIMPLE,
        builder: owner === BUILDER,
        denyByDefault:
          owner === SANDBOX &&
          node.arguments?.length === 1 &&
          node.arguments[0].type === 'Literal' &&
          node.arguments[0].literalType === 'boolean' &&
          [false, 'false'].includes(node.arguments[0].value as boolean | string),
      }
    }
    if (node.type !== 'CallExpression') return {}
    const receiver = this.fact(node.callee?.object, flow)
    const method = javaMethod(node)
    const args = node.arguments ?? []
    if (
      receiver.owner === SIMPLE &&
      ['forReadOnlyDataBinding', 'forReadWriteDataBinding'].includes(method) &&
      !args.length
    ) {
      return { owner: SIMPLE, builder: true }
    }
    if (receiver.owner === SIMPLE && receiver.builder && method === 'build' && !args.length)
      return { owner: SIMPLE, simple: true }
    if (receiver.owner === BUILDER && receiver.builder && method === 'sandbox' && args.length === 1) {
      return {
        owner: BUILDER,
        builder: true,
        sandbox: args[0].type === 'NewExpression' && this.fact(args[0], flow).denyByDefault === true,
      }
    }
    if (receiver.owner === BUILDER && receiver.builder && method === 'create' && !args.length) {
      return { owner: ENGINE, sandbox: receiver.sandbox }
    }
    if (
      receiver.owner === 'java.util.Set' &&
      method === 'of' &&
      args.length > 0 &&
      args.every((a) => a.type === 'Literal' && typeof a.value === 'string')
    ) {
      return { owner: 'java.util.Set', strings: args.map((a) => a.value as string) }
    }
    if (receiver.owner?.startsWith('org.springframework.expression') && method === 'parseExpression') {
      return { owner: 'org.springframework.expression.Expression' }
    }
    if (receiver.owner === ENGINE && ['createExpression', 'createScript'].includes(method)) {
      return { owner: `org.apache.commons.jexl3.${method === 'createScript' ? 'JexlScript' : 'JexlExpression'}` }
    }
    if (receiver.owner?.endsWith('.ExpressionFactory') && method === 'createValueExpression') {
      return { owner: receiver.owner.replace('ExpressionFactory', 'ValueExpression') }
    }
    return {}
  }

  private contains(node: ElNode): boolean {
    if (node === this.target) return true
    const cached = this.containsCache.get(node)
    if (cached !== undefined) return cached
    this.containsCache.set(node, false)
    const found = children(node).some((child) => this.contains(child))
    this.containsCache.set(node, found)
    return found
  }

  private validateCondition(node: ElNode | undefined, truth: boolean, flow: Flow): Flow {
    const result = clone(flow)
    if (!node) return result
    this.invalidateWrites(node, result)
    if (node.type === 'UnaryExpression' && node.operator === '!')
      return this.validateCondition(node.argument, !truth, result)
    if (node.type === 'BinaryExpression' && ((node.operator === '&&' && truth) || (node.operator === '||' && !truth))) {
      return this.validateCondition(node.right, truth, this.validateCondition(node.left, truth, result))
    }
    if (!truth || node.type !== 'CallExpression') return result
    const method = javaMethod(node)
    const args = node.arguments ?? []
    const receiver = node.callee?.object
    let checked: ElNode | undefined
    if (
      method === 'matches' &&
      this.fact(receiver, result).owner === 'java.util.regex.Pattern' &&
      args.length === 2 &&
      args[0].type === 'Literal' &&
      isStrictIdentifierRegex(args[0].value)
    ) {
      checked = args[1]
    } else if (
      method === 'matches' &&
      receiver?.type === 'Identifier' &&
      this.fact(receiver, result).owner === 'java.lang.String' &&
      args.length === 1 &&
      args[0].type === 'Literal' &&
      isStrictIdentifierRegex(args[0].value)
    ) {
      checked = receiver
    } else if (method === 'contains' && args.length === 1 && this.fact(receiver, result).strings) {
      checked = args[0]
    }
    if (checked?.type === 'Identifier') {
      const key = javaName(checked)
      const fact = result.bindings.get(key)
      if (fact) result.bindings.set(key, { ...fact, validated: true })
    }
    return result
  }

  private invalidateWrites(node: ElNode, flow: Flow): void {
    if (node.type === 'FunctionDefinition' || node.type === 'ClassDefinition') return
    if (node.type === 'VariableDeclaration') flow.bindings.delete(javaName(node.id))
    if (node.type === 'AssignmentExpression') flow.bindings.delete(javaName(node.left))
    if (node.type === 'UnaryExpression' && ['++', '--'].includes(node.operator ?? ''))
      flow.bindings.delete(javaName(node.argument))
    // Mutating a builder or sandbox through an alias is not a proof of restrictions.
    if (node.type === 'CallExpression') {
      const object = node.callee?.object
      const fact = this.fact(object, flow)
      if (fact.builder || fact.denyByDefault) {
        for (const [key, binding] of flow.bindings) {
          if (binding === fact) flow.bindings.set(key, { owner: binding.owner })
        }
      }
    }
    for (const child of children(node)) this.invalidateWrites(child, flow)
  }

  private execute(node: ElNode, input: Flow): Flow {
    const flow = clone(input)
    if (!flow.alive) return flow
    if (['FunctionDefinition', 'ClassDefinition'].includes(node.type ?? '')) return flow
    if (node.type === 'ScopedStatement') {
      let result = flow
      for (const statement of Array.isArray(node.body) ? node.body : []) result = this.execute(statement, result)
      // Block-local declarations cannot replace the facts for an outer variable.
      for (const statement of Array.isArray(node.body) ? node.body : []) {
        if (statement.type !== 'VariableDeclaration') continue
        const name = javaName(statement.id)
        const original = input.bindings.get(name)
        if (original) result.bindings.set(name, original)
        else result.bindings.delete(name)
      }
      return result
    }
    if (node.type === 'VariableDeclaration') {
      const value = node.init ? this.fact(node.init, flow) : { owner: this.resolveType(javaName(node.varType)) }
      const declaredOwner = this.resolveType(javaName(node.varType))
      if (node.init) this.invalidateWrites(node.init, flow)
      flow.bindings.set(javaName(node.id), value.owner ? value : { ...value, owner: declaredOwner })
      return flow
    }
    if (node.type === 'AssignmentExpression' && node.left?.type === 'Identifier') {
      const value = node.operator === '=' ? this.fact(node.right, flow) : {}
      if (node.right) this.invalidateWrites(node.right, flow)
      flow.bindings.set(javaName(node.left), value)
      return flow
    }
    if (node.type === 'IfStatement') {
      const yes = this.validateCondition(node.test, true, flow)
      const no = this.validateCondition(node.test, false, flow)
      return merge(
        node.consequent ? this.execute(node.consequent, yes) : yes,
        node.alternative ? this.execute(node.alternative, no) : no
      )
    }
    if (['ReturnStatement', 'ThrowStatement'].includes(node.type ?? '')) return { ...flow, alive: false }
    this.invalidateWrites(node, flow)
    return flow
  }

  private seek(node: ElNode, input: Flow): Flow | undefined {
    if (node === this.target) return input
    if (!this.contains(node)) return undefined
    if (node.type === 'IfStatement') {
      if (node.test && this.contains(node.test)) return this.seek(node.test, input)
      if (node.consequent && this.contains(node.consequent))
        return this.seek(node.consequent, this.validateCondition(node.test, true, input))
      if (node.alternative && this.contains(node.alternative))
        return this.seek(node.alternative, this.validateCondition(node.test, false, input))
    }
    let flow = clone(input)
    if (
      ['WhileStatement', 'ForStatement', 'RangeStatement', 'TryStatement', 'SwitchStatement'].includes(node.type ?? '')
    )
      this.invalidateWrites(node, flow)
    // Declarations/assignments take effect only after their initializer/right-hand side.
    const ordered =
      node.type === 'FunctionDefinition'
        ? Array.isArray(node.body)
          ? node.body
          : node.body
            ? [node.body]
            : []
        : children(node)
    for (const child of ordered) {
      if (this.contains(child)) return this.seek(child, flow)
      flow = this.execute(child, flow)
    }
    return undefined
  }
}
