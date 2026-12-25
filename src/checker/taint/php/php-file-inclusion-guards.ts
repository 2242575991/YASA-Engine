/** PHP inclusion guards. Values and facts are local to a control-flow path, never global sanitizers. */
export type PhpNode = {
  type: string
  [key: string]: any
}

export const PHP_INCLUSION_NAMES = ['include', 'include_once', 'require', 'require_once'] as const

export function getPhpInclusion(node: PhpNode | undefined): { name: string; path: PhpNode } | undefined {
  if (node?.type === 'ImportExpression') {
    const name = `${node._meta?.require ? 'require' : 'include'}${node._meta?.once ? '_once' : ''}`
    const path = node.from?._meta?.dynamicFrom || node.from
    return path ? { name, path } : undefined
  }
  if (node?.type === 'CallExpression' && node.callee?.type === 'Identifier') {
    const name = node.callee.name.toLowerCase().replace(/^\\/, '')
    if ((PHP_INCLUSION_NAMES as readonly string[]).includes(name) && node.arguments?.[0]) {
      return { name, path: node.arguments[0] }
    }
  }
  return undefined
}

type Value = {
  text?: string
  literal?: unknown
  parts?: Value[]
  entries?: Value[]
  choices?: Value[]
  basename?: boolean
  realpath?: Value
  origins?: PhpNode[]
}
type Fact = 'finite' | 'token' | 'confined'
type State = {
  vars: Map<string, Value>
  facts: Map<Value, Set<Fact>>
  invalid: Set<Value>
  references: Set<string>
  escapes: State[]
  stop?: 'exit' | 'break' | 'continue'
}

function freshState(): State {
  return { vars: new Map(), facts: new Map(), invalid: new Set(), references: new Set(), escapes: [] }
}

function fork(state: State): State {
  return {
    vars: new Map(state.vars),
    facts: new Map([...state.facts].map(([value, facts]) => [value, new Set(facts)])),
    invalid: new Set(state.invalid),
    references: new Set(state.references),
    escapes: [],
  }
}

function children(node: PhpNode): PhpNode[] {
  return Object.entries(node).flatMap(([key, value]) => {
    if (['parent', '_meta', 'loc'].includes(key)) return []
    const values = Array.isArray(value) ? value : [value]
    return values.filter((item): item is PhpNode => item && typeof item.type === 'string')
  })
}

function callName(node: PhpNode): string {
  return node.callee?.type === 'Identifier' ? node.callee.name.toLowerCase().replace(/^\\/, '') : ''
}

function addFact(state: State, value: Value, fact: Fact): void {
  const facts = state.facts.get(value) || new Set<Fact>()
  facts.add(fact)
  state.facts.set(value, facts)
}

function origins(values: Value[]): PhpNode[] {
  return [
    ...new Set(
      values.flatMap((value) => value.origins || origins(value.parts || value.choices || value.entries || []))
    ),
  ]
}

/** Conservative, intraprocedural safety proofs; the engine remains responsible for taint reachability. */
export class PhpFileInclusionGuards {
  private readonly safe = new WeakMap<PhpNode, boolean>()
  private readonly risks = new WeakMap<PhpNode, Map<PhpNode, Set<PhpNode>>>()
  private owner?: PhpNode

  analyze(root: PhpNode): void {
    this.owner = root
    this.statement(root, freshState())
  }

  getRisks(owner: PhpNode): Array<{ node: PhpNode; origins: PhpNode[] }> {
    return [...(this.risks.get(owner) || [])]
      .filter(([node]) => !this.isSafe(node))
      .map(([node, sources]) => ({ node, origins: [...sources] }))
  }

  isSafe(node: PhpNode): boolean {
    return this.safe.get(node) === true
  }

  private trusted(value: Value, state: State): boolean {
    if (state.invalid.has(value)) return false
    if (value.text !== undefined || state.facts.get(value)?.has('finite')) return true
    if (value.realpath && state.facts.get(value)?.has('confined')) return true
    if (value.choices?.length) return value.choices.every((choice) => this.trusted(choice, state))
    if (!value.parts?.length) return false
    if (value.parts.every((part) => this.trusted(part, state))) return true

    // A directory must precede every untrusted component. A basename also needs a fixed extension.
    const firstDynamic = value.parts.findIndex((part) => part.text === undefined)
    const prefix = value.parts
      .slice(0, firstDynamic)
      .map((part) => part.text)
      .join('')
    if (!prefix || !/[/\\]$/.test(prefix) || prefix.includes('://')) return false
    const tail = value.parts.slice(firstDynamic)
    const lastDynamic = tail.reduce((last, part, index) => (part.text === undefined ? index : last), -1)
    const suffix = tail
      .slice(lastDynamic + 1)
      .map((part) => part.text)
      .join('')
    return tail.every((part) => {
      if (part.text !== undefined) return !/[/\\]/.test(part.text)
      if (state.invalid.has(part)) return false
      if (state.facts.get(part)?.has('token') || state.facts.get(part)?.has('finite')) return true
      return part.basename === true && /^\.[a-zA-Z0-9]+$/.test(suffix)
    })
  }

  private record(node: PhpNode, value: Value, state: State): void {
    const safe = this.trusted(value, state)
    // A sink reached through several paths is safe only on every path.
    this.safe.set(node, this.safe.has(node) ? this.safe.get(node) === true && safe : safe)
    if (this.owner) {
      const sites = this.risks.get(this.owner) || new Map<PhpNode, Set<PhpNode>>()
      const sources = sites.get(node) || new Set<PhpNode>()
      for (const source of origins([value])) sources.add(source)
      sites.set(node, sources)
      this.risks.set(this.owner, sites)
    }
  }

  private merge(target: State, branches: State[]): void {
    target.escapes.push(...branches.flatMap((branch) => branch.escapes))
    const normal = branches.filter((branch) => !branch.stop)
    const live = normal.length ? normal : branches.filter((branch) => branch.stop !== 'exit')
    if (!live.length) {
      target.stop = 'exit'
      return
    }
    if (normal.length)
      target.escapes.push(...branches.filter((branch) => branch.stop === 'break' || branch.stop === 'continue'))
    target.stop = normal.length ? undefined : live.every((branch) => branch.stop === 'continue') ? 'continue' : 'break'
    target.invalid = new Set(live.flatMap((branch) => [...branch.invalid]))
    target.references = new Set(live.flatMap((branch) => [...branch.references]))
    target.vars.clear()
    target.facts.clear()
    const names = new Set(live.flatMap((branch) => [...branch.vars.keys()]))
    for (const name of names) {
      const values = live.map((branch) => branch.vars.get(name) || {})
      const first = values[0]
      const joined = values.every((value) => value === first) ? first : { choices: values }
      target.vars.set(name, joined)
      for (const fact of ['finite', 'token', 'confined'] as Fact[]) {
        if (live.every((branch, index) => branch.facts.get(values[index])?.has(fact))) addFact(target, joined, fact)
      }
      // Branch-local allowlists are still finite after joining different validated values.
      if (live.every((branch, index) => this.trusted(values[index], branch))) addFact(target, joined, 'finite')
    }
  }

  private invalidate(node: PhpNode | undefined, state: State): void {
    if (!node) return
    if (node.type === 'Identifier') {
      const old = state.vars.get(node.name)
      if (old) state.invalid.add(old)
      state.vars.set(node.name, { origins: old ? origins([old]) : [] })
    } else if (node.type === 'MemberAccess') {
      this.invalidate(node.object, state)
    } else {
      for (const child of children(node)) this.invalidate(child, state)
    }
  }

  private value(node: PhpNode | undefined, state: State): Value {
    if (!node) return {}
    const inclusion = getPhpInclusion(node)
    if (inclusion) {
      this.record(node, this.value(inclusion.path, state), state)
      // Included PHP executes in the caller's scope and may overwrite checked values.
      for (const variable of state.vars.keys()) this.invalidate({ type: 'Identifier', name: variable }, state)
      return {}
    }
    switch (node.type) {
      case 'Literal':
        return typeof node.value === 'string' ? { text: node.value, literal: node.value } : { literal: node.value }
      case 'Identifier': {
        if (node.name === '__DIR__') return { text: '/__php_source_directory__' }
        if (node.name === '__FILE__') return { text: '/__php_source_directory__/source.php' }
        if (node.name === 'DIRECTORY_SEPARATOR') return { text: '/' }
        if (state.references.has(node.name)) return { origins: [node] }
        if (!state.vars.has(node.name)) state.vars.set(node.name, { origins: [node] })
        const result = state.vars.get(node.name)!
        return state.invalid.has(result) ? {} : result
      }
      case 'AssignmentExpression': {
        const rhs = this.value(node.right, state)
        if (node._meta?.byref) {
          for (const side of [node.left, node.right]) {
            this.invalidate(side, state)
            if (side?.type === 'Identifier') state.references.add(side.name)
          }
          return {}
        }
        if (node.left?.type === 'Identifier' && node.operator === '=') {
          state.vars.set(node.left.name, rhs)
        } else {
          this.invalidate(node.left, state)
        }
        return rhs
      }
      case 'BinaryExpression': {
        const left = this.value(node.left, state)
        const right = this.value(node.right, state)
        if (!['+', '.'].includes(node.operator)) return { origins: origins([left, right]) }
        if (left.text !== undefined && right.text !== undefined) return { text: left.text + right.text }
        return { parts: [...(left.parts || [left]), ...(right.parts || [right])] }
      }
      case 'ObjectExpression':
        return {
          entries: (node.properties || []).map((property: PhpNode) =>
            property.type === 'ObjectProperty' ? this.value(property.value, state) : {}
          ),
        }
      case 'ArrayExpression':
      case 'TupleExpression':
        return { entries: (node.elements || []).map((element: PhpNode) => this.value(element, state)) }
      case 'MemberAccess': {
        const object = this.value(node.object, state)
        const property = this.value(node.property, state)
        return object.entries?.length && !state.invalid.has(object)
          ? { choices: object.entries }
          : { origins: [node, ...origins([object, property])] }
      }
      case 'CallExpression': {
        const name = callName(node)
        const args = (node.arguments || []).map((arg: PhpNode) => this.value(arg, state))
        if (name === 'basename') return { basename: true, origins: origins(args) }
        if (name === 'realpath') return { realpath: args[0] || {}, origins: origins(args) }
        if (name === 'match' && node._meta?.synthetic && node.arguments?.[1]?.type === 'TupleExpression') {
          const bodies = node.arguments[1].elements.map(
            (arm: PhpNode) => arm.properties?.find((property: PhpNode) => property.key?.name === 'body')?.value
          )
          return {
            choices: bodies
              .filter((body: PhpNode) => body?.type !== 'ThrowStatement')
              .map((body: PhpNode) => this.value(body, state)),
          }
        }
        // Unknown functions may mutate arguments by reference or the caller's globals.
        if (!['in_array', 'preg_match', 'str_starts_with', 'strpos', 'exit', 'die', 'echo', 'print'].includes(name)) {
          for (const variable of state.vars.keys()) this.invalidate({ type: 'Identifier', name: variable }, state)
        } else if (name === 'preg_match' && node.arguments?.[2]) {
          this.invalidate(node.arguments[2], state)
        }
        return { origins: [node] }
      }
      case 'UpdateExpression':
      case 'UnaryExpression':
        this.value(node.argument, state)
        if (['++', '--', '&'].includes(node.operator)) this.invalidate(node.argument, state)
        return {}
      case 'ConditionalExpression': {
        this.value(node.test, state)
        const yes = fork(state)
        const no = fork(state)
        this.refine(node.test, true, yes)
        this.refine(node.test, false, no)
        const values = [this.value(node.consequent, yes), this.value(node.alternative || node.alternate, no)]
        this.merge(state, [yes, no])
        const result = { choices: values }
        if (values.every((value, index) => this.trusted(value, index === 0 ? yes : no)))
          addFact(state, result, 'finite')
        return result
      }
      default:
        for (const child of children(node)) this.value(child, state)
        return {}
    }
  }

  private canonicalPrefix(value: Value, state: State): boolean {
    if (!value.parts || value.parts.length !== 2) return false
    const [root, separator] = value.parts
    return (
      !state.invalid.has(root) &&
      root.realpath?.text !== undefined &&
      root.realpath.text.length > 0 &&
      !root.realpath.text.includes('://') &&
      separator.text === '/'
    )
  }

  private refine(test: PhpNode | undefined, truth: boolean, state: State): void {
    if (!test) return
    if (this.hasEffects(test)) return
    if (test.type === 'UnaryExpression' && test.operator === '!') {
      this.refine(test.argument, !truth, state)
      return
    }
    if (test.type === 'BinaryExpression') {
      const op = test.operator
      if ((op === '&&' && truth) || (op === '||' && !truth)) {
        this.refine(test.left, truth, state)
        this.refine(test.right, truth, state)
        return
      }
      if (['===', '!=='].includes(op)) {
        const equal = op === '===' ? truth : !truth
        const call = test.left?.type === 'CallExpression' ? test.left : test.right
        const other = call === test.left ? test.right : test.left
        if (other?.type !== 'Literal' || call?.type !== 'CallExpression') return
        const name = callName(call)
        if (name === 'strpos' && other.value === 0 && equal) {
          this.confine(call, state)
        } else if (typeof other.value === 'boolean' && ['in_array', 'str_starts_with'].includes(name)) {
          this.refine(call, equal ? other.value : !other.value, state)
        } else if (name === 'preg_match' && other.value === 1 && equal) {
          this.refine(call, true, state)
        }
      }
      return
    }
    if (test.type !== 'CallExpression' || !truth) return
    const name = callName(test)
    const args = test.arguments || []
    if (name === 'in_array' && args[2]?.type === 'Literal' && args[2].value === true) {
      const list = this.value(args[1], state)
      if (list.entries?.length && list.entries.every((entry) => entry.text !== undefined)) {
        addFact(state, this.value(args[0], state), 'finite')
      }
    } else if (name === 'preg_match') {
      const pattern = this.value(args[0], state).text
      // Exact approved grammar: no dot, slash, colon, multiline mode, alternation, or unanchored suffix.
      if (pattern && /^([/#~])\^\[(?:a-zA-Z0-9_|A-Za-z0-9_)-\]\+(?:\$|\\z)\1D?$/.test(pattern)) {
        addFact(state, this.value(args[1], state), 'token')
      }
    } else if (name === 'str_starts_with') {
      this.confine(test, state)
    }
  }

  private hasEffects(node: PhpNode): boolean {
    if (['AssignmentExpression', 'UpdateExpression', 'ImportExpression', 'NewExpression'].includes(node.type))
      return true
    if (node.type === 'UnaryExpression' && ['++', '--', '&'].includes(node.operator)) return true
    if (
      node.type === 'CallExpression' &&
      (!['in_array', 'preg_match', 'str_starts_with', 'strpos', 'realpath', 'basename'].includes(callName(node)) ||
        (callName(node) === 'preg_match' && node.arguments?.length > 2))
    )
      return true
    return children(node).some((child) => this.hasEffects(child))
  }

  private confine(call: PhpNode, state: State): void {
    const candidate = this.value(call.arguments?.[0], state)
    const prefix = this.value(call.arguments?.[1], state)
    if (candidate.realpath && this.canonicalPrefix(prefix, state)) addFact(state, candidate, 'confined')
  }

  private statement(node: PhpNode | undefined, state: State): void {
    if (!node || state.stop) return
    switch (node.type) {
      case 'CompileUnit':
      case 'ScopedStatement':
      case 'BlockStatement':
        for (const child of node.body || []) this.statement(child, state)
        return
      case 'FunctionDefinition': {
        const enclosing = this.owner
        this.owner = node
        const local = freshState()
        for (const parameter of node.parameters || []) {
          if (parameter.id?.name) local.vars.set(parameter.id.name, { origins: [parameter.id] })
        }
        this.statement(node.body, local)
        this.owner = enclosing
        return
      }
      case 'IfStatement': {
        this.value(node.test, state)
        const yes = fork(state)
        const no = fork(state)
        this.refine(node.test, true, yes)
        this.refine(node.test, false, no)
        this.statement(node.consequent, yes)
        this.statement(node.alternative || node.alternate, no)
        this.merge(state, [yes, no])
        return
      }
      case 'SwitchStatement': {
        this.value(node.discriminant, state)
        const cases: PhpNode[] = node.cases || []
        for (const arm of cases) if (arm.test) this.value(arm.test, state)
        const outcomes: State[] = []
        // Enter at each case and model fall-through. A switch break is not a function exit.
        for (let start = 0; start < cases.length; start++) {
          const branch = fork(state)
          for (let index = start; index < cases.length && !branch.stop; index++)
            this.statement(cases[index].body, branch)
          const escaped = branch.escapes.filter((escape) => escape.stop === 'break')
          branch.escapes = branch.escapes.filter((escape) => escape.stop !== 'break')
          for (const escape of escaped) {
            escape.stop = undefined
            outcomes.push(escape)
          }
          if (branch.stop === 'break') branch.stop = undefined
          outcomes.push(branch)
        }
        if (!cases.some((arm) => arm.test == null)) outcomes.push(fork(state))
        this.merge(state, outcomes.length ? outcomes : [fork(state)])
        return
      }
      case 'ReturnStatement':
      case 'ThrowStatement':
        this.value(node.argument, state)
        state.stop = 'exit'
        return
      case 'BreakStatement':
        state.stop = 'break'
        return
      case 'ContinueStatement':
        state.stop = 'continue'
        return
      case 'ExpressionStatement':
        this.value(node.expression, state)
        if (['exit', 'die'].includes(node.expression?.type === 'CallExpression' ? callName(node.expression) : ''))
          state.stop = 'exit'
        return
      case 'CallExpression':
        this.value(node, state)
        if (['exit', 'die'].includes(callName(node))) state.stop = 'exit'
        return
      case 'VariableDeclaration':
        if (node.id?.name) state.vars.set(node.id.name, this.value(node.init, state))
        return
      default:
        if (/^(?:For|While|DoWhile|ForEach|Foreach|Try).*Statement$/.test(node.type)) {
          // Loops/exception edges can re-enter with changed values. Do not retain safety facts across them.
          const uncertain = freshState()
          for (const child of children(node)) this.statement(child, uncertain)
          for (const name of state.vars.keys()) state.vars.set(name, {})
          state.facts.clear()
        } else {
          for (const child of children(node)) this.statement(child, state)
        }
    }
  }
}
