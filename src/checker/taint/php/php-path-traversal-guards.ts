/** Local, path-sensitive safety proofs. Taint reachability is still verified by PhpAnalyzer. */
export type PhpPathNode = { type: string; [key: string]: any }
export type PhpPathSinkRule = { fsig: string; args: string[]; calleeType?: string; attribute: string }

export const PHP_PATH_TRAVERSAL_SINKS: readonly PhpPathSinkRule[] = [
  ...['file_get_contents', 'file_put_contents', 'fopen', 'readfile', 'unlink', 'file'].map((fsig) => ({
    fsig,
    args: ['0'],
    attribute: 'CWE-22',
  })),
  ...['copy', 'rename', 'move_uploaded_file'].map((fsig) => ({ fsig, args: ['0', '1'], attribute: 'CWE-22' })),
  { fsig: '__construct', calleeType: 'SplFileObject', args: ['0'], attribute: 'CWE-22' },
  { fsig: 'extractTo', calleeType: 'ZipArchive', args: ['0'], attribute: 'CWE-22' },
]

type Value = {
  text?: string
  literal?: unknown
  parts?: Value[]
  entries?: Array<{ key: Value; value: Value }>
  choices?: Value[]
  basename?: boolean
  integer?: boolean
  realpath?: Value
  className?: string
  origins?: PhpPathNode[]
}
type Fact = 'finite' | 'filename' | 'not-dot' | 'not-dotdot' | 'not-false' | 'string'
type State = {
  vars: Map<string, Value>
  facts: Map<Value, Set<Fact>>
  boundaries: Map<Value, Set<Value>>
  archives: Map<Value, Value>
  invalid: Set<Value>
  references: Set<string>
  constants: Set<string>
  escapes: State[]
  stop?: 'exit' | 'break' | 'continue'
}
export type PhpPathArgument = {
  index: number
  kind: 'path' | 'archive'
  safe: boolean
  origins: PhpPathNode[]
}
export type PhpPathAssessment = {
  node: PhpPathNode
  owner: PhpPathNode
  sink: PhpPathSinkRule
  arguments: PhpPathArgument[]
}

function freshState(): State {
  return {
    vars: new Map(),
    facts: new Map(),
    boundaries: new Map(),
    archives: new Map(),
    invalid: new Set(),
    references: new Set(),
    constants: new Set(),
    escapes: [],
  }
}

function fork(state: State): State {
  return {
    ...state,
    vars: new Map(state.vars),
    facts: new Map([...state.facts].map(([value, facts]) => [value, new Set(facts)])),
    boundaries: new Map([...state.boundaries].map(([value, roots]) => [value, new Set(roots)])),
    archives: new Map(state.archives),
    invalid: new Set(state.invalid),
    references: new Set(state.references),
    constants: new Set(state.constants),
    escapes: [],
  }
}

function children(node: PhpPathNode): PhpPathNode[] {
  return Object.entries(node).flatMap(([key, value]) => {
    if (['parent', '_meta', 'loc', 'comments'].includes(key)) return []
    return (Array.isArray(value) ? value : [value]).filter(
      (child): child is PhpPathNode => child && typeof child.type === 'string'
    )
  })
}

function nameOf(node: PhpPathNode | undefined): string {
  return node?.type === 'Identifier' ? String(node.name).replace(/^\\/, '').toLowerCase() : ''
}

function callName(node: PhpPathNode): string {
  return nameOf(node.callee)
}

function sourceNodes(values: Value[]): PhpPathNode[] {
  return [
    ...new Set(
      values.flatMap(
        (value) =>
          value.origins || sourceNodes(value.parts || value.choices || value.entries?.map((e) => e.value) || [])
      )
    ),
  ]
}

function addFact(state: State, value: Value, fact: Fact): void {
  const facts = state.facts.get(value) || new Set<Fact>()
  facts.add(fact)
  state.facts.set(value, facts)
}

function filename(text: string | undefined): boolean {
  return text !== undefined && text.length > 0 && text !== '.' && text !== '..' && !/[/\\:\x00\r\n]/.test(text)
}

const VALUE_PRESERVING_BUILTINS = new Set([
  'basename',
  'realpath',
  'intval',
  'str_replace',
  'str_ireplace',
  'trim',
  'ltrim',
  'rtrim',
  'strtolower',
  'strtoupper',
  'urldecode',
  'rawurldecode',
  'sprintf',
  'substr',
  'strval',
  'dirname',
])
const PREDICATES = new Set(['in_array', 'preg_match', 'str_starts_with', 'strpos', 'isset', 'is_string'])
const FACTS: Fact[] = ['finite', 'filename', 'not-dot', 'not-dotdot', 'not-false', 'string']

export class PhpPathTraversalGuards {
  readonly assessments = new Map<PhpPathNode, PhpPathAssessment>()
  private owner!: PhpPathNode

  analyze(root: PhpPathNode): void {
    this.owner = root
    this.statement(root, freshState())
  }

  isSafe(node: PhpPathNode, index: number, kind: 'path' | 'archive' = 'path'): boolean {
    return this.assessments.get(node)?.arguments.find((arg) => arg.index === index && arg.kind === kind)?.safe === true
  }

  getRisks(owner: PhpPathNode): PhpPathAssessment[] {
    return [...this.assessments.values()].filter(
      (site) => site.owner === owner && site.arguments.some((arg) => !arg.safe)
    )
  }

  private trusted(value: Value, state: State): boolean {
    if (state.invalid.has(value)) return false
    if (value.text !== undefined || value.integer || typeof value.literal === 'number') return true
    if (state.facts.get(value)?.has('finite')) return true
    if (value.realpath && state.facts.get(value)?.has('not-false')) {
      if (value.realpath.text !== undefined) return true
      if (
        [...(state.boundaries.get(value) || [])].some(
          (base) =>
            !state.invalid.has(base) &&
            state.facts.get(base)?.has('not-false') &&
            base.realpath?.text !== undefined &&
            base.realpath.text.length > 0 &&
            !base.realpath.text.includes('://')
        )
      )
        return true
    }
    if (value.choices?.length) return value.choices.every((choice) => this.trusted(choice, state))
    if (!value.parts?.length) return false
    if (value.parts.every((part) => this.trusted(part, state))) return true
    const firstDynamic = value.parts.findIndex((part) => part.text === undefined)
    const prefix = value.parts
      .slice(0, firstDynamic)
      .map((part) => part.text)
      .join('')
    if (!prefix || !/[/\\]$/.test(prefix) || prefix.includes('://') || prefix.includes('\x00')) return false
    return value.parts.slice(firstDynamic).every((part) => {
      if (part.text !== undefined) return !/[/\\:\x00]/.test(part.text)
      if (state.invalid.has(part)) return false
      if (part.integer || state.facts.get(part)?.has('finite')) return true
      const facts = state.facts.get(part)
      return !!facts?.has('filename') && facts.has('not-dot') && facts.has('not-dotdot')
    })
  }

  private record(node: PhpPathNode, sink: PhpPathSinkRule, values: Value[], state: State, receiver?: Value): void {
    const args: Array<{ index: number; kind: 'path' | 'archive'; value: Value }> = sink.args
      .map(Number)
      .filter((index) => node.arguments?.[index])
      .map((index) => ({ index, kind: 'path', value: values[index] || {} }))
    // Destination confinement alone says nothing about archive member names.
    const archive = receiver && state.archives.get(receiver)
    if (sink.calleeType === 'ZipArchive' && archive) args.push({ index: 0, kind: 'archive', value: archive })
    const previous = this.assessments.get(node)
    const assessment: PhpPathAssessment = previous || { node, owner: this.owner, sink, arguments: [] }
    for (const arg of args) {
      const old = assessment.arguments.find((item) => item.index === arg.index && item.kind === arg.kind)
      const safe =
        arg.kind === 'archive'
          ? sourceNodes([arg.value]).length === 0 && this.trusted(arg.value, state)
          : this.trusted(arg.value, state)
      if (old) {
        old.safe = old.safe && safe
        old.origins = [...new Set([...old.origins, ...sourceNodes([arg.value])])]
      } else assessment.arguments.push({ index: arg.index, kind: arg.kind, safe, origins: sourceNodes([arg.value]) })
    }
    this.assessments.set(node, assessment)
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
    target.vars = new Map()
    target.facts = new Map()
    target.boundaries = new Map()
    target.archives = new Map()
    for (const name of new Set(live.flatMap((branch) => [...branch.vars.keys()]))) {
      const values = live.map((branch) => branch.vars.get(name) || {})
      const first = values[0]
      const joined: Value = values.every((value) => value === first) ? first : { choices: values }
      if (values.every((value) => value.className === first.className)) joined.className = first.className
      if (values.every((value) => value.basename)) joined.basename = true
      target.vars.set(name, joined)
      for (const fact of FACTS)
        if (live.every((branch, index) => branch.facts.get(values[index])?.has(fact))) addFact(target, joined, fact)
      if (live.every((branch, index) => this.trusted(values[index], branch))) addFact(target, joined, 'finite')
      for (const base of live[0].boundaries.get(first) || []) {
        if (live.every((branch, index) => branch.boundaries.get(values[index])?.has(base))) {
          const roots = target.boundaries.get(joined) || new Set<Value>()
          roots.add(base)
          target.boundaries.set(joined, roots)
        }
      }
      const archives = live.map((branch, index) => branch.archives.get(values[index]))
      if (archives.some(Boolean)) target.archives.set(joined, { choices: archives.map((value) => value || {}) })
    }
  }

  private invalidate(node: PhpPathNode | undefined, state: State): void {
    if (!node) return
    if (node.type === 'Identifier') {
      const old = state.vars.get(node.name)
      if (old) state.invalid.add(old)
      state.vars.set(node.name, { origins: old ? sourceNodes([old]) : [node] })
    } else if (node.type === 'MemberAccess') {
      this.invalidate(node.object, state)
    } else for (const child of children(node)) this.invalidate(child, state)
  }

  private forgetProofs(state: State): void {
    for (const [name, value] of state.vars) {
      if (!state.constants.has(name))
        state.vars.set(name, { origins: sourceNodes([value]), className: value.className })
    }
    state.facts.clear()
    state.boundaries.clear()
  }

  private value(node: PhpPathNode | undefined, state: State): Value {
    if (!node) return {}
    switch (node.type) {
      case 'Literal':
        return typeof node.value === 'string' ? { text: node.value, literal: node.value } : { literal: node.value }
      case 'Identifier': {
        if (node.name === '__DIR__') return { text: '/__php_source_directory__' }
        if (node.name === '__FILE__') return { text: '/__php_source_directory__/source.php' }
        if (node.name.replace(/^\\/, '') === 'DIRECTORY_SEPARATOR') return { text: '/' }
        if (state.references.has(node.name)) return { origins: [node] }
        if (!state.vars.has(node.name)) state.vars.set(node.name, { origins: [node] })
        return state.vars.get(node.name)!
      }
      case 'AssignmentExpression': {
        const right = this.value(node.right, state)
        if (node._meta?.byref) {
          for (const side of [node.left, node.right]) {
            this.invalidate(side, state)
            if (side?.type === 'Identifier') state.references.add(side.name)
          }
          return { origins: sourceNodes([right]) }
        }
        if (node.left?.type === 'Identifier' && node.operator === '=') state.vars.set(node.left.name, right)
        else {
          this.invalidate(node.left, state)
          let root = node.left
          while (root?.type === 'MemberAccess') root = root.object
          if (root?.type === 'Identifier') {
            const old = state.vars.get(root.name) || {}
            state.vars.set(root.name, { origins: sourceNodes([old, right]) })
          }
        }
        return right
      }
      case 'BinaryExpression': {
        const left = this.value(node.left, state)
        if (['&&', '||', 'and', 'or'].includes(node.operator)) {
          const runRight = fork(state)
          const skipRight = fork(state)
          const and = ['&&', 'and'].includes(node.operator)
          this.refine(node.left, and, runRight)
          this.refine(node.left, !and, skipRight)
          const right = this.value(node.right, runRight)
          this.merge(state, [runRight, skipRight])
          return { origins: sourceNodes([left, right]) }
        }
        const right = this.value(node.right, state)
        // uast-parser-php represents PHP's concatenation operator as '+'.
        if (!['+', '.'].includes(node.operator)) return { origins: sourceNodes([left, right]) }
        if (left.text !== undefined && right.text !== undefined) return { text: left.text + right.text }
        return { parts: [...(left.parts || [left]), ...(right.parts || [right])] }
      }
      case 'ObjectExpression':
        return {
          entries: (node.properties || []).map((property: PhpPathNode) => ({
            key: this.value(property.key, state),
            value: this.value(property.value, state),
          })),
        }
      case 'ArrayExpression':
      case 'TupleExpression':
        return {
          entries: (node.elements || []).map((element: PhpPathNode, index: number) => ({
            key: { literal: index },
            value: this.value(element, state),
          })),
        }
      case 'MemberAccess': {
        const object = this.value(node.object, state)
        const property = this.value(node.property, state)
        if (object.entries?.length && !state.invalid.has(object))
          return { choices: object.entries.map((entry) => entry.value) }
        return { origins: [node, ...sourceNodes([object, property])] }
      }
      case 'NewExpression':
      case 'CallExpression': {
        const name = callName(node)
        const receiver = node.callee?.type === 'MemberAccess' ? this.value(node.callee.object, state) : undefined
        const method = nameOf(node.callee?.property)
        const args: Value[] = (node.arguments || []).map((arg: PhpPathNode) => this.value(arg, state))
        const className = node.type === 'NewExpression' ? name : receiver?.className
        const sink = PHP_PATH_TRAVERSAL_SINKS.find((rule) =>
          rule.calleeType
            ? rule.calleeType.toLowerCase() === className &&
              (node.type === 'NewExpression' ? rule.fsig === '__construct' : rule.fsig.toLowerCase() === method)
            : node.type === 'CallExpression' && rule.fsig === name
        )
        if (sink) this.record(node, sink, args, state, receiver)
        if (node.type === 'NewExpression') return { className: name, origins: sourceNodes(args) }
        if (receiver?.className === 'ziparchive' && method === 'open') {
          state.archives.set(receiver, args[0] || {})
          return {}
        }
        if (receiver?.className === 'ziparchive' && method === 'close') {
          state.archives.delete(receiver)
          return {}
        }
        if (name === 'basename') return { basename: true, origins: sourceNodes(args) }
        if (name === 'realpath') return { realpath: args[0] || {}, origins: sourceNodes(args) }
        if (name === 'intval' || (node._meta?.isCast && ['int', 'integer'].includes(name)))
          return { integer: true, origins: sourceNodes(args) }
        if (name === 'preg_match' && node.arguments?.[2]) this.invalidate(node.arguments[2], state)
        if (VALUE_PRESERVING_BUILTINS.has(name)) return { origins: sourceNodes(args) }
        if (!sink && !PREDICATES.has(name) && !['exit', 'die', 'echo', 'print'].includes(name)) {
          // Unknown PHP calls can mutate by-reference arguments and globals.
          for (const variable of [...state.vars.keys()]) this.invalidate({ type: 'Identifier', name: variable }, state)
        }
        return { origins: [node] }
      }
      case 'UnaryExpression':
      case 'UpdateExpression': {
        const argument = this.value(node.argument, state)
        if (['++', '--', '&'].includes(node.operator)) this.invalidate(node.argument, state)
        return { origins: sourceNodes([argument]) }
      }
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
      case 'ImportExpression':
        for (const child of children(node)) this.value(child, state)
        for (const variable of [...state.vars.keys()]) this.invalidate({ type: 'Identifier', name: variable }, state)
        return {}
      default:
        return { origins: sourceNodes(children(node).map((child) => this.value(child, state))) }
    }
  }

  private hasEffects(node: PhpPathNode): boolean {
    if (['AssignmentExpression', 'UpdateExpression', 'ImportExpression', 'NewExpression'].includes(node.type))
      return true
    if (node.type === 'UnaryExpression' && ['++', '--', '&'].includes(node.operator)) return true
    if (
      node.type === 'CallExpression' &&
      !PREDICATES.has(callName(node)) &&
      !VALUE_PRESERVING_BUILTINS.has(callName(node))
    )
      return true
    if (callName(node) === 'preg_match' && node.arguments?.length > 2) return true
    return children(node).some((child) => this.hasEffects(child))
  }

  private confine(call: PhpPathNode, state: State): void {
    const candidate = this.value(call.arguments?.[0], state)
    const prefix = this.value(call.arguments?.[1], state)
    if (!candidate.realpath || prefix.parts?.length !== 2) return
    const [base, separator] = prefix.parts
    if (!base.realpath || !['/', '\\'].includes(separator.text || '')) return
    const roots = state.boundaries.get(candidate) || new Set<Value>()
    roots.add(base)
    state.boundaries.set(candidate, roots)
  }

  private refine(test: PhpPathNode | undefined, truth: boolean, state: State): void {
    if (!test || this.hasEffects(test)) return
    if (test.type === 'UnaryExpression' && test.operator === '!') {
      this.refine(test.argument, !truth, state)
      return
    }
    if (test.type === 'BinaryExpression') {
      const op = test.operator
      const and = ['&&', 'and'].includes(op)
      const or = ['||', 'or'].includes(op)
      if (and || or) {
        if ((and && truth) || (or && !truth)) {
          this.refine(test.left, truth, state)
          this.refine(test.right, truth, state)
        } else {
          const short = fork(state)
          const long = fork(state)
          this.refine(test.left, truth, short)
          this.refine(test.left, !truth, long)
          this.refine(test.right, truth, long)
          this.merge(state, [short, long])
        }
        return
      }
      if (!['===', '!=='].includes(op)) return
      const equal = op === '===' ? truth : !truth
      const literal = test.left?.type === 'Literal' ? test.left : test.right
      const subject = literal === test.left ? test.right : test.left
      if (literal?.type !== 'Literal' || !subject) return
      if (literal.value === false && !equal) addFact(state, this.value(subject, state), 'not-false')
      if (typeof literal.value === 'string') {
        const value = this.value(subject, state)
        if (equal && filename(literal.value)) addFact(state, value, 'finite')
        if (!equal && literal.value === '.') addFact(state, value, 'not-dot')
        if (!equal && literal.value === '..') addFact(state, value, 'not-dotdot')
      }
      if (subject.type === 'CallExpression') {
        const name = callName(subject)
        if (name === 'strpos' && literal.value === 0 && equal) this.confine(subject, state)
        else if (
          typeof literal.value === 'boolean' &&
          ['in_array', 'str_starts_with', 'isset', 'is_string'].includes(name)
        )
          this.refine(subject, equal ? literal.value : !literal.value, state)
        else if (name === 'preg_match' && literal.value === 1 && equal) this.refine(subject, true, state)
      }
      return
    }
    if (test.type !== 'CallExpression' || !truth) return
    const name = callName(test)
    const args = test.arguments || []
    if (name === 'in_array' && args[2]?.type === 'Literal' && args[2].value === true) {
      const entries = this.value(args[1], state).entries
      if (entries?.length && entries.every((entry) => filename(entry.value.text)))
        addFact(state, this.value(args[0], state), 'finite')
    } else if (name === 'preg_match') {
      const pattern = this.value(args[0], state).text
      // Deliberately recognize a small, audited grammar rather than interpreting arbitrary PCRE.
      const match = pattern?.match(
        /^([/#~])\^\[(a-zA-Z0-9\._-|A-Za-z0-9\._-|a-zA-Z0-9_-|A-Za-z0-9_-|0-9)\]\+(?:\$|\\z)\1D?$/
      )
      if (match) {
        const value = this.value(args[1], state)
        addFact(state, value, 'filename')
        if (!match[2].includes('.')) {
          addFact(state, value, 'not-dot')
          addFact(state, value, 'not-dotdot')
        }
      }
    } else if (name === 'str_starts_with') this.confine(test, state)
    else if (name === 'is_string') addFact(state, this.value(args[0], state), 'string')
    else if (name === 'isset') {
      for (const member of args as PhpPathNode[]) {
        if (member.type !== 'MemberAccess' || !member.computed) continue
        const object = this.value(member.object, state)
        if (
          !state.invalid.has(object) &&
          object.entries?.length &&
          object.entries.every((entry) => filename(entry.key.text))
        )
          addFact(state, this.value(member.property, state), 'finite')
      }
    }
  }

  private statement(node: PhpPathNode | undefined, state: State): void {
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
        for (const name of state.constants) {
          local.constants.add(name)
          local.vars.set(name, state.vars.get(name)!)
        }
        for (const parameter of node.parameters || []) {
          if (parameter.id?.name)
            local.vars.set(parameter.id.name, {
              origins: [parameter.id],
              className: nameOf(parameter.varType?.id) || undefined,
            })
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
        const discriminant = this.value(node.discriminant, state)
        const cases: PhpPathNode[] = node.cases || []
        const outcomes: State[] = []
        for (let start = 0; start < cases.length; start++) {
          const branch = fork(state)
          // PHP switch uses loose comparison. Only a proven string can acquire string-case facts.
          if (
            (discriminant.basename || state.facts.get(discriminant)?.has('string')) &&
            filename(this.value(cases[start].test, state).text)
          )
            addFact(branch, discriminant, 'finite')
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
        if (
          ['exit', 'die'].includes(node.expression?.type === 'CallExpression' ? callName(node.expression) : '') ||
          (node.expression?.type === 'Identifier' && nameOf(node.expression) === 'die')
        )
          state.stop = 'exit'
        return
      case 'CallExpression':
        this.value(node, state)
        if (['exit', 'die'].includes(callName(node))) state.stop = 'exit'
        return
      case 'VariableDeclaration':
        if (node.id?.name) {
          state.vars.set(node.id.name, this.value(node.init, state))
          if (node._meta?.constant) state.constants.add(node.id.name)
        }
        return
      case 'TryStatement': {
        const normal = fork(state)
        this.forgetProofs(normal)
        this.statement(node.body, normal)
        const outcomes = [normal]
        for (const handler of node.handlers || []) {
          const caught = fork(state)
          this.forgetProofs(caught)
          // An exception can occur before or after a write in the try body.
          for (const [name, value] of normal.vars) {
            const old = caught.vars.get(name) || {}
            caught.vars.set(name, { origins: sourceNodes([old, value]), className: old.className || value.className })
          }
          this.statement(handler.body, caught)
          outcomes.push(caught)
        }
        for (const outcome of outcomes) {
          const stopped = outcome.stop
          outcome.stop = undefined
          this.forgetProofs(outcome)
          this.statement(node.finalizer, outcome)
          outcome.stop = outcome.stop || stopped
        }
        this.merge(state, outcomes)
        this.forgetProofs(state)
        return
      }
      default:
        if (/^(?:For|While|DoWhile|ForEach|Foreach).*Statement$/.test(node.type)) {
          const original = fork(state)
          const uncertain = fork(state)
          this.forgetProofs(uncertain)
          // Re-entry and exception edges cannot inherit a proof established only before this region.
          for (const child of children(node)) this.statement(child, uncertain)
          uncertain.stop = undefined
          this.forgetProofs(uncertain)
          this.merge(state, [original, uncertain, ...uncertain.escapes])
          this.forgetProofs(state)
        } else if (
          [
            'AssignmentExpression',
            'NewExpression',
            'BinaryExpression',
            'ConditionalExpression',
            'UnaryExpression',
            'UpdateExpression',
            'ImportExpression',
          ].includes(node.type)
        )
          this.value(node, state)
        else for (const child of children(node)) this.statement(child, state)
    }
  }
}
