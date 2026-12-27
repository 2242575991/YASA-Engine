/** Local, conservative proofs for command arguments. These facts never remove taint. */
export type CommandNode = {
  type?: string
  [key: string]: any
}

export type JavaCommandSink = 'runtime' | 'builder-init' | 'builder-command' | 'commons-parse' | 'commons-argument'

type Atom = string | number | boolean | null
type Proof = {
  values?: Atom[]
  safe?: boolean
  noOption?: boolean
  items?: Proof[]
  entries?: Map<string, Proof>
  immutable?: boolean
  enumName?: string
}
type State = { values: Map<string, Proof>; types: Map<string, string> }
type Flow = { state: State; control?: 'exit' | 'break' | 'continue' }
type Analysis = {
  root: CommandNode
  imports: Map<string, string>
  wildcards: Set<string>
  classes: Map<string, CommandNode>
  enums: Map<string, string[]>
  states: WeakMap<CommandNode, State>
}

const cache = new WeakMap<CommandNode, Analysis>()
const literal = (value: Atom): Proof => ({ values: [value] })
const emptyState = (): State => ({ values: new Map(), types: new Map() })
const copy = (state: State): State => ({ values: new Map(state.values), types: new Map(state.types) })

/** Only a deliberately small grammar is accepted; arbitrary regexes are not sanitizers. */
export function strictCommandRegex(pattern: unknown): { noOption: boolean } | undefined {
  if (typeof pattern !== 'string') return undefined
  if (
    [
      '^[0-9]+$',
      '^\\d+$',
      '^[a-zA-Z0-9._]+$',
      '^[A-Za-z0-9._]+$',
      '^[a-zA-Z0-9][a-zA-Z0-9._-]*$',
      '^[A-Za-z0-9][A-Za-z0-9._-]*$',
    ].includes(pattern)
  )
    return { noOption: true }
  if (['^[a-zA-Z0-9._-]+$', '^[A-Za-z0-9._-]+$'].includes(pattern)) return { noOption: false }
  return undefined
}

export function commandName(node: CommandNode | undefined): string {
  if (!node) return ''
  if (node.type === 'Identifier') return node.name ?? ''
  if (node.type === 'MemberAccess' && !node.computed) return `${commandName(node.object)}.${commandName(node.property)}`
  return ''
}

function children(node: CommandNode): CommandNode[] {
  const result: CommandNode[] = []
  for (const [key, value] of Object.entries(node)) {
    if (['parent', 'loc', '_meta', 'rtype'].includes(key)) continue
    for (const child of Array.isArray(value) ? value : [value]) {
      if (child && typeof child === 'object' && typeof child.type === 'string') result.push(child)
    }
  }
  return result
}

function walk(node: CommandNode, callback: (node: CommandNode) => void): void {
  callback(node)
  for (const child of children(node)) walk(child, callback)
}

function typeName(node: CommandNode | undefined): string {
  if (!node) return ''
  if (node.type === 'ArrayType') return `${typeName(node.element)}[]`
  return commandName(node.id) || commandName(node)
}

function trustedType(name: string, expected: string, analysis: Analysis, state: State): boolean {
  if (name === expected) return true
  const simple = expected.slice(expected.lastIndexOf('.') + 1)
  if (name !== simple || state.values.has(simple) || analysis.classes.has(simple)) return false
  const imported = analysis.imports.get(simple)
  if (imported) return imported === expected
  return expected.startsWith('java.lang.') || analysis.wildcards.has(expected.slice(0, expected.lastIndexOf('.')))
}

function joinProof(a: Proof, b: Proof): Proof {
  if (a === b) return a
  if (a.values && b.values) {
    const values = [...new Set([...a.values, ...b.values])]
    if (values.length <= 128) return { values }
  }
  if (a.items && b.items && a.items.length === b.items.length)
    return { items: a.items.map((item, i) => joinProof(item, b.items![i])) }
  return { safe: a.safe && b.safe, noOption: a.noOption && b.noOption }
}

function joinStates(states: State[]): State {
  if (!states.length) return emptyState()
  const result = copy(states[0])
  for (const state of states.slice(1)) {
    for (const [name, proof] of result.values) result.values.set(name, joinProof(proof, state.values.get(name) ?? {}))
  }
  return result
}

/** Rewrite aliases and captured array elements too; reassignment creates a fresh identity. */
function replaceProof(state: State, old: Proof, replacement: Proof): void {
  const visited = new Map<Proof, Proof>()
  const replace = (proof: Proof): Proof => {
    if (proof === old) return replacement
    if (visited.has(proof)) return visited.get(proof)!
    let result = proof
    if (proof.items) {
      const items = proof.items.map(replace)
      if (items.some((item, i) => item !== proof.items![i])) result = { ...proof, items }
    }
    visited.set(proof, result)
    return result
  }
  for (const [name, proof] of state.values) state.values.set(name, replace(proof))
}

function refine(node: CommandNode | undefined, fact: Proof, state: State): void {
  if (node?.type !== 'Identifier') return
  const old = state.values.get(node.name) ?? {}
  if (!state.values.has(node.name)) state.values.set(node.name, old)
  replaceProof(state, old, { ...old, ...fact })
}

function invalidate(proof: Proof, state: State): void {
  if ((proof.items || proof.entries) && !proof.immutable) replaceProof(state, proof, {})
}

function atom(proof: Proof): Atom | undefined {
  return proof.values?.length === 1 ? proof.values[0] : undefined
}

function value(node: CommandNode | undefined, state: State, analysis: Analysis): Proof {
  if (!node) return {}
  switch (node.type) {
    case 'Literal':
      if (node.literalType === 'null') return literal(null)
      if (node.literalType === 'boolean') return literal(node.value === true || node.value === 'true')
      if (node.literalType === 'number') return Number.isFinite(Number(node.value)) ? literal(Number(node.value)) : {}
      return literal(node.value as Atom)
    case 'Identifier':
      return state.values.get(node.name) ?? {}
    case 'CastExpression':
      return value(node.expression ?? node.argument, state, analysis)
    case 'ObjectExpression': {
      const properties = node.properties ?? []
      if (properties.some((item: CommandNode, i: number) => item.type !== 'ObjectProperty' || item.key?.value !== i))
        return {}
      return { items: properties.map((item: CommandNode) => value(item.value, state, analysis)) }
    }
    case 'TupleExpression':
      return { items: (node.elements ?? []).map((item: CommandNode) => value(item, state, analysis)) }
    case 'MemberAccess': {
      const receiver = value(node.object, state, analysis)
      const index = atom(value(node.property, state, analysis))
      if (node.computed && typeof index === 'number') return receiver.items?.[index] ?? {}
      const enumValues = analysis.enums.get(commandName(node.object))
      if (enumValues?.includes(node.property?.name))
        return { values: [node.property.name], enumName: commandName(node.object) }
      return {}
    }
    case 'AssignmentExpression': {
      const next = node.operator === '=' ? value(node.right, state, analysis) : {}
      if (node.left?.type === 'Identifier') state.values.set(node.left.name, next)
      else if (node.left?.type === 'MemberAccess') invalidate(value(node.left.object, state, analysis), state)
      return next
    }
    case 'UnaryExpression': {
      if (['++', '--'].includes(node.operator) && node.argument?.type === 'Identifier')
        state.values.set(node.argument.name, {})
      value(node.argument, state, analysis)
      return {}
    }
    case 'ConditionalExpression': {
      const left = assume(node.test, true, copy(state), analysis)
      const right = assume(node.test, false, copy(state), analysis)
      return joinProof(value(node.consequent, left, analysis), value(node.alternative, right, analysis))
    }
    case 'BinaryExpression': {
      const left = value(node.left, state, analysis)
      const right = value(node.right, state, analysis)
      if (node.operator === '+' && typeof atom(left) === 'string' && right.values?.length === 1)
        return literal(String(atom(left)) + String(atom(right)))
      if (node.operator === '+' && atom(left) === '' && right.safe) return right
      return {}
    }
    case 'CallExpression':
    case 'NewExpression':
      return callValue(node, state, analysis)
    default:
      return {}
  }
}

function callValue(node: CommandNode, state: State, analysis: Analysis): Proof {
  const callee = node.callee
  const owner = commandName(callee?.object)
  const method = callee?.property?.name ?? ''
  const receiver = callee?.object ? value(callee.object, state, analysis) : {}
  const args: Proof[] = (node.arguments ?? []).map((arg: CommandNode) => value(arg, state, analysis))
  analysis.states.set(node, copy(state))
  const isType = (expected: string) => trustedType(owner, expected, analysis, state)
  if (
    (method === 'of' && (isType('java.util.Set') || isType('java.util.List'))) ||
    (method === 'asList' && isType('java.util.Arrays'))
  ) {
    return { items: args, immutable: method === 'of' }
  }
  if (
    method === 'of' &&
    isType('java.util.Map') &&
    args.length % 2 === 0 &&
    args.every((item) => item.values?.length === 1)
  ) {
    const entries = new Map<string, Proof>()
    for (let i = 0; i < args.length; i += 2) entries.set(String(atom(args[i])), args[i + 1])
    return { entries, immutable: true }
  }
  if (['get', 'getOrDefault'].includes(method) && receiver.entries) {
    const results = [...receiver.entries.values(), method === 'get' ? literal(null) : (args[1] ?? {})]
    return results.reduce(joinProof)
  }
  if (
    (method === 'parseInt' && isType('java.lang.Integer')) ||
    (method === 'parseLong' && isType('java.lang.Long')) ||
    (method === 'fromString' && isType('java.util.UUID'))
  ) {
    return { safe: true, noOption: true }
  }
  if (method === 'valueOf' && analysis.enums.has(owner) && !state.values.has(owner)) {
    return { values: analysis.enums.get(owner), enumName: owner }
  }
  if (method === 'valueOf' && isType('java.lang.Enum')) {
    const enumName = commandName(node.arguments?.[0]?.object)
    if (node.arguments?.[0]?.property?.name === 'class' && analysis.enums.has(enumName))
      return { values: analysis.enums.get(enumName), enumName }
  }
  if ((method === 'name' && receiver.enumName) || (method === 'toString' && receiver.safe)) return receiver
  if (method === 'toString' && (isType('java.lang.Integer') || isType('java.lang.Long')) && args[0]?.safe)
    return args[0]
  if (method === 'valueOf' && isType('java.lang.String') && (args[0]?.safe || args[0]?.values)) return args[0]
  if (method === 'getRuntime' && isType('java.lang.Runtime')) return {}
  if (method === 'contains' && receiver.items) return {}
  if (['matches', 'equals', 'startsWith'].includes(method) && stringReceiver(callee.object, state, analysis)) return {}
  invalidate(receiver, state)
  for (const arg of args) invalidate(arg, state)
  return {}
}

function assume(test: CommandNode | undefined, truth: boolean, state: State, analysis: Analysis): State {
  if (!test) return state
  let hasWrite = false
  walk(test, (child) => {
    if (
      child.type === 'AssignmentExpression' ||
      (child.type === 'UnaryExpression' && ['++', '--'].includes(child.operator))
    )
      hasWrite = true
  })
  if (hasWrite) return state
  if (test.type === 'UnaryExpression' && test.operator === '!') return assume(test.argument, !truth, state, analysis)
  if (test.type === 'BinaryExpression' && ['&&', '||'].includes(test.operator)) {
    const both = test.operator === '&&' ? truth : !truth
    if (both) return assume(test.right, truth, assume(test.left, truth, state, analysis), analysis)
    return joinStates([
      assume(test.left, truth, copy(state), analysis),
      assume(test.right, truth, assume(test.left, !truth, copy(state), analysis), analysis),
    ])
  }
  if (test.type === 'BinaryExpression' && ['==', '!=', '===', '!=='].includes(test.operator)) {
    const equal = ['==', '==='].includes(test.operator) === truth
    const right = value(test.right, copy(state), analysis)
    const left = value(test.left, copy(state), analysis)
    for (const [subject, constant] of [
      [test.left, right],
      [test.right, left],
    ] as [CommandNode, Proof][]) {
      if (constant.values?.length !== 1) continue
      const item = constant.values[0]
      if (typeof item === 'boolean') return assume(subject, equal === item, state, analysis)
      if (equal) refine(subject, { values: [item] }, state)
      else if (item === null && subject?.type === 'Identifier') {
        const current = state.values.get(subject.name)
        if (current?.values) refine(subject, { values: current.values.filter((entry) => entry !== null) }, state)
      }
    }
    return state
  }
  if (test.type !== 'CallExpression') return state
  const callee = test.callee
  const method = callee?.property?.name
  const args: CommandNode[] = test.arguments ?? []
  if (method === 'matches' && truth) {
    let subject = callee.object
    let pattern = args[0]
    if (trustedType(commandName(callee.object), 'java.util.regex.Pattern', analysis, state)) [pattern, subject] = args
    else if (!stringReceiver(subject, state, analysis)) return state
    const strict = strictCommandRegex(atom(value(pattern, copy(state), analysis)))
    if (strict)
      refine(
        subject,
        { safe: true, noOption: strict.noOption || value(subject, copy(state), analysis).noOption },
        state
      )
  } else if (method === 'contains' && truth) {
    const collection = value(callee.object, copy(state), analysis)
    if (collection.items?.length && collection.items.every((item) => item.values?.length)) {
      refine(args[0], { values: collection.items.flatMap((item) => item.values!) }, state)
    }
  } else if (method === 'equals' && truth && stringReceiver(callee.object, state, analysis)) {
    const receiver = value(callee.object, copy(state), analysis)
    const argument = value(args[0], copy(state), analysis)
    if (receiver.values?.length === 1) refine(args[0], receiver, state)
    else if (argument.values?.length === 1) refine(callee.object, argument, state)
  } else if (
    method === 'startsWith' &&
    !truth &&
    stringReceiver(callee.object, state, analysis) &&
    atom(value(args[0], copy(state), analysis)) === '-'
  ) {
    refine(callee.object, { noOption: true }, state)
  }
  return state
}

function stringReceiver(node: CommandNode | undefined, state: State, analysis: Analysis): boolean {
  if (node?.type === 'Literal') return typeof node.value === 'string'
  return (
    node?.type === 'Identifier' && trustedType(state.types.get(node.name) ?? '', 'java.lang.String', analysis, state)
  )
}

function run(node: CommandNode | undefined, state: State, analysis: Analysis): Flow {
  if (!node) return { state }
  switch (node.type) {
    case 'ScopedStatement':
    case 'Sequence': {
      const previousNames = new Set(state.values.keys())
      let flow: Flow = { state }
      for (const statement of node.body ?? node.expressions ?? []) {
        flow = run(statement, flow.state, analysis)
        if (flow.control) break
      }
      if (node.type === 'ScopedStatement')
        for (const name of flow.state.values.keys()) {
          if (!previousNames.has(name)) {
            flow.state.values.delete(name)
            flow.state.types.delete(name)
          }
        }
      return flow
    }
    case 'VariableDeclaration': {
      const proof = value(node.init, state, analysis)
      state.values.set(node.id?.name, proof)
      state.types.set(node.id?.name, typeName(node.varType))
      return { state }
    }
    case 'IfStatement': {
      value(node.test, state, analysis)
      const yes = run(node.consequent, assume(node.test, true, copy(state), analysis), analysis)
      const no = run(node.alternative ?? node.alternate, assume(node.test, false, copy(state), analysis), analysis)
      const survivors = [yes, no].filter((flow) => !flow.control)
      return survivors.length
        ? { state: joinStates(survivors.map((flow) => flow.state)) }
        : { state, control: yes.control === no.control ? yes.control : 'exit' }
    }
    case 'SwitchStatement': {
      value(node.discriminant, state, analysis)
      const cases: CommandNode[] = node.cases ?? []
      if (cases.length > 128) return { state: emptyState() }
      const survivors: State[] = []
      if (!cases.some((item) => !item.test || item.test.type === 'Noop')) survivors.push(copy(state))
      for (let i = 0; i < cases.length; i++) {
        let flow: Flow = { state: copy(state) }
        if (cases[i].test?.type === 'Literal') refine(node.discriminant, literal(cases[i].test.value), flow.state)
        for (const clause of cases.slice(i)) {
          flow = run(clause.body, flow.state, analysis)
          if (flow.control) break
        }
        if (flow.control !== 'exit' && flow.control !== 'continue') survivors.push(flow.state)
      }
      return survivors.length ? { state: joinStates(survivors) } : { state, control: 'exit' }
    }
    case 'ReturnStatement':
    case 'ThrowStatement':
      value(node.argument, state, analysis)
      return { state, control: 'exit' }
    case 'BreakStatement':
      return { state, control: 'break' }
    case 'ContinueStatement':
      return { state, control: 'continue' }
    case 'ExpressionStatement':
      return run(node.expression, state, analysis)
    case 'FunctionDefinition':
    case 'ClassDefinition':
      return { state }
    case 'TryStatement': {
      // A caught rejection must not validate a value on the path after the try.
      run(node.body ?? node.block, copy(state), analysis)
      for (const handler of node.handlers ?? []) run(handler.body, copy(state), analysis)
      const uncertain = forgetWrites(node, state)
      return run(node.finalizer, uncertain, analysis)
    }
    case 'ForStatement':
    case 'WhileStatement':
    case 'RangeStatement': {
      // Include loop-carried mutations and the zero-iteration path.
      const uncertain = forgetWrites(node, state)
      value(node.test, uncertain, analysis)
      run(node.body, assume(node.test, true, copy(uncertain), analysis), analysis)
      return { state: uncertain }
    }
    default:
      value(node, state, analysis)
      return { state }
  }
}

function forgetWrites(node: CommandNode, state: State): State {
  const result = copy(state)
  walk(node, (child) => {
    if (child.type === 'AssignmentExpression') {
      if (child.left?.type === 'Identifier') result.values.set(child.left.name, {})
      else if (child.left?.type === 'MemberAccess') invalidate(valueWithoutEffects(child.left.object, result), result)
    }
    if (
      child.type === 'UnaryExpression' &&
      ['++', '--'].includes(child.operator) &&
      child.argument?.type === 'Identifier'
    )
      result.values.set(child.argument.name, {})
    if (child.type === 'CallExpression') {
      invalidate(valueWithoutEffects(child.callee?.object, result), result)
      for (const arg of child.arguments ?? []) invalidate(valueWithoutEffects(arg, result), result)
    }
  })
  return result
}

function valueWithoutEffects(node: CommandNode | undefined, state: State): Proof {
  return node?.type === 'Identifier' ? (state.values.get(node.name) ?? {}) : {}
}

function context(node: CommandNode, fallbackFunction?: CommandNode): { analysis: Analysis; state: State } {
  let root = node
  let fn: CommandNode | undefined
  const visited = new Set<CommandNode>()
  while (root.parent && !visited.has(root)) {
    visited.add(root)
    root = root.parent
    if (!fn && root.type === 'FunctionDefinition') fn = root
  }
  fn ??= fallbackFunction
  if (fn && cache.has(fn)) {
    const analysis = cache.get(fn)!
    return { analysis, state: copy(analysis.states.get(node) ?? emptyState()) }
  }
  const analysis: Analysis = {
    root,
    imports: new Map(),
    wildcards: new Set(),
    classes: new Map(),
    enums: new Map(),
    states: new WeakMap(),
  }
  walk(root, (child) => {
    if (child.type === 'ImportExpression') {
      const imported = commandName(child.imported)
      if (imported) analysis.imports.set(commandName(child.local) || imported, `${child.from?.value}.${imported}`)
      else analysis.wildcards.add(child.from?.value)
    }
    if (child.type === 'ClassDefinition') {
      analysis.classes.set(commandName(child.id), child)
      const constants = (child.body ?? []).filter((item: CommandNode) => item._meta?.isEnumImpl)
      if (
        constants.length &&
        constants.length === child.body.length &&
        constants.every((item: CommandNode) => !item.callee?.body?.length)
      ) {
        analysis.enums.set(
          commandName(child.id),
          constants.map((item: CommandNode) => commandName(item.callee.id))
        )
      }
    }
  })
  const initial = emptyState()
  if (fn) {
    const owner = fn.parent
    if (owner?.type === 'ClassDefinition')
      for (const field of owner.body ?? []) {
        if (field.type !== 'VariableDeclaration' || !field._meta?.isFinal) continue
        const proof = value(field.init, initial, analysis)
        if (proof.immutable || proof.values) initial.values.set(field.id?.name, proof)
        initial.types.set(field.id?.name, typeName(field.varType))
      }
    for (const parameter of fn.parameters ?? []) {
      initial.values.set(parameter.id?.name, {})
      initial.types.set(parameter.id?.name, typeName(parameter.varType))
    }
    run(fn.body, initial, analysis)
    cache.set(fn, analysis)
  }
  return { analysis, state: copy(analysis.states.get(node) ?? emptyState()) }
}

function receiverType(node: CommandNode | undefined, state: State, analysis: Analysis): string {
  if (!node) return ''
  if (node.type === 'Identifier') return state.types.get(node.name) ?? commandName(node)
  if (node.type === 'NewExpression') return commandName(node.callee)
  if (node.type === 'CallExpression') {
    if (node.callee?.property?.name === 'getRuntime') return commandName(node.callee.object)
    if (node.callee?.property?.name === 'command') return receiverType(node.callee.object, state, analysis)
    if (node.callee?.property?.name === 'parse') return commandName(node.callee.object)
  }
  return commandName(node)
}

/** Require Java type evidence; an unrelated object's exec/command/parse is not a sink. */
export function classifyJavaCommandSink(
  node: CommandNode,
  evidence: string[] = [],
  fallbackFunction?: CommandNode
): JavaCommandSink | undefined {
  const { analysis, state } = context(node, fallbackFunction)
  const method = node.callee?.property?.name
  const owner =
    node.type === 'NewExpression' ? commandName(node.callee) : receiverType(node.callee?.object, state, analysis)
  const known = (expected: string) =>
    trustedType(owner, expected, analysis, state) ||
    evidence.some((item) => item === expected || item.startsWith(`${expected}.`) || item.startsWith(`${expected}<`))
  if (node.type === 'NewExpression' && known('java.lang.ProcessBuilder')) return 'builder-init'
  if (method === 'exec' && known('java.lang.Runtime')) return 'runtime'
  if (method === 'command' && node.arguments?.length && known('java.lang.ProcessBuilder')) return 'builder-command'
  if (method === 'parse' && known('org.apache.commons.exec.CommandLine')) return 'commons-parse'
  if (
    method === 'addArgument' &&
    known('org.apache.commons.exec.CommandLine') &&
    atom(value(node.arguments?.[1], state, analysis)) !== true
  )
    return 'commons-argument'
  return undefined
}

export function isShellExecutable(executable: string): boolean {
  const basename = executable.replace(/\\/g, '/').split('/').pop()?.toLowerCase()
  return [
    'sh',
    'bash',
    'dash',
    'zsh',
    'ksh',
    'ash',
    'cmd',
    'cmd.exe',
    'powershell',
    'powershell.exe',
    'pwsh',
    'pwsh.exe',
  ].includes(basename ?? '')
}

export function hasJavaCommandConstructor(fn: CommandNode | undefined): boolean {
  if (!fn) return false
  let found = false
  const visited = new Set<CommandNode>()
  const scan = (node: CommandNode): void => {
    if (found || visited.has(node)) return
    visited.add(node)
    if (node.type === 'NewExpression' && classifyJavaCommandSink(node, [], fn) === 'builder-init') {
      found = true
      return
    }
    for (const child of children(node)) scan(child)
  }
  scan(fn)
  return found
}

/** A safe vector needs a finite non-shell executable and a proof for each dynamic operand. */
export function isGuardedJavaCommand(
  node: CommandNode,
  sink: JavaCommandSink,
  fallbackFunction?: CommandNode
): boolean {
  if (sink === 'commons-parse' || sink === 'commons-argument') return false
  const { analysis, state } = context(node, fallbackFunction)
  const args: Proof[] = (node.arguments ?? []).map((arg: CommandNode) => value(arg, state, analysis))
  let argv: Proof[] | undefined
  if (sink === 'runtime')
    argv = args[0]?.items // Scalar Runtime.exec is never suppressed.
  else argv = args.length === 1 && args[0].items ? args[0].items : args
  const executable = argv?.[0]?.values
  if (
    !argv?.length ||
    !executable?.length ||
    executable.some((item) => typeof item !== 'string' || !item || isShellExecutable(item))
  )
    return false
  let endOfOptions = false
  for (const arg of argv.slice(1)) {
    if (arg.values?.length) {
      if (arg.values.every((item) => item === '--')) endOfOptions = true
      continue // A finite static allowlist explicitly authorizes its options.
    }
    if (!arg.safe || (!endOfOptions && !arg.noOption)) return false
  }
  return true
}
