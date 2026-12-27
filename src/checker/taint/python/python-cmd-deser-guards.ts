/** Local, fail-closed proofs over Python UAST; no parser or source-text matching. */
export interface PythonGuardNode {
  type: string
  name?: string
  value?: unknown
  operator?: string
  computed?: boolean
  parent?: PythonGuardNode
  id?: PythonGuardNode
  init?: PythonGuardNode
  left?: PythonGuardNode
  right?: PythonGuardNode
  object?: PythonGuardNode
  property?: PythonGuardNode
  callee?: PythonGuardNode
  argument?: PythonGuardNode
  expression?: PythonGuardNode
  arguments?: PythonGuardNode[]
  elements?: PythonGuardNode[]
  properties?: PythonGuardNode[]
  parameters?: PythonGuardNode[]
  body?: PythonGuardNode | PythonGuardNode[]
  test?: PythonGuardNode
  condition?: PythonGuardNode
  consequent?: PythonGuardNode
  alternative?: PythonGuardNode
  trueBody?: PythonGuardNode
  falseBody?: PythonGuardNode
  [key: string]: unknown
}

const COMMAND_SINKS = [
  'os.system',
  'os.popen',
  'subprocess.run',
  'subprocess.Popen',
  'subprocess.call',
  'subprocess.check_call',
  'subprocess.check_output',
  'subprocess.getoutput',
  'subprocess.getstatusoutput',
] as const
const DESERIALIZATION_SINKS = ['pickle.loads', 'pickle.load', 'yaml.load', 'yaml.unsafe_load', 'marshal.loads'] as const
export const PYTHON_CMD_DESER_SINKS = [
  ...COMMAND_SINKS.map((fsig) => ({ fsig, args: ['0'], attribute: 'CWE-78' })),
  ...DESERIALIZATION_SINKS.map((fsig) => ({ fsig, args: ['0'], attribute: 'CWE-502' })),
  ...['eval', 'exec'].map((fsig) => ({ fsig, args: ['0'], attribute: 'CWE-94' })),
]

/** Resolved import qids can include a file/module prefix; bare method names cannot. */
export function pythonCmdDeserSink(name: string) {
  const normalized = name
    .replace(/<[^>]*>/g, '')
    .replace(/\([^)]*\)/g, '')
    .replace(/^\.+/, '')
  return PYTHON_CMD_DESER_SINKS.find(({ fsig }) => normalized === fsig || normalized.endsWith(`.${fsig}`))
}

export function pythonDottedName(node?: PythonGuardNode): string {
  if (node?.type === 'Identifier') return node.name || ''
  if (node?.type === 'MemberAccess' && !node.computed) {
    const object = pythonDottedName(node.object)
    const property = pythonDottedName(node.property)
    return object && property ? `${object}.${property}` : ''
  }
  return ''
}

export function pythonCallArgument(node: PythonGuardNode, names: string[], position = 0): PythonGuardNode | undefined {
  const args = node.arguments || []
  const named = args.filter((arg) => arg.type === 'VariableDeclaration' && names.includes(arg.id?.name || ''))
  if (named.length) return named.length === 1 ? named[0].init : undefined
  return args.filter((arg) => arg.type !== 'VariableDeclaration')[position]
}

type Proof =
  | { kind: 'constant'; value: unknown }
  | { kind: 'word'; noDash: boolean; shellWord: boolean; quoted: boolean }
  | { kind: 'list'; items: Proof[] }
  | { kind: 'command'; parts: Proof[] }
  | { kind: 'import'; name: string }
  | { kind: 'unknown' }
type Environment = Map<string, Proof>
type Step = { statement: PythonGuardNode } | { condition: PythonGuardNode; truth: boolean } | { barrier: true }
const UNKNOWN: Proof = { kind: 'unknown' }
const SAFE_CHARACTERS = /^[A-Za-z0-9_./-]+$/
const INTERPRETERS = new Set([
  'sh',
  'bash',
  'dash',
  'zsh',
  'ksh',
  'fish',
  'csh',
  'tcsh',
  'cmd',
  'cmd.exe',
  'powershell',
  'powershell.exe',
  'pwsh',
  'pwsh.exe',
  'python',
  'python2',
  'python3',
  'perl',
  'ruby',
  'node',
  'env',
  'busybox',
  'xargs',
])

function fixedExecutable(value: unknown): value is string {
  if (typeof value !== 'string' || !SAFE_CHARACTERS.test(value) || value.startsWith('-')) return false
  const basename = value
    .split('/')
    .pop()!
    .toLowerCase()
    .replace(/\.exe$/, '')
  return !INTERPRETERS.has(basename) && !/^python\d+(?:\.\d+)*$/.test(basename) && !/\.(bat|cmd)$/.test(basename)
}

function sequence(node?: PythonGuardNode): PythonGuardNode[] | undefined {
  if (!node) return undefined
  if (node.type === 'TupleExpression' || node.type === 'ArrayExpression') return node.elements
  if (node.type !== 'ObjectExpression' || !node.properties) return undefined
  if (
    !node.properties.every(
      (property, i) =>
        property.type === 'ObjectProperty' &&
        (property.key as PythonGuardNode | undefined)?.value === i &&
        property.value &&
        typeof property.value === 'object'
    )
  )
    return undefined
  return node.properties.map((property) => property.value as PythonGuardNode)
}

function children(node: PythonGuardNode): PythonGuardNode[] {
  const result: PythonGuardNode[] = []
  for (const [key, value] of Object.entries(node)) {
    if (['parent', 'loc', '_meta'].includes(key)) continue
    const values = Array.isArray(value) ? value : [value]
    for (const child of values)
      if (child && typeof child === 'object' && typeof child.type === 'string') result.push(child)
  }
  return result
}

/** Walk only the lexical path to the call, recording preceding siblings and branch conditions. */
function contextSteps(call: PythonGuardNode): Step[] {
  const frames: Step[][] = []
  let child = call
  const visited = new Set<PythonGuardNode>()
  while (child.parent && !visited.has(child)) {
    visited.add(child)
    const parent = child.parent
    if (parent.type === 'FunctionDefinition' || parent.type === 'LambdaExpression') {
      frames.push((parent.parameters || []).map((statement) => ({ statement })))
      break
    }
    if (parent.type === 'ClassDefinition') break
    const steps: Step[] = []
    if (['ForStatement', 'WhileStatement', 'RangeStatement', 'TryStatement', 'CatchClause'].includes(parent.type)) {
      steps.push({ barrier: true })
    }
    for (const [key, value] of Object.entries(parent)) {
      if (key === 'parent' || !Array.isArray(value)) continue
      const index = value.indexOf(child)
      if (index >= 0 && key === 'body') steps.push(...value.slice(0, index).map((statement) => ({ statement })))
    }
    if (parent.type === 'IfStatement') {
      const condition = parent.test || parent.condition
      if (
        condition &&
        (child === (parent.consequent || parent.trueBody) || child === (parent.alternative || parent.falseBody))
      ) {
        steps.push({ condition, truth: child === (parent.consequent || parent.trueBody) })
      }
    }
    frames.push(steps)
    child = parent
    if (parent.type === 'CompileUnit') break
  }
  return frames.reverse().flat()
}

function trustedCall(node: PythonGuardNode, expected: string, env: Environment): boolean {
  const name = pythonDottedName(node.callee)
  if (name !== expected) return false
  const root = name.split('.')[0]
  const binding = env.get(root)
  return !binding || (binding.kind === 'import' && binding.name === root)
}

/** Recognize a deliberately small ASCII fullmatch grammar, avoiding Python/JS regex differences. */
function regexProof(pattern: unknown): Proof {
  if (typeof pattern !== 'string') return UNKNOWN
  const match =
    /^(?:\^)?\[((?:0-9|a-z|A-Z|_|\.|\/|\\-|-(?=\]))+)\](?:\+|\{[1-9][0-9]*(?:,[1-9][0-9]*)?\})(?:\$|\\Z)?$/.exec(
      pattern
    )
  if (!match) return UNKNOWN
  const remaining = match[1].replace(/0-9|a-z|A-Z/g, '')
  return { kind: 'word', noDash: !remaining.includes('-'), shellWord: true, quoted: false }
}

function applyCondition(node: PythonGuardNode, truth: boolean, env: Environment): void {
  if (node.type === 'UnaryExpression' && ['!', 'not'].includes(node.operator || '') && node.argument) {
    applyCondition(node.argument, !truth, env)
    return
  }
  if (node.type === 'BinaryExpression' && node.left?.type === 'Identifier') {
    const membership = ['in', '!in', 'not in'].includes(node.operator || '')
    const accepted = node.operator === 'in' ? truth : !truth
    const values = sequence(node.right)
    if (
      membership &&
      accepted &&
      values?.length &&
      values.every((item) => item.type === 'Literal' && typeof item.value === 'string' && item.value.length > 0)
    ) {
      env.set(node.left.name!, {
        kind: 'word',
        noDash: values.every((item) => !(item.value as string).startsWith('-')),
        shellWord: values.every((item) => SAFE_CHARACTERS.test(item.value as string)),
        quoted: false,
      })
    }
  }
  if (
    truth &&
    node.type === 'CallExpression' &&
    trustedCall(node, 're.fullmatch', env) &&
    node.arguments?.length === 2
  ) {
    const [pattern, subject] = node.arguments
    if (subject.type === 'Identifier' && pattern.type === 'Literal') {
      const proof = regexProof(pattern.value)
      if (proof.kind !== 'unknown') env.set(subject.name!, proof)
    }
  }
}

function block(node?: PythonGuardNode): PythonGuardNode[] {
  if (!node) return []
  return Array.isArray(node.body) ? node.body : [node]
}

function rejects(node?: PythonGuardNode): boolean {
  const statements = block(node)
  // A throw can be caught by an enclosing try. Only use it when no handler is in scope.
  const last = statements[statements.length - 1]
  if (!last || !['ReturnStatement', 'ThrowStatement'].includes(last.type)) return false
  if (last.type === 'ReturnStatement') return !last.isYield
  let parent = node?.parent
  while (parent && parent.type !== 'FunctionDefinition' && parent.type !== 'CompileUnit') {
    if (parent.type === 'TryStatement') return false
    parent = parent.parent
  }
  return true
}

function targetName(node?: PythonGuardNode): string {
  if (node?.type === 'Identifier') return node.name || ''
  if (node?.type === 'MemberAccess') return targetName(node.object)
  return ''
}

function invalidateTarget(node: PythonGuardNode, env: Environment): void {
  const name = targetName(node)
  if (name) {
    const proof = env.get(name)
    if (node.type === 'MemberAccess' && proof?.kind === 'list') {
      for (const [alias, value] of env) if (value === proof) env.set(alias, UNKNOWN)
    }
    env.set(name, UNKNOWN)
  } else for (const child of children(node)) invalidateTarget(child, env)
}

function invalidate(node: PythonGuardNode, env: Environment, visited = new Set<PythonGuardNode>()): void {
  if (visited.has(node)) return
  visited.add(node)
  if (['FunctionDefinition', 'ClassDefinition', 'LambdaExpression'].includes(node.type)) {
    if (node.id?.name) env.set(node.id.name, UNKNOWN)
    return
  }
  if (node.type === 'AssignmentExpression' || node.type === 'VariableDeclaration') {
    const target = node.left || node.id
    if (target) invalidateTarget(target, env)
  }
  if (node.type === 'CallExpression') {
    // Unknown calls can modify captured variables; known proof helpers are pure.
    if (!['int', 'str', 'shlex.quote', 're.fullmatch'].some((name) => trustedCall(node, name, env))) {
      for (const name of env.keys()) env.set(name, UNKNOWN)
    }
    // Lists may change through aliases or calls receiving the list.
    for (const [name, proof] of env) if (proof.kind === 'list') env.set(name, UNKNOWN)
  }
  for (const child of children(node)) invalidate(child, env, visited)
}

function environment(call: PythonGuardNode): Environment {
  const env: Environment = new Map()
  for (const step of contextSteps(call)) {
    if ('barrier' in step) {
      for (const name of env.keys()) env.set(name, UNKNOWN)
      continue
    }
    if ('condition' in step) {
      invalidate(step.condition, env)
      applyCondition(step.condition, step.truth, env)
      continue
    }
    const node = step.statement.type === 'ExpressionStatement' ? step.statement.expression! : step.statement
    if (!node) continue
    if (node.type === 'AssignmentExpression' || node.type === 'VariableDeclaration') {
      const target = node.left || node.id
      const value = node.right || node.init
      const proof = (!node.operator || node.operator === '=') && value ? evaluate(value, env) : UNKNOWN
      invalidate(node, env)
      if (target?.type === 'Identifier') env.set(target.name!, proof)
    } else if (
      node.type === 'IfStatement' &&
      !(node.alternative || node.falseBody) &&
      rejects(node.consequent || node.trueBody)
    ) {
      const test = node.test || node.condition
      if (test) {
        invalidate(test, env)
        applyCondition(test, false, env)
      }
    } else {
      invalidate(node, env)
    }
  }
  return env
}

function formattedParts(
  template: unknown,
  values: PythonGuardNode[],
  marker: string,
  env: Environment,
  depth: number
): Proof {
  if (typeof template !== 'string') return UNKNOWN
  const literals = template.split(marker)
  if (literals.length !== values.length + 1) return UNKNOWN
  // No conversions, attribute lookups, numbered fields, or alternative %-directives.
  if (literals.some((literal) => (marker === '{}' ? /[{}]/.test(literal) : /%/.test(literal)))) return UNKNOWN
  const parts: Proof[] = []
  literals.forEach((literal, index) => {
    parts.push({ kind: 'constant', value: literal })
    if (index < values.length) parts.push(evaluate(values[index], env, depth + 1))
  })
  return { kind: 'command', parts }
}

function evaluate(node: PythonGuardNode, env: Environment, depth = 0): Proof {
  if (depth > 32) return UNKNOWN
  if (node.type === 'Literal') return { kind: 'constant', value: node.value }
  if (node.type === 'Identifier') return env.get(node.name || '') || UNKNOWN
  if (node.type === 'ImportExpression') {
    const imported = node.imported as PythonGuardNode | undefined
    return imported?.type === 'Literal' && !node.from ? { kind: 'import', name: String(imported.value) } : UNKNOWN
  }
  const elements = sequence(node)
  if (elements) return { kind: 'list', items: elements.map((item) => evaluate(item, env, depth + 1)) }
  if (node.type === 'BinaryExpression' && node.operator === '+' && node.left && node.right) {
    const parts = [evaluate(node.left, env, depth + 1), evaluate(node.right, env, depth + 1)]
    return { kind: 'command', parts: parts.flatMap((part) => (part.kind === 'command' ? part.parts : [part])) }
  }
  if (node.type === 'BinaryExpression' && node.operator === '%' && node.left?.type === 'Literal' && node.right) {
    return formattedParts(node.left.value, sequence(node.right) || [node.right], '%s', env, depth)
  }
  if (node.type !== 'CallExpression') return UNKNOWN
  if (trustedCall(node, 'shlex.quote', env) && node.arguments?.length === 1) {
    return { kind: 'word', noDash: false, shellWord: true, quoted: true }
  }
  if (trustedCall(node, 'int', env) && node.arguments?.length === 1) {
    return { kind: 'word', noDash: false, shellWord: true, quoted: false }
  }
  if (trustedCall(node, 'str', env) && node.arguments?.length === 1) {
    const proof = evaluate(node.arguments[0], env, depth + 1)
    return proof.kind === 'word' && !proof.quoted ? proof : UNKNOWN
  }
  if (
    node.callee?.type === 'MemberAccess' &&
    node.callee.property?.name === 'format' &&
    node.callee.object?.type === 'Literal'
  ) {
    return formattedParts(node.callee.object.value, node.arguments || [], '{}', env, depth)
  }
  return UNKNOWN
}

function shellCommand(proof: Proof, allowUnquoted: boolean): boolean {
  if (proof.kind === 'constant') return true
  if (proof.kind !== 'command' || !proof.parts.length) return false
  const parts = proof.parts.filter((part) => !(part.kind === 'constant' && part.value === ''))
  const first = parts[0]
  if (first?.kind !== 'constant' || typeof first.value !== 'string' || !first.value.endsWith(' ')) return false
  if (!fixedExecutable(first.value.split(' ')[0])) return false
  return parts.every((part, index) => {
    if (part.kind === 'constant') return typeof part.value === 'string' && /^[A-Za-z0-9_./ -]*$/.test(part.value)
    if (part.kind !== 'word' || !part.shellWord || (!part.quoted && !allowUnquoted)) return false
    const before = parts[index - 1]
    const after = parts[index + 1]
    return (
      before?.kind === 'constant' &&
      typeof before.value === 'string' &&
      before.value.endsWith(' ') &&
      (!after || (after.kind === 'constant' && typeof after.value === 'string' && after.value.startsWith(' ')))
    )
  })
}

/** Return true only for a whole-call proof. Taint detection remains the engine's responsibility. */
export function isProvenSafePythonCmdDeserCall(call: PythonGuardNode, sink: string): boolean {
  if ((call.arguments || []).some((arg) => ['SpreadElement', 'DereferenceExpression'].includes(arg.type))) return false
  const env = environment(call)
  if (sink === 'yaml.load') {
    const loader = pythonCallArgument(call, ['Loader'], 1)
    const root = env.get('yaml')
    return (
      !!loader &&
      (!root || (root.kind === 'import' && root.name === 'yaml')) &&
      ['yaml.SafeLoader', 'yaml.CSafeLoader'].includes(pythonDottedName(loader))
    )
  }
  if (!COMMAND_SINKS.some((name) => name === sink)) return false
  const command = pythonCallArgument(call, ['args', 'command', 'cmd'])
  if (!command) return false
  const proof = evaluate(command, env)
  const implicitShell = ['os.system', 'os.popen', 'subprocess.getoutput', 'subprocess.getstatusoutput'].includes(sink)
  if (implicitShell) return shellCommand(proof, false)
  // Extra positional arguments can change Popen's shell/executable parameters.
  const namedCommand = (call.arguments || []).some(
    (arg) => arg.type === 'VariableDeclaration' && arg.id?.name === 'args'
  )
  if ((call.arguments || []).filter((arg) => arg.type !== 'VariableDeclaration').length !== (namedCommand ? 0 : 1))
    return false
  if (
    ['shell', 'executable'].some(
      (name) =>
        (call.arguments || []).filter((arg) => arg.type === 'VariableDeclaration' && arg.id?.name === name).length > 1
    )
  )
    return false
  const override = pythonCallArgument(call, ['executable'], 2)
  if (override && (proof.kind !== 'list' || proof.items[0]?.kind !== 'constant')) return false
  const shell = pythonCallArgument(call, ['shell'], 8)
  if (shell) {
    const shellProof = evaluate(shell, env)
    if (shellProof.kind !== 'constant' || typeof shellProof.value !== 'boolean') return false
    if (shellProof.value) return !override && shellCommand(proof, true)
  }
  if (proof.kind === 'constant') return true
  if (proof.kind !== 'list' || !proof.items.length) return false
  const executable = proof.items[0]
  if (executable.kind !== 'constant' || !fixedExecutable(executable.value)) return false
  if (override) {
    const replacement = evaluate(override, env)
    if (replacement.kind !== 'constant' || replacement.value !== executable.value) return false
  }
  let boundary = false
  return proof.items.slice(1).every((item) => {
    if (item.kind === 'constant') {
      if (item.value === '--') boundary = true
      return true
    }
    return item.kind === 'word' && !item.quoted && item.shellWord && (boundary || item.noDash)
  })
}
