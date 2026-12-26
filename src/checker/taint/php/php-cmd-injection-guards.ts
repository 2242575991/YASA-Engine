/** Local, conservative proofs over PHP UAST; no sanitizer tags or shared AST mutations. */
export interface PhpCommandNode {
  type: string
  // PHP UAST has language-specific metadata as well as the common node fields.
  [key: string]: any
}

export const PHP_COMMAND_SINKS = [
  'exec',
  'shell_exec',
  'system',
  'passthru',
  'popen',
  'proc_open',
  'pcntl_exec',
  'Symfony\\Component\\Process\\Process::fromShellCommandline',
  'Symfony\\Component\\Process\\Process',
] as const

type Part = { kind: 'literal'; text: string } | { kind: 'escaped' | 'token' | 'line-token' | 'unknown' }
interface Value {
  parts: Part[]
  argv?: Value[]
  origins?: PhpCommandNode[]
}
interface Flow {
  values: Map<string, Value>
  references: Set<string>
  reachable: boolean
}

const UNKNOWN: Value = { parts: [{ kind: 'unknown' }] }
const TOKEN: Value = { parts: [{ kind: 'token' }] }
const ESCAPED: Value = { parts: [{ kind: 'escaped' }] }
const PROCESS = 'Symfony\\Component\\Process\\Process'
const UNSAFE_TOKEN_TEXT = /[^a-zA-Z0-9._-]/
const SHELLS =
  /^(?:a?sh|bash|dash|zsh|ksh|fish|csh|tcsh|cmd|command|powershell|pwsh|busybox|env|xargs|sudo|doas|exec|python(?:\d+(?:\.\d+)*)?|perl|ruby|php|node|deno|lua)(?:\.exe|\.com|\.bat|\.cmd)?$/i
const PURE_CALLS = new Set([
  'escapeshellarg',
  'escapeshellcmd',
  'intval',
  'in_array',
  'ctype_digit',
  'preg_match',
  'addslashes',
  'str_replace',
  'int',
  'integer',
  ...PHP_COMMAND_SINKS,
])

function children(node: PhpCommandNode): PhpCommandNode[] {
  const result: PhpCommandNode[] = []
  for (const key of Object.keys(node)) {
    if (key === 'parent' || key === '_meta' || key === 'loc') continue
    const value = node[key]
    if (Array.isArray(value)) result.push(...value.filter((item) => item?.type))
    else if (value?.type) result.push(value)
  }
  return result
}

function globalName(node?: PhpCommandNode): string {
  if (node?.type !== 'Identifier') return ''
  const name = String(node.name || '').replace(/^\\/, '')
  return name.includes('\\') ? '' : name.toLowerCase()
}

function compilationUnit(node: PhpCommandNode): PhpCommandNode {
  const seen = new Set<PhpCommandNode>()
  while (node.parent && !seen.has(node.parent)) {
    seen.add(node)
    node = node.parent
  }
  return node
}

function isProcessClass(node: PhpCommandNode, call: PhpCommandNode): boolean {
  if (node?.type !== 'Identifier') return false
  const name = String(node.name || '').replace(/^\\/, '')
  if (name.toLowerCase() === PROCESS.toLowerCase()) return true
  // Resolve explicit imports, including aliases, without matching unrelated Process classes.
  return children(compilationUnit(call)).some((statement) => {
    const imp = statement.type === 'ExpressionStatement' ? statement.expression : statement
    if (imp?.type !== 'ImportExpression' || String(imp.from?.value).toLowerCase() !== PROCESS.toLowerCase()) {
      return false
    }
    return name.toLowerCase() === String(imp.local?.name || 'Process').toLowerCase()
  })
}

/** Canonical sink identity, independent of incomplete external-library type resolution. */
export function getPhpCommandSink(node: PhpCommandNode): string | undefined {
  const callee = node.callee
  if (node.type === 'NewExpression') return isProcessClass(callee, node) ? PROCESS : undefined
  if (node.type !== 'CallExpression') return undefined
  const name = globalName(callee)
  if (PHP_COMMAND_SINKS.slice(0, 7).some((sink) => sink === name)) return name
  if (
    callee?.type === 'MemberAccess' &&
    !callee.computed &&
    globalName(callee.property) === 'fromshellcommandline' &&
    isProcessClass(callee.object, node)
  ) {
    return `${PROCESS}::fromShellCommandline`
  }
  return undefined
}

function clone(flow: Flow): Flow {
  return { values: new Map(flow.values), references: new Set(flow.references), reachable: flow.reachable }
}

function literal(value: unknown): Value {
  return { parts: [{ kind: 'literal', text: String(value ?? '') }] }
}

function shape(value: Value): unknown {
  return { parts: value.parts, argv: value.argv?.map(shape) }
}

function origins(...values: (Value | undefined)[]): PhpCommandNode[] {
  return [...new Set(values.flatMap((value) => value?.origins || []))]
}

function join(a: Flow, b: Flow): Flow {
  if (!a.reachable) return b
  if (!b.reachable) return a
  return {
    values: new Map(
      [...new Set([...a.values.keys(), ...b.values.keys()])].map((key) => {
        const left = a.values.get(key) || UNKNOWN
        const right = b.values.get(key) || UNKNOWN
        const proof = JSON.stringify(shape(left)) === JSON.stringify(shape(right)) ? left : UNKNOWN
        return [key, { ...proof, origins: origins(left, right) }]
      })
    ),
    references: new Set([...a.references, ...b.references]),
    reachable: true,
  }
}

function concatenate(a: Value, b: Value): Value {
  if (a.argv || b.argv) return UNKNOWN
  const parts: Part[] = []
  for (const part of [...a.parts, ...b.parts]) {
    const previous = parts[parts.length - 1]
    if (part.kind === 'literal' && previous?.kind === 'literal') {
      parts[parts.length - 1] = { kind: 'literal', text: previous.text + part.text }
    } else parts.push(part)
  }
  return { parts, origins: origins(a, b) }
}

function valueOf(node: PhpCommandNode | undefined, flow: Flow): Value {
  if (!node) return UNKNOWN
  if (node.type === 'Literal') return literal(node.value)
  if (node.type === 'Identifier') {
    return flow.references.has(node.name)
      ? { ...UNKNOWN, origins: [node] }
      : flow.values.get(node.name) || { ...UNKNOWN, origins: [node] }
  }
  if (node.type === 'AssignmentExpression' && node.operator === '=' && !node._meta?.byref) {
    return valueOf(node.right, flow)
  }
  if (node.type === 'BinaryExpression' && ['+', '.'].includes(node.operator)) {
    return concatenate(valueOf(node.left, flow), valueOf(node.right, flow))
  }
  if (node.type === 'ObjectExpression' && node._meta?.isArray) {
    const properties: PhpCommandNode[] = node.properties || []
    // Reject associative, sparse, duplicate-key, unpacked and by-reference arrays.
    if (
      properties.some(
        (property, index) =>
          property.type !== 'ObjectProperty' ||
          property.key?.type !== 'Literal' ||
          property.key.value !== index ||
          property.value?.type === 'SpreadElement' ||
          property.value?.type === 'UnaryExpression' ||
          property._meta?.byref ||
          property.value?._meta?.byref
      )
    )
      return UNKNOWN
    const argv = properties.map((property) => valueOf(property.value, flow))
    return { parts: [], argv, origins: origins(...argv) }
  }
  if (node.type === 'CallExpression') {
    const name = globalName(node.callee)
    if (name === 'escapeshellarg' && node.arguments?.length === 1) {
      return { ...ESCAPED, origins: valueOf(node.arguments[0], flow).origins }
    }
    if (name === 'intval' && node.arguments?.length) return TOKEN
    if (node._meta?.isCast && ['int', 'integer'].includes(name)) return TOKEN
  }
  return { ...UNKNOWN, origins: [node] }
}

function rootVariable(node: PhpCommandNode | undefined): string | undefined {
  while (node?.type === 'MemberAccess') node = node.object
  return node?.type === 'Identifier' ? node.name : undefined
}

function invalidate(flow: Flow, node: PhpCommandNode | undefined): void {
  const name = rootVariable(node)
  if (name) flow.values.delete(name)
}

function externalEffects(node: PhpCommandNode, flow: Flow): void {
  if (node._meta?.byref) {
    for (const target of [node, node.left, node.right]) {
      const name = rootVariable(target)
      if (name) {
        flow.references.add(name)
        flow.values.delete(name)
      }
    }
  }
  if (node.type === 'ImportExpression' && ('require' in (node._meta || {}) || 'once' in (node._meta || {}))) {
    flow.values.clear()
  }
  if (!['CallExpression', 'NewExpression'].includes(node.type)) return
  const name = globalName(node.callee)
  if (['eval', 'extract'].includes(name)) {
    flow.values.clear()
    return
  }
  const writes: Record<string, number[]> = {
    exec: [1, 2],
    system: [1],
    passthru: [1],
    proc_open: [2],
    preg_match: [2],
    str_replace: [3],
  }
  for (const position of writes[name] || []) invalidate(flow, node.arguments?.[position])
  if (
    node.type === 'NewExpression' ||
    !PURE_CALLS.has(name) ||
    (['int', 'integer'].includes(name) && !node._meta?.isCast)
  ) {
    for (const arg of node.arguments || []) invalidate(flow, arg)
  }
}

/** Account for writes and possible by-reference mutation by unmodelled calls. */
function effects(node: PhpCommandNode | undefined, flow: Flow): void {
  if (!node || ['FunctionDefinition', 'ClassDefinition'].includes(node.type)) return
  if (node.type === 'AssignmentExpression') {
    effects(node.right, flow)
    externalEffects(node, flow)
    const name = rootVariable(node.left)
    if (node._meta?.byref) {
      for (const variable of [name, rootVariable(node.right)]) {
        if (variable) {
          flow.references.add(variable)
          flow.values.delete(variable)
        }
      }
    } else if (node.left?.type === 'Identifier' && node.operator === '=') {
      flow.values.set(node.left.name, valueOf(node.right, flow))
    } else invalidate(flow, node.left)
    return
  }
  if (
    node.type === 'ConditionalExpression' ||
    (node.type === 'BinaryExpression' && ['&&', '||', '??'].includes(node.operator))
  ) {
    // Conditional evaluation cannot establish a last-writer proof.
    for (const child of children(node)) forgetWrites(child, flow)
    return
  }
  for (const child of children(node)) effects(child, flow)
  externalEffects(node, flow)
  if (node.type === 'UnaryExpression' || node.type === 'UpdateExpression') {
    if (['++', '--', 'unset'].includes(node.operator)) invalidate(flow, node.argument)
  }
}

function forgetWrites(node: PhpCommandNode, flow: Flow): void {
  if (['FunctionDefinition', 'ClassDefinition'].includes(node.type)) return
  externalEffects(node, flow)
  if (node.type === 'AssignmentExpression') invalidate(flow, node.left)
  if (node.type === 'UnaryExpression' || node.type === 'UpdateExpression') invalidate(flow, node.argument)
  for (const child of children(node)) forgetWrites(child, flow)
}

function constantText(value: Value): string | undefined {
  return !value.argv && value.parts.length === 1 && value.parts[0].kind === 'literal' ? value.parts[0].text : undefined
}

function predicateVariable(node: PhpCommandNode, flow: Flow): string | undefined {
  const args: PhpCommandNode[] = node.arguments || []
  const name = globalName(node.callee)
  if (name === 'ctype_digit' && args.length === 1 && args[0].type === 'Identifier') return args[0].name
  if (name === 'in_array' && args.length === 3 && args[0].type === 'Identifier' && args[2].value === true) {
    const values = valueOf(args[1], flow).argv
    if (
      values?.length &&
      values.every((value) => {
        const text = constantText(value)
        return !!text && !UNSAFE_TOKEN_TEXT.test(text)
      })
    )
      return args[0].name
  }
  if (name === 'preg_match' && args.length === 2 && args[1].type === 'Identifier') {
    const pattern = constantText(valueOf(args[0], flow))
    if (pattern && ['/^[a-zA-Z0-9._-]+$/', '/^[a-zA-Z0-9._-]+$/D', '/\\A[a-zA-Z0-9._-]+\\z/'].includes(pattern))
      return args[1].name
  }
  return undefined
}

function assume(test: PhpCommandNode | undefined, truth: boolean, flow: Flow): void {
  if (!test) return
  if (test.type === 'UnaryExpression' && test.operator === '!') {
    assume(test.argument, !truth, flow)
    return
  }
  if (test.type === 'BinaryExpression') {
    if ((test.operator === '&&' && truth) || (test.operator === '||' && !truth)) {
      assume(test.left, truth, flow)
      effects(test.right, flow)
      assume(test.right, truth, flow)
      return
    }
    const equal = ['===', '=='].includes(test.operator)
    const unequal = ['!==', '!='].includes(test.operator)
    if (!equal && !unequal) return
    const call = test.left?.type === 'CallExpression' ? test.left : test.right
    const expected = call === test.left ? test.right : test.left
    if (call?.type !== 'CallExpression' || expected?.type !== 'Literal') return
    const positive = equal === truth
    const preg = globalName(call.callee) === 'preg_match'
    // A preg_match error (false) is NOT evidence for a successful match.
    if (preg) {
      if (expected.value !== 1 || !positive) return
    } else if (expected.value === true || expected.value === false) {
      if (positive !== expected.value) return
    } else return
    assume(call, true, flow)
    return
  }
  if (test.type !== 'CallExpression' || !truth) return
  const name = predicateVariable(test, flow)
  if (name && !flow.references.has(name)) {
    // PCRE's $ can match before a final newline. Such a value is safe only
    // at the end of a command, unlike the D / absolute-end anchored variants.
    const looseEnd =
      globalName(test.callee) === 'preg_match' &&
      constantText(valueOf(test.arguments?.[0], flow)) === '/^[a-zA-Z0-9._-]+$/'
    flow.values.set(name, looseEnd ? { parts: [{ kind: 'line-token' }] } : TOKEN)
  }
}

function statements(node: PhpCommandNode): PhpCommandNode[] | undefined {
  return ['CompileUnit', 'ScopedStatement', 'BlockStatement'].includes(node.type) && Array.isArray(node.body)
    ? node.body
    : undefined
}

function transfer(node: PhpCommandNode | undefined, flow: Flow): Flow {
  if (!node || !flow.reachable) return flow
  const body = statements(node)
  if (body) {
    for (const statement of body) flow = transfer(statement, flow)
    return flow
  }
  if (node.type === 'IfStatement') {
    effects(node.test, flow)
    const yes = clone(flow)
    const no = clone(flow)
    assume(node.test, true, yes)
    assume(node.test, false, no)
    return join(transfer(node.consequent, yes), transfer(node.alternative || node.alternate, no))
  }
  if (['FunctionDefinition', 'ClassDefinition', 'Noop'].includes(node.type)) return flow
  const expression = node.type === 'ExpressionStatement' ? node.expression : node
  if (
    ['ReturnStatement', 'ThrowStatement'].includes(node.type) ||
    ['exit', 'die'].includes(globalName(expression.callee))
  ) {
    flow.reachable = false
    return flow
  }
  if (['ExpressionStatement', 'AssignmentExpression', 'VariableDeclaration', 'CallExpression'].includes(node.type)) {
    effects(expression, flow)
    if (node.type === 'VariableDeclaration' && node.id?.name) flow.values.set(node.id.name, valueOf(node.init, flow))
  } else {
    // Loops, exceptions, goto, globals and other unmodelled control flow fail closed.
    flow.values.clear()
    forgetWrites(node, flow)
  }
  return flow
}

function flowBefore(call: PhpCommandNode): Flow {
  let root = call
  const path = new Set<PhpCommandNode>([call])
  while (root.parent && !path.has(root.parent)) {
    root = root.parent
    path.add(root)
    if (['FunctionDefinition', 'CompileUnit'].includes(root.type)) break
  }
  const visit = (node: PhpCommandNode, flow: Flow): Flow => {
    if (node === call) return flow
    const body = statements(node)
    if (body) {
      for (const statement of body) {
        if (path.has(statement)) return visit(statement, flow)
        flow = transfer(statement, flow)
      }
      return flow
    }
    if (node.type === 'IfStatement') {
      if (path.has(node.consequent)) {
        effects(node.test, flow)
        assume(node.test, true, flow)
      }
      if (path.has(node.alternative || node.alternate)) {
        effects(node.test, flow)
        assume(node.test, false, flow)
      }
    } else if (
      ![
        'FunctionDefinition',
        'ExpressionStatement',
        'ReturnStatement',
        'AssignmentExpression',
        'CallExpression',
        'NewExpression',
        'BinaryExpression',
        'ObjectExpression',
        'ObjectProperty',
      ].includes(node.type)
    ) {
      flow.values.clear()
      forgetWrites(node, flow)
    }
    for (const child of children(node)) {
      if (path.has(child)) return visit(child, flow)
      if (node.type !== 'IfStatement' && node.type !== 'FunctionDefinition') effects(child, flow)
    }
    return flow
  }
  return visit(root, { values: new Map(), references: new Set(), reachable: true })
}

function staticBinary(value: Value): boolean {
  const text = constantText(value)
  if (!text || !/^[a-zA-Z0-9_./\\: -]+$/.test(text) || text.trim() !== text || text.startsWith('-')) return false
  const basename = text.replace(/\\/g, '/').split('/').pop() || ''
  return !!basename && !SHELLS.test(basename)
}

function shellCommand(value: Value): boolean {
  if (value.argv || value.parts.some((part) => part.kind === 'unknown')) return false
  if (value.parts.every((part) => part.kind === 'literal')) return true
  const prefix = value.parts[0]
  if (prefix?.kind !== 'literal' || !/^[a-zA-Z0-9_./\\:-]+(?:[ \t]+[a-zA-Z0-9_./\\:=,-]+)*[ \t]+$/.test(prefix.text))
    return false
  const executable = prefix.text.split(/[ \t]/)[0]
  if (!staticBinary(literal(executable))) return false
  // Static quote/metacharacter contexts could undo an escapeshellarg proof.
  return value.parts.every((part, index) => {
    if (part.kind === 'literal') return !/[^a-zA-Z0-9_./\\:=, \t-]/.test(part.text)
    if (part.kind === 'line-token') {
      return value.parts.slice(index + 1).every((later) => later.kind === 'literal' && !later.text.trim())
    }
    return true
  })
}

/** True only for a proven safe command shape; unknown evidence keeps the finding. */
export function isPhpCommandGuarded(call: PhpCommandNode, sink = getPhpCommandSink(call)): boolean {
  if (!sink) return false
  const flow = flowBefore(call)
  const command = valueOf(call.arguments?.[0], flow)
  if (sink === 'pcntl_exec') {
    return staticBinary(command) && !!valueOf(call.arguments?.[1], flow).argv
  }
  if (sink === 'proc_open' || sink === PROCESS) {
    if (command.argv) return command.argv.length > 0 && staticBinary(command.argv[0])
  }
  return shellCommand(command)
}

/** Lexical dependencies for a source-trace fallback when PHP branch merging loses tags. */
export function getPhpCommandOrigins(call: PhpCommandNode, sink: string): PhpCommandNode[] {
  const flow = flowBefore(call)
  const positions = sink === 'pcntl_exec' ? [0, 1] : [0]
  return origins(...positions.map((index) => valueOf(call.arguments?.[index], flow)))
}
