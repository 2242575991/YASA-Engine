/** Local, conservative proofs used only by the opt-in CWE-78 checker. */
const SourceLine = require('../../../engine/analyzer/common/source-line')

type Ast = {
  type?: string
  name?: string
  value?: unknown
  operator?: string
  computed?: boolean
  parent?: Ast
  id?: Ast
  init?: Ast
  callee?: Ast
  object?: Ast
  property?: Ast
  key?: Ast
  left?: Ast
  right?: Ast
  argument?: Ast
  test?: Ast
  consequent?: Ast
  alternative?: Ast
  expression?: Ast
  body?: Ast | Ast[]
  arguments?: Ast[]
  parameters?: Ast[]
  properties?: Ast[]
  expressions?: Ast[]
  _meta?: { isArray?: boolean; _extra?: { start?: number; end?: number } }
  loc?: { sourcefile?: string; start?: { line: number; column: number }; end?: { line: number; column: number } }
}

const ARGV_APIS = new Set(['spawn', 'spawnSync', 'execFile', 'execFileSync'])
const ALLOWED_BINARIES = new Set(['git', 'convert', 'identify', 'ls', 'pwd', 'date', 'whoami', 'stat', 'wc'])
const SAFE_TOKEN = /^[a-zA-Z0-9._-]+$/
const LOOP_TYPES = new Set(['ForStatement', 'WhileStatement', 'RangeStatement', 'DoWhileStatement'])

function ast(value: unknown): Ast | undefined {
  return value && typeof value === 'object' ? (value as Ast) : undefined
}

function children(node: Ast): Ast[] {
  return Object.entries(node).flatMap(([key, value]) => {
    if (['parent', '_meta', 'loc'].includes(key)) return []
    const values = Array.isArray(value) ? value : [value]
    return values.filter((item): item is Ast =>
      Boolean(item && typeof item === 'object' && typeof item.type === 'string')
    )
  })
}

function* walk(root: Ast | undefined): Generator<Ast> {
  const pending = root ? [root] : []
  const visited = new Set<Ast>()
  while (pending.length) {
    const node = pending.pop()!
    if (visited.has(node)) continue
    visited.add(node)
    yield node
    pending.push(...children(node))
  }
}

function mentions(node: Ast | undefined, name: string): boolean {
  return [...walk(node)].some((item) => item.type === 'Identifier' && item.name === name)
}

export function commandCalleeName(value: unknown): string {
  const node = ast(value)
  if (node?.type === 'Identifier') return node.name ?? ''
  if (node?.type !== 'MemberAccess') return ''
  const property = node.property
  const name = property?.type === 'Identifier' && !node.computed ? property.name : property?.value
  const object = commandCalleeName(node.object)
  return object && typeof name === 'string' ? `${object}.${name}` : ''
}

function isArray(node: Ast | undefined): boolean {
  return (
    node?.type === 'ObjectExpression' &&
    node._meta?.isArray === true &&
    (node.properties ?? []).every(
      (property) =>
        property.type === 'ObjectProperty' &&
        !property.computed &&
        property.key?.type === 'Literal' &&
        typeof property.key.value === 'number'
    )
  )
}

/** Do not infer shell:false from unknown options, spreads, getters or prototypes. */
function shellDisabled(options: Ast | undefined): boolean {
  if (!options) return true
  if (options.type !== 'ObjectExpression' || options._meta?.isArray) return false
  let shellSeen = false
  for (const property of options.properties ?? []) {
    if (property.type !== 'ObjectProperty' || property.computed) return false
    // UAST drops ObjectProperty.computed; inspect the original key spelling.
    const spelling = raw(property).trimStart()
    if (spelling.startsWith('[') || (!spelling && property.computed !== false)) return false
    const key = property.key?.name ?? property.key?.value
    if (typeof key !== 'string' || key === '__proto__' || property.value === undefined) return false
    if (key === 'shell') {
      if (shellSeen) return false
      shellSeen = true
      const value = ast(property.value)
      if (value?.type !== 'Literal' || value.value !== false) return false
    }
  }
  return true
}

export function isShellFreeArgvCall(value: unknown, signature: string, taintedIndexes: readonly number[]): boolean {
  const node = ast(value)
  const method = signature.split('.').pop() ?? ''
  if (signature !== method && signature !== `child_process.${method}`) return false
  if (!ARGV_APIS.has(method) || !taintedIndexes.length || taintedIndexes.some((index) => index !== 1)) return false
  const args = node?.arguments ?? []
  const binary = args[0]
  return (
    binary?.type === 'Literal' &&
    typeof binary.value === 'string' &&
    ALLOWED_BINARIES.has(binary.value) &&
    isArray(args[1]) &&
    shellDisabled(args[2]) &&
    args.every((arg) => arg.type !== 'SpreadElement')
  )
}

function statements(node: Ast): Ast[] {
  return Array.isArray(node.body) ? node.body : (node.expressions ?? [])
}

/** Only preceding siblings on the enclosing path dominate the current call. */
function preceding(node: Ast, crossFunctions = false): Ast[] {
  let result: Ast[] = []
  const visited = new Set<Ast>()
  for (let current = node; current.parent && !visited.has(current); current = current.parent) {
    visited.add(current)
    const parent = current.parent
    if (parent.type === 'FunctionDefinition' && !crossFunctions) break
    const body = statements(parent)
    const index = body.indexOf(current)
    if (index >= 0) result = [...body.slice(0, index), ...result]
  }
  return result
}

function terminates(node: Ast | undefined): boolean {
  if (!node) return false
  if (node.type === 'ReturnStatement' || node.type === 'ThrowStatement') return true
  if (node.type === 'ScopedStatement') return statements(node).some(terminates)
  return node.type === 'IfStatement' && terminates(node.consequent) && terminates(node.alternative)
}

/** Raw spelling retains regex flags that the JS UAST deliberately drops. */
function raw(node: Ast): string {
  const code: string = SourceLine.getCodeBySourceFile(node.loc?.sourcefile)
  if (!code) return ''
  const extra = node._meta?._extra
  if (typeof extra?.start === 'number' && typeof extra.end === 'number') return code.slice(extra.start, extra.end)
  const { start, end } = node.loc ?? {}
  if (!start || !end) return ''
  const lines = code.split('\n').slice(start.line - 1, end.line)
  if (!lines.length) return ''
  lines[lines.length - 1] = lines[lines.length - 1].slice(0, end.column - 1)
  lines[0] = lines[0].slice(start.column - 1)
  return lines.join('\n')
}

function strictTokenRegex(node: Ast | undefined): boolean {
  if (node?.type !== 'Literal') return false
  const match = /^\/\^\[([^\]]+)\]\+\$\/(i?)$/.exec(raw(node))
  if (!match) return false
  const characterClass = match[1]
  for (let index = 0; index < characterClass.length; ) {
    const range = characterClass.slice(index, index + 3)
    if (['a-z', 'A-Z', '0-9'].includes(range)) {
      index += 3
      continue
    }
    const character = characterClass[index]
    if (character === '\\' && ['w', '.', '-', '_'].includes(characterClass[index + 1])) {
      index += 2
      continue
    }
    if (
      /[a-zA-Z0-9._]/.test(character) ||
      (character === '-' && (index === 0 || index === characterClass.length - 1))
    ) {
      index++
      continue
    }
    return false
  }
  return true
}

function literalAllowlist(node: Ast | undefined, method: string): boolean {
  let array = node
  if (method === 'has') {
    if (
      node?.type !== 'NewExpression' ||
      commandCalleeName(node.callee) !== 'Set' ||
      shadowsBuiltin('Set', node) ||
      node.arguments?.length !== 1
    )
      return false
    array = node.arguments[0]
  }
  return (
    isArray(array) &&
    Boolean(array?.properties?.length) &&
    array!.properties!.every((property) => {
      const value = ast(property.value)
      return (
        value?.type === 'Literal' &&
        typeof value.value === 'string' &&
        SAFE_TOKEN.test(value.value) &&
        !/[\r\n]/.test(value.value)
      )
    })
  )
}

function shadowsBuiltin(name: string, from: Ast): boolean {
  const visited = new Set<Ast>()
  for (let current = from; current.parent && !visited.has(current); current = current.parent) {
    visited.add(current)
    const parent = current.parent
    if (parent.parameters?.some((param) => (param.id ?? param).name === name)) return true
    if (
      statements(parent).some(
        (item) =>
          ['VariableDeclaration', 'FunctionDefinition', 'ClassDefinition'].includes(item.type ?? '') &&
          item.id?.name === name
      )
    )
      return true
  }
  return false
}

function declaration(name: string, from: Ast): Ast | undefined {
  const visited = new Set<Ast>()
  for (let current = from; current.parent && !visited.has(current); current = current.parent) {
    visited.add(current)
    const parent = current.parent
    if (parent.parameters?.some((param) => (param.id ?? param).name === name)) return undefined
    const body = statements(parent)
    const index = body.indexOf(current)
    if (index < 0) continue
    const bindings = body.filter(
      (item) =>
        ['VariableDeclaration', 'FunctionDefinition', 'ClassDefinition'].includes(item.type ?? '') &&
        item.id?.name === name
    )
    if (bindings.length) {
      const binding = bindings[bindings.length - 1]
      return binding.type === 'VariableDeclaration' && body.indexOf(binding) < index ? binding : undefined
    }
  }
  return undefined
}

/** Reject writes and escapes anywhere in the list's scope, including aliases. */
function stableAllowlist(binding: Ast, name: string): boolean {
  for (const node of walk(binding.parent)) {
    if (node === binding) continue
    if (node.type === 'VariableDeclaration' && (node.id?.name === name || mentions(node.init, name))) return false
    if (node.type === 'AssignmentExpression' && (mentions(node.left, name) || mentions(node.right, name))) return false
    if (
      node.type === 'UnaryExpression' &&
      ['++', '--', 'delete'].includes(node.operator ?? '') &&
      mentions(node.argument, name)
    )
      return false
    if (node.type === 'ReturnStatement' && mentions(node.argument, name)) return false
    if (node.type === 'ExportStatement' && mentions(node, name)) return false
    if (node.type !== 'CallExpression' && node.type !== 'NewExpression') continue
    if (node.arguments?.some((argument) => mentions(argument, name))) return false
    if (mentions(node.callee, name) && !['includes', 'has'].includes(node.callee?.property?.name ?? '')) return false
  }
  return true
}

function validates(test: Ast | undefined, name: string): boolean {
  if (
    test?.type !== 'CallExpression' ||
    test.arguments?.length !== 1 ||
    test.arguments[0].type !== 'Identifier' ||
    test.arguments[0].name !== name
  )
    return false
  const callee = test.callee
  if (callee?.type !== 'MemberAccess' || callee.computed) return false
  const method = callee.property?.name
  if (method === 'test') return strictTokenRegex(callee.object)
  if (method !== 'includes' && method !== 'has') return false
  const list = callee.object
  if (literalAllowlist(list, method)) return true
  if (list?.type !== 'Identifier' || !list.name) return false
  const binding = declaration(list.name, test)
  return Boolean(binding && literalAllowlist(binding.init, method) && stableAllowlist(binding, list.name))
}

function invalidates(node: Ast, name: string): boolean {
  for (const item of walk(node)) {
    if (item.type === 'VariableDeclaration' && item.id?.name === name) return true
    if (item.type === 'AssignmentExpression' && mentions(item.left, name)) return true
    if (
      item.type === 'UnaryExpression' &&
      ['++', '--', 'delete'].includes(item.operator ?? '') &&
      mentions(item.argument, name)
    )
      return true
    // An intervening call can invoke a closure that writes the validated value.
    if (item.type === 'CallExpression' || item.type === 'NewExpression') return true
  }
  return false
}

function guarded(name: string, sink: Ast): boolean {
  const visited = new Set<Ast>()
  for (let current = sink; current.parent && !visited.has(current); current = current.parent) {
    visited.add(current)
    const parent = current.parent
    if (parent.type === 'FunctionDefinition') break
    if (
      LOOP_TYPES.has(parent.type ?? '') ||
      ['CallExpression', 'NewExpression', 'AssignmentExpression'].includes(parent.type ?? '')
    )
      return false
    if (
      (parent.type === 'IfStatement' || parent.type === 'ConditionalExpression') &&
      parent.test &&
      invalidates(parent.test, name)
    )
      return false
    if (parent.type === 'BinaryExpression' && parent.right === current && parent.left && invalidates(parent.left, name))
      return false
  }
  const before = preceding(sink)
  for (let index = before.length - 1; index >= 0; index--) {
    const guard = before[index]
    if (guard.type !== 'IfStatement') continue
    const test = guard.test
    const negative = test?.type === 'UnaryExpression' && test.operator === '!'
    const validation = negative ? test.argument : test
    const rejectedBranch = negative ? guard.consequent : guard.alternative
    if (!validates(validation, name) || !terminates(rejectedBranch)) continue
    const acceptedBranch = negative ? guard.alternative : guard.consequent
    if (acceptedBranch && invalidates(acceptedBranch, name)) continue
    if (before.slice(index + 1).some((statement) => invalidates(statement, name))) continue
    if (sink.arguments?.some((argument) => invalidates(argument, name))) continue
    return true
  }
  return false
}

/** Every dynamic component must have its own dominating, still-valid proof. */
export function isGuardedCommandArgument(value: unknown, call: unknown): boolean {
  const node = ast(value)
  const sink = ast(call)
  if (!node || !sink) return false
  if (node.type === 'Literal') return true
  if (node.type === 'Identifier') return Boolean(node.name && guarded(node.name, sink))
  if (node.type === 'BinaryExpression' && node.operator === '+')
    return isGuardedCommandArgument(node.left, sink) && isGuardedCommandArgument(node.right, sink)
  if (isArray(node)) return node.properties!.every((property) => isGuardedCommandArgument(property.value, sink))
  return false
}
