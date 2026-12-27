/** Local, conservative proofs for CWE-22. No Java code or filesystem I/O is executed. */
export interface JavaPathNode {
  type: string
  [key: string]: any
}

type ValueKind = 'unknown' | 'string' | 'path' | 'file' | 'canonical' | 'separator' | 'set' | 'map' | 'atom'
interface PathValue {
  key: string
  kind: ValueKind
  fixed?: string
  trusted?: boolean
  basename?: boolean
  safeLeaf?: boolean
  safePath?: boolean
  absolute?: boolean
  normalized?: boolean
  real?: boolean
  values?: string[]
  boundary?: PathValue
}
interface ProofState {
  env: Map<string, PathValue>
  confined: Set<string>
  regex: Set<string>
  noDots: Set<string>
  allowed: Set<string>
  flow: 'normal' | 'return' | 'throw' | 'break' | 'continue'
}

export const JAVA_PATH_CONSTRUCTORS = new Set([
  'FileInputStream',
  'FileOutputStream',
  'FileReader',
  'FileWriter',
  'RandomAccessFile',
  'FileSystemResource',
  'UrlResource',
])

const fileMethods = new Set([
  'readAllBytes',
  'readString',
  'readAllLines',
  'newInputStream',
  'newOutputStream',
  'write',
  'writeString',
  'copy',
  'move',
  'delete',
  'deleteIfExists',
])
const constructorTypes = new Map(
  [...JAVA_PATH_CONSTRUCTORS].map((name) => [
    name,
    `${name === 'FileSystemResource' || name === 'UrlResource' ? 'org.springframework.core.io' : 'java.io'}.${name}`,
  ])
)

const ignoredKeys = new Set(['parent', '_meta', 'loc', 'varType', 'returnType'])

/** Walk only AST children, including ASTs that have acquired parent links. */
export function walkJavaPathAst(root: JavaPathNode, visit: (node: JavaPathNode) => void): void {
  const seen = new WeakSet<object>()
  const walk = (value: unknown): void => {
    if (!value || typeof value !== 'object' || seen.has(value)) return
    seen.add(value)
    if (Array.isArray(value)) {
      value.forEach(walk)
      return
    }
    const node = value as JavaPathNode
    if (typeof node.type !== 'string') return
    visit(node)
    for (const key of Object.keys(node)) {
      if (!ignoredKeys.has(key)) walk(node[key])
    }
  }
  walk(root)
}

function nameOf(node: JavaPathNode | undefined): string {
  if (node?.type === 'ThisExpression') return 'this'
  if (node?.type === 'Identifier') return node.name
  if (node?.type === 'MemberAccess') return `${nameOf(node.object)}.${nameOf(node.property)}`
  return ''
}

function safeLiteral(value: string): boolean {
  return /^[a-zA-Z0-9._-]+$/.test(value) && !value.includes('..') && value !== '.'
}

/** Recognize a small whitelist grammar, rather than assuming arbitrary regexes are safe. */
export function strictJavaFilenameRegex(pattern: string): { dots: boolean } | undefined {
  const noDotLookahead = '(?!.*\\.\\.)'
  let source = pattern
  let rejectsDots = false
  if (source.startsWith(`^${noDotLookahead}`)) {
    source = `^${source.slice(1 + noDotLookahead.length)}`
    rejectsDots = true
  }
  const match = /^\^\[([^\]]+)\](?:\+|\{[1-9][0-9]*(?:,[1-9][0-9]*)?\})\$$/.exec(source)
  if (!match) return undefined
  const chars = match[1]
  const rest = chars.replace(/a-z|A-Z|0-9|\\-/g, '').replace(/[a-zA-Z0-9._]/g, '')
  if (rest !== '' && !(rest === '-' && (chars.startsWith('-') || chars.endsWith('-')))) return undefined
  return { dots: chars.includes('.') && !rejectsDots }
}

/**
 * Proofs are indexed by original AST identity, and by argument position. In particular,
 * proving the source of Files.copy safe says nothing about its destination.
 */
export class JavaPathGuardIndex {
  readonly constructorMethods = new Set<JavaPathNode>()
  readonly sinkMethods = new Set<JavaPathNode>()
  private readonly proofs = new WeakMap<JavaPathNode, Set<number>>()
  private readonly sinkTypes = new WeakMap<JavaPathNode, string>()
  private readonly imports = new Map<string, string>()
  private readonly wildcardImports = new Set<string>()
  private readonly ids = new WeakMap<object, number>()
  private serial = 0
  private readonly enumNames = new Set<string>()
  private readonly localClasses = new Set<string>()

  constructor(root: JavaPathNode) {
    for (const item of root.body || []) {
      const imported = item.type === 'SpreadElement' ? item.argument : item.init
      if (imported?.type !== 'ImportExpression') continue
      const from = imported.from?.value
      if (typeof from !== 'string') continue
      if (item.type === 'SpreadElement') this.wildcardImports.add(from)
      else this.imports.set(nameOf(imported.local), `${from}.${nameOf(imported.imported)}`)
    }
    walkJavaPathAst(root, (node) => {
      if (node.type !== 'ClassDefinition') return
      const name = nameOf(node.id)
      this.localClasses.add(name)
      // The Java parser represents enum constants as NewExpression class bodies.
      if (
        node.body?.length &&
        node.body.every(
          (item: JavaPathNode) =>
            item.type === 'Noop' ||
            (item.type === 'NewExpression' &&
              item.callee?.type === 'ClassDefinition' &&
              item.callee.supers?.some((parent: JavaPathNode) => nameOf(parent) === name))
        )
      )
        this.enumNames.add(name)
    })
    const collect = (node: JavaPathNode, fields: Map<string, PathValue>): void => {
      let seed = fields
      if (node.type === 'ClassDefinition') {
        seed = new Map()
        const state = this.state(seed)
        for (const field of node.body || []) {
          if (field.type !== 'VariableDeclaration') continue
          const modifiers: string[] = field._meta?.modifiers || field.modifiers || []
          // Mutable fields can change between calls, including through other methods.
          if (!modifiers.some((modifier) => modifier.includes('final'))) continue
          const value = this.eval(field.init, state)
          seed.set(nameOf(field.id), value)
          seed.set(`this.${nameOf(field.id)}`, value)
        }
      }
      if (node.type === 'FunctionDefinition') {
        this.analyzeMethod(node, seed)
        // Nested methods are analyzed independently; they do not inherit guard facts.
        walkJavaPathAst(node.body, (child) => {
          if (child !== node && child.type === 'FunctionDefinition') this.analyzeMethod(child, new Map())
        })
        return
      }
      for (const key of Object.keys(node)) {
        if (ignoredKeys.has(key)) continue
        const value = node[key]
        if (Array.isArray(value)) {
          for (const child of value) if (child?.type) collect(child, seed)
        } else if (value?.type) collect(value, seed)
      }
    }
    collect(root, new Map())
  }

  safeArguments(node: JavaPathNode): ReadonlySet<number> {
    return this.proofs.get(node) || new Set()
  }

  sinkType(node: JavaPathNode): string | undefined {
    return this.sinkTypes.get(node)
  }

  private resolvesClass(name: string, expected: string, state: ProofState): boolean {
    if (name === expected) return !state.env.has(name.split('.')[0])
    if (name !== expected.split('.').pop() || state.env.has(name) || this.localClasses.has(name)) return false
    const explicit = this.imports.get(name)
    if (explicit) return explicit === expected
    return this.wildcardImports.has(expected.slice(0, expected.lastIndexOf('.')))
  }

  private id(node: object): number {
    if (!this.ids.has(node)) this.ids.set(node, ++this.serial)
    return this.ids.get(node)!
  }

  private unknown(node: JavaPathNode | undefined, kind: ValueKind = 'unknown'): PathValue {
    return { key: node ? `node:${this.id(node)}` : `unknown:${++this.serial}`, kind }
  }

  private state(env = new Map<string, PathValue>()): ProofState {
    return {
      env: new Map(env),
      confined: new Set(),
      regex: new Set(),
      noDots: new Set(),
      allowed: new Set(),
      flow: 'normal',
    }
  }

  private clone(state: ProofState): ProofState {
    return {
      ...state,
      env: new Map(state.env),
      confined: new Set(state.confined),
      regex: new Set(state.regex),
      noDots: new Set(state.noDots),
      allowed: new Set(state.allowed),
    }
  }

  private leaf(value: PathValue, state: ProofState): boolean {
    return Boolean(
      value.safeLeaf ||
      (value.fixed !== undefined && safeLiteral(value.fixed)) ||
      state.allowed.has(value.key) ||
      (value.basename && state.regex.has(value.key) && state.noDots.has(value.key))
    )
  }

  private safe(value: PathValue, state: ProofState): boolean {
    return Boolean(value.trusted || value.safePath || state.confined.has(value.key) || this.leaf(value, state))
  }

  private trusted(value: PathValue): boolean {
    return Boolean(value.trusted)
  }

  private staticCall(node: JavaPathNode, state: ProofState, className: string, method: string): boolean {
    const callee = nameOf(node.callee)
    const accepted: Record<string, string> = {
      Paths: 'java.nio.file.Paths',
      Path: 'java.nio.file.Path',
      FilenameUtils: 'org.apache.commons.io.FilenameUtils',
      Set: 'java.util.Set',
      Map: 'java.util.Map',
      UUID: 'java.util.UUID',
      Integer: 'java.lang.Integer',
      Long: 'java.lang.Long',
      String: 'java.lang.String',
      Pattern: 'java.util.regex.Pattern',
    }
    const expected = accepted[className]
    const implicit =
      expected.startsWith('java.lang.') &&
      !state.env.has(className) &&
      !this.localClasses.has(className) &&
      (!this.imports.has(className) || this.imports.get(className) === expected)
    return (
      (callee === `${className}.${method}` && (implicit || this.resolvesClass(className, expected, state))) ||
      (callee === `${expected}.${method}` && !state.env.has(expected.split('.')[0]))
    )
  }

  private record(node: JavaPathNode, values: PathValue[], state: ProofState): void {
    const safe = new Set(values.flatMap((value, index) => (this.safe(value, state) ? [index] : [])))
    const previous = this.proofs.get(node)
    this.proofs.set(node, previous ? new Set([...previous].filter((index) => safe.has(index))) : safe)
  }

  private eval(node: JavaPathNode | undefined, state: ProofState): PathValue {
    if (!node) return this.unknown(node)
    if (node.type === 'Identifier') return state.env.get(node.name) || this.unknown(node)
    if (node.type === 'Literal') {
      const fixed = String(node.value)
      return {
        key: `literal:${JSON.stringify(node.value)}`,
        kind: 'string',
        fixed,
        trusted: true,
        safeLeaf: safeLiteral(fixed),
      }
    }
    if (node.type === 'MemberAccess') {
      const name = nameOf(node)
      if (state.env.has(name)) return state.env.get(name)!
      if (node.property?.name === 'separator' && this.resolvesClass(nameOf(node.object), 'java.io.File', state))
        return { key: 'separator', kind: 'separator' }
      return this.unknown(node)
    }
    if (node.type === 'AssignmentExpression' || node.type === 'VariableDeclaration') {
      const target = node.type === 'VariableDeclaration' ? node.id : node.left
      const rhs = node.type === 'VariableDeclaration' ? node.init : node.right
      let value = this.eval(rhs, state)
      if (node.operator && node.operator !== '=') value = this.unknown(node)
      const name = nameOf(target)
      if (name) state.env.set(name, value)
      return value
    }
    if (node.type === 'BinaryExpression') {
      if (node.operator === '&&' || node.operator === '||') {
        this.eval(node.left, state)
        const skipped = this.clone(state)
        const evaluated = this.clone(state)
        this.assume(node.left, node.operator === '&&', evaluated)
        this.eval(node.right, evaluated)
        Object.assign(state, this.merge([skipped, evaluated], node))
        return this.unknown(node)
      }
      const left = this.eval(node.left, state)
      const right = this.eval(node.right, state)
      if (node.operator === '+') {
        if (right.kind === 'separator' && left.kind === 'canonical')
          return { key: `${left.key}/boundary`, kind: 'string', boundary: left }
        if (left.fixed !== undefined && right.fixed !== undefined)
          return { key: `${left.key}+${right.key}`, kind: 'string', fixed: left.fixed + right.fixed, trusted: true }
        return { key: `${left.key}+${right.key}`, kind: 'string', trusted: left.trusted && right.trusted }
      }
      return this.unknown(node)
    }
    if (node.type === 'ConditionalExpression') {
      this.eval(node.test, state)
      const yes = this.clone(state)
      const no = this.clone(state)
      this.assume(node.test, true, yes)
      this.assume(node.test, false, no)
      const left = this.eval(node.consequent, yes)
      const right = this.eval(node.alternative, no)
      const value = this.joinValue(left, yes, right, no, node)
      Object.assign(state, this.merge([yes, no], node))
      return value
    }
    if (node.type === 'UnaryExpression') {
      this.eval(node.argument, state)
      if (['++', '--'].includes(node.operator)) {
        const name = nameOf(node.argument)
        if (name) state.env.set(name, this.unknown(node))
      }
      return this.unknown(node)
    }
    if (node.type === 'Noop' || node.type === 'ThisExpression') return this.unknown(node)
    if (node.type !== 'CallExpression' && node.type !== 'NewExpression') {
      if (node.type === 'FunctionDefinition' || node.type === 'ClassDefinition' || node.type === 'LambdaExpression')
        return this.unknown(node)
      // Unknown expression forms may contain conditional assignments (notably
      // switch expressions). Do not treat their children as sequential execution.
      const conservative = this.invalidate(node, state)
      const scanState = this.clone(conservative)
      walkJavaPathAst(node, (child) => {
        if (child.type === 'CallExpression' || child.type === 'NewExpression') this.proofs.set(child, new Set())
      })
      for (const key of Object.keys(node)) {
        if (ignoredKeys.has(key)) continue
        const child = node[key]
        if (child?.type) this.eval(child, scanState)
        else if (Array.isArray(child))
          child.forEach((item) => {
            if (item?.type) this.eval(item, scanState)
          })
      }
      Object.assign(state, conservative)
      return this.unknown(node)
    }

    const receiverNode = node.callee?.type === 'MemberAccess' ? node.callee.object : undefined
    const receiver = receiverNode ? this.eval(receiverNode, state) : this.unknown(undefined)
    const args = (node.arguments || []).map((arg: JavaPathNode) => this.eval(arg, state)) as PathValue[]
    this.record(node, args, state)
    const method = node.callee?.property?.name
    const key = `${receiver.key}.${method}(${args.map((arg) => arg.key).join(',')})`
    const first = args[0]
    const callee = nameOf(node.callee)

    if (node.type === 'NewExpression') {
      const type = constructorTypes.get(callee.split('.').pop()!)
      if (type && this.resolvesClass(callee, type, state)) this.sinkTypes.set(node, type)
    } else if (fileMethods.has(method) && this.resolvesClass(nameOf(receiverNode), 'java.nio.file.Files', state))
      this.sinkTypes.set(node, 'java.nio.file.Files')

    if (node.type === 'NewExpression' && ['File', 'java.io.File'].includes(callee)) {
      if (!this.resolvesClass(callee, 'java.io.File', state)) return this.unknown(node)
      const safePath = args.length > 1 && this.trusted(first) && this.leaf(args[1], state)
      return {
        key: `file(${args.map((arg) => arg.key).join(',')})`,
        kind: 'file',
        trusted: args.every((arg) => arg.trusted),
        safePath: safePath || (args.length === 1 && this.safe(first, state)),
      }
    }
    if (this.staticCall(node, state, 'Paths', 'get') || this.staticCall(node, state, 'Path', 'of')) {
      return {
        key: `path(${args.map((arg) => arg.key).join(',')})`,
        kind: 'path',
        trusted: args.every((arg) => arg.trusted),
        safePath:
          args.length === 1
            ? this.safe(first, state)
            : Boolean(first?.trusted && args.slice(1).every((arg) => this.leaf(arg, state))),
      }
    }
    if (this.staticCall(node, state, 'FilenameUtils', 'getName') && first)
      return { key: `basename(${first.key})`, kind: 'string', basename: true, trusted: first.trusted }
    if (['path', 'file'].includes(receiver.kind)) {
      if (method === 'resolve' && first && receiver.kind === 'path')
        return {
          key,
          kind: 'path',
          trusted: receiver.trusted && first.trusted,
          safePath: receiver.trusted && this.leaf(first, state),
        }
      if (method === 'toAbsolutePath') return { ...receiver, key, absolute: true }
      if (method === 'normalize') return { ...receiver, key, normalized: true }
      if (method === 'toRealPath') return { ...receiver, key, absolute: true, normalized: true, real: true }
      if (method === 'toPath') return { ...receiver, kind: 'path' }
      if (method === 'toFile') return { ...receiver, kind: 'file', safePath: this.safe(receiver, state) }
      if (method === 'toUri') return { ...receiver, kind: 'string', safePath: this.safe(receiver, state) }
      if (method === 'getCanonicalPath')
        return {
          key,
          kind: 'canonical',
          trusted: receiver.trusted,
          absolute: true,
          normalized: true,
          safePath: receiver.safePath,
        }
      if (method === 'getCanonicalFile') return { ...receiver, key, kind: 'file', absolute: true, normalized: true }
      if (method === 'getFileName')
        return { key: `basename(${receiver.key})`, kind: 'path', basename: true, trusted: receiver.trusted }
      if (method === 'toString' || method === 'getPath')
        return { ...receiver, kind: 'string', safePath: this.safe(receiver, state) }
    }
    if (method === 'toString' && (receiver.kind === 'atom' || receiver.basename)) return { ...receiver, kind: 'string' }
    if (method === 'toString' && receiver.kind === 'canonical') return receiver
    if (
      this.staticCall(node, state, 'Set', 'of') &&
      args.length &&
      args.every((arg) => arg.fixed !== undefined && safeLiteral(arg.fixed))
    )
      return { key, kind: 'set', values: args.map((arg) => arg.fixed!) }
    if (
      this.staticCall(node, state, 'Map', 'of') &&
      args.length % 2 === 0 &&
      args.length &&
      args.every((arg) => arg.fixed !== undefined)
    )
      return { key, kind: 'map', values: args.filter((_, index) => index % 2 === 1).map((arg) => arg.fixed!) }
    if (method === 'get' && receiver.kind === 'map' && receiver.values?.every(safeLiteral))
      return { key, kind: 'string', safeLeaf: true }
    if (
      this.staticCall(node, state, 'UUID', 'fromString') ||
      this.staticCall(node, state, 'Integer', 'parseInt') ||
      this.staticCall(node, state, 'Long', 'parseLong')
    ) {
      // This is the successful continuation. Catch paths receive no such fact.
      if (first && args.length === 1) state.allowed.add(first.key)
      return { key: `atom:${this.id(node)}`, kind: 'atom', safeLeaf: args.length === 1 }
    }
    if (
      (this.staticCall(node, state, 'Integer', 'toString') ||
        this.staticCall(node, state, 'Long', 'toString') ||
        this.staticCall(node, state, 'String', 'valueOf')) &&
      first?.safeLeaf
    )
      return { key, kind: 'string', safeLeaf: true }
    if (method === 'valueOf' && this.enumNames.has(nameOf(receiverNode)) && !state.env.has(nameOf(receiverNode)))
      return { key, kind: 'atom', safeLeaf: true }
    if (method === 'name' && receiver.kind === 'atom') return { ...receiver, kind: 'string' }
    return this.unknown(node)
  }

  private assume(node: JavaPathNode | undefined, truth: boolean, state: ProofState): void {
    if (!node) return
    if (node.type === 'UnaryExpression' && node.operator === '!') {
      this.assume(node.argument, !truth, state)
      return
    }
    if (node.type === 'BinaryExpression') {
      if ((node.operator === '&&' && truth) || (node.operator === '||' && !truth)) {
        this.assume(node.left, truth, state)
        this.assume(node.right, truth, state)
      }
      return
    }
    if (node.type !== 'CallExpression') return
    const receiver = this.eval(node.callee?.object, state)
    const args = (node.arguments || []).map((arg: JavaPathNode) => this.eval(arg, state)) as PathValue[]
    const method = node.callee?.property?.name
    const first = args[0]
    if (truth && method === 'startsWith' && first) {
      if (
        receiver.kind === 'path' &&
        first.kind === 'path' &&
        receiver.absolute &&
        receiver.normalized &&
        first.absolute &&
        first.normalized &&
        first.trusted
      )
        state.confined.add(receiver.key)
      if (receiver.kind === 'canonical' && first.boundary?.kind === 'canonical' && first.boundary.trusted)
        state.confined.add(receiver.key)
    }
    if (method === 'contains' && first?.fixed === '..' && !truth) state.noDots.add(receiver.key)
    if (method === 'matches' && truth && first?.fixed !== undefined) {
      const proof = strictJavaFilenameRegex(first.fixed)
      if (proof) {
        state.regex.add(receiver.key)
        if (!proof.dots) state.noDots.add(receiver.key)
      }
    }
    if (method === 'contains' && truth && receiver.kind === 'set' && first) state.allowed.add(first.key)
  }

  private joinValue(left: PathValue, ls: ProofState, right: PathValue, rs: ProofState, node: JavaPathNode): PathValue {
    if (left.key === right.key) return left
    return {
      key: `join:${this.id(node)}:${left.key}:${right.key}`,
      kind: left.kind === right.kind ? left.kind : 'unknown',
      trusted: left.trusted && right.trusted,
      safeLeaf: this.leaf(left, ls) && this.leaf(right, rs),
      safePath: this.safe(left, ls) && this.safe(right, rs),
    }
  }

  private merge(states: ProofState[], node: JavaPathNode): ProofState {
    const live = states.filter((state) => state.flow === 'normal')
    if (!live.length) return states[0]
    return live.slice(1).reduce((left, right) => {
      const merged = this.clone(left)
      for (const [name, value] of left.env) {
        const other = right.env.get(name)
        if (other) merged.env.set(name, this.joinValue(value, left, other, right, node))
        else merged.env.delete(name)
      }
      for (const field of ['confined', 'regex', 'noDots', 'allowed'] as const)
        merged[field] = new Set([...left[field]].filter((key) => right[field].has(key)))
      return merged
    }, live[0])
  }

  private statement(node: JavaPathNode | undefined, input: ProofState): ProofState {
    if (!node || input.flow !== 'normal') return input
    let state = input
    if (node.type === 'ScopedStatement' && node.id) {
      const conservative = this.invalidate(node, state)
      walkJavaPathAst(node, (child) => {
        if (child.type === 'CallExpression' || child.type === 'NewExpression') this.proofs.set(child, new Set())
      })
      this.eval(node, this.clone(conservative))
      return conservative
    }
    if (node.type === 'ScopedStatement' || node.type === 'BlockStatement') {
      const saved = new Map<string, PathValue | undefined>()
      for (const child of node.body || []) {
        if (child.type === 'VariableDeclaration') {
          const name = nameOf(child.id)
          if (!saved.has(name)) saved.set(name, state.env.get(name))
        }
        state = this.statement(child, state)
      }
      for (const [name, value] of saved) {
        if (value) state.env.set(name, value)
        else state.env.delete(name)
      }
      return state
    }
    if (node.type === 'IfStatement') {
      this.eval(node.test, state)
      const yes = this.clone(state)
      const no = this.clone(state)
      this.assume(node.test, true, yes)
      this.assume(node.test, false, no)
      return this.merge([this.statement(node.consequent, yes), this.statement(node.alternative, no)], node)
    }
    if (node.type === 'ReturnStatement' || node.type === 'ThrowStatement') {
      this.eval(node.argument, state)
      state.flow = node.type === 'ReturnStatement' ? 'return' : 'throw'
      return state
    }
    if (node.type === 'BreakStatement' || node.type === 'ContinueStatement') {
      state.flow = node.type === 'BreakStatement' ? 'break' : 'continue'
      return state
    }
    if (node.type === 'TryStatement') {
      const states = [this.statement(node.body, this.clone(state))]
      for (const handler of node.handlers || []) {
        // A catch may follow any partially completed assignment in the try body.
        const caught = this.invalidate(node.body, state)
        states.push(this.statement(handler.body, caught))
      }
      state = this.merge(states, node)
      if (node.finalizer) {
        // finally also runs after an exception, including a failed containment
        // guard. Intersect its sink proofs with that exceptional continuation.
        this.statement(node.finalizer, this.invalidate(node, input))
        const flow = state.flow
        state.flow = 'normal'
        state = this.statement(node.finalizer, state)
        if (state.flow === 'normal') state.flow = flow
      }
      return state
    }
    if (node.type === 'SwitchStatement') {
      const discriminant = this.eval(node.discriminant, state)
      const states: ProofState[] = []
      let hasDefault = false
      const clauses: JavaPathNode[] = node.cases || []
      for (let index = 0; index < clauses.length; index++) {
        const clause = clauses[index]
        const branch = this.clone(state)
        if (clause.test?.type === 'Noop' || !clause.test) hasDefault = true
        else if (clause.test.type === 'Literal' && safeLiteral(String(clause.test.value)))
          branch.allowed.add(discriminant.key)
        let output = branch
        // Model fallthrough instead of assuming every case ends in break.
        for (let next = index; next < clauses.length && output.flow === 'normal'; next++)
          output = this.statement(clauses[next].body, output)
        if (output.flow === 'break') output.flow = 'normal'
        states.push(output)
      }
      if (!hasDefault) states.push(this.clone(state))
      return states.length ? this.merge(states, node) : state
    }
    if (
      ['WhileStatement', 'DoWhileStatement', 'ForStatement', 'ForInStatement', 'ForOfStatement'].includes(node.type)
    ) {
      const conservative = this.invalidate(node, state)
      // No proof from an earlier iteration or a possibly skipped loop escapes.
      this.eval(node.test, conservative)
      this.statement(node.body, this.clone(conservative))
      return conservative
    }
    if (['FunctionDefinition', 'ClassDefinition', 'LambdaExpression'].includes(node.type)) return state
    if (node.type === 'ExpressionStatement') {
      this.eval(node.expression, state)
      return state
    }
    if (node.type.endsWith('Statement') && node.type !== 'EmptyStatement') {
      // Unmodeled control flow must not export facts or assume its body executes.
      const conservative = this.invalidate(node, state)
      walkJavaPathAst(node, (child) => {
        if (child.type === 'CallExpression' || child.type === 'NewExpression') this.proofs.set(child, new Set())
      })
      this.eval(node, this.clone(conservative))
      return conservative
    }
    this.eval(node, state)
    return state
  }

  private invalidate(node: JavaPathNode, input: ProofState): ProofState {
    const state = this.clone(input)
    state.confined.clear()
    state.regex.clear()
    state.noDots.clear()
    state.allowed.clear()
    walkJavaPathAst(node, (child) => {
      const target =
        child.type === 'AssignmentExpression'
          ? child.left
          : child.type === 'VariableDeclaration'
            ? child.id
            : child.type === 'UnaryExpression' && ['++', '--'].includes(child.operator)
              ? child.argument
              : undefined
      const name = nameOf(target)
      if (name) state.env.set(name, this.unknown(child))
    })
    return state
  }

  private analyzeMethod(method: JavaPathNode, fields: Map<string, PathValue>): void {
    const state = this.state(fields)
    for (const param of method.parameters || []) {
      const type = nameOf(param.varType?.id)
      const kind: ValueKind = this.resolvesClass(type, 'java.nio.file.Path', state)
        ? 'path'
        : this.resolvesClass(type, 'java.io.File', state)
          ? 'file'
          : type === 'String'
            ? 'string'
            : 'unknown'
      state.env.set(nameOf(param.id), this.unknown(param, kind))
    }
    walkJavaPathAst(method.body, (node) => {
      if (node.type === 'NewExpression' && JAVA_PATH_CONSTRUCTORS.has(nameOf(node.callee).split('.').pop()!))
        this.constructorMethods.add(method)
    })
    this.statement(method.body, state)
    walkJavaPathAst(method.body, (node) => {
      if (this.sinkTypes.has(node)) this.sinkMethods.add(method)
    })
  }
}
