/** Local, forward UAST analysis. A suppression is a proof about the value at a call site. */
type Node = any

interface Fact {
  text?: string
  prefix?: string
  safePath?: boolean
  directory?: boolean
  safeOptions?: boolean
  references?: string[]
}

type Environment = Map<string, Fact>

interface CallFacts {
  safeOptions: boolean
  safePaths: boolean[]
}

export const DESERIALIZATION_FUNCTIONS = ['unserialize', 'igbinary_unserialize', 'yaml_parse', 'yaml_parse_file']
export const PHAR_FUNCTIONS = [
  'file_exists',
  'is_file',
  'is_dir',
  'is_readable',
  'filesize',
  'filetype',
  'filemtime',
  'stat',
  'lstat',
  'file_get_contents',
  'fopen',
  'md5_file',
  'sha1_file',
  'getimagesize',
  'exif_read_data',
  'unlink',
  'copy',
]

const READ_ONLY_FUNCTIONS = new Set([
  ...DESERIALIZATION_FUNCTIONS,
  ...PHAR_FUNCTIONS,
  'basename',
  'realpath',
  'strtolower',
  'strtoupper',
  'stripos',
  'strpos',
  'str_starts_with',
  'strlen',
  'error_log',
  'exit',
  'die',
  'define',
])

export function phpFunctionName(node: Node): string {
  if (node?.callee?.type !== 'Identifier') return ''
  const name = String(node.callee.name).replace(/^\\/, '').toLowerCase()
  return name.includes('\\') ? '' : name
}

function children(node: Node): Node[] {
  if (!node || typeof node !== 'object') return []
  return Object.entries(node).flatMap(([key, value]) => {
    if (['parent', 'loc', '_meta', 'varType', 'returnType'].includes(key)) return []
    const values = Array.isArray(value) ? value : [value]
    return values.filter((item: any) => item && typeof item === 'object' && typeof item.type === 'string')
  })
}

function clone(env: Environment): Environment {
  return new Map(env)
}

function constants(env: Environment): Environment {
  return new Map([...env].filter(([key]) => key.startsWith('#')))
}

function merge(left: Environment, right: Environment): Environment {
  const result: Environment = new Map()
  // A reference established on either path may still allow a later write through an alias.
  for (const [key, value] of [...left, ...right]) {
    if (key.startsWith('@'))
      result.set(key, {
        references: [...new Set([...(result.get(key)?.references || []), ...(value.references || [])])],
      })
  }
  for (const [key, a] of left) {
    if (key.startsWith('@')) continue
    const b = right.get(key)
    if (!b) continue
    result.set(key, {
      text: a.text === b.text ? a.text : undefined,
      prefix: a.prefix === b.prefix ? a.prefix : undefined,
      directory: a.directory && b.directory,
      safePath: a.safePath && b.safePath,
      safeOptions: a.safeOptions && b.safeOptions,
    })
  }
  return result
}

function union(a: Set<string>, b: Set<string>): Set<string> {
  return new Set([...a, ...b])
}

function intersection(a: Set<string>, b: Set<string>): Set<string> {
  return new Set([...a].filter((key) => b.has(key)))
}

function excludesPhar(prefix: string | undefined): boolean {
  if (!prefix) return false
  const lower = prefix.toLowerCase()
  return !'phar://'.startsWith(lower) && !lower.startsWith('phar://')
}

export class PhpDeserializationGuards {
  private calls = new Map<string, CallFacts>()

  private sources = new Map<string, string[]>()

  index(root: Node, lines: string[] = []): void {
    if (!root) return
    this.sources.set(root.loc?.sourcefile, lines)
    this.statement(root, new Map())
  }

  isSafeOptions(call: Node): boolean {
    return this.calls.get(this.callKey(call))?.safeOptions === true
  }

  isSafePath(call: Node, index: number): boolean {
    return this.calls.get(this.callKey(call))?.safePaths[index] === true
  }

  private callKey(node: Node): string {
    const loc = node?.loc
    return JSON.stringify([loc?.sourcefile, loc?.start?.line, loc?.start?.column, loc?.end?.line, loc?.end?.column])
  }

  private isVariable(node: Node): boolean {
    const loc = node?.loc
    const line = this.sources.get(loc?.sourcefile)?.[(loc?.start?.line || 1) - 1]
    if (line !== undefined) return line[(loc?.start?.column || 1) - 1] === '$'
    return !/^[A-Z_][A-Z0-9_]*$/.test(node?.name || '')
  }

  private key(node: Node): string {
    if (node?.type === 'Identifier') return `${this.isVariable(node) ? '$' : '#'}${node.name}`
    if (node?.type === 'Literal') return JSON.stringify(node.value)
    if (node?.type === 'MemberAccess') {
      const base = this.key(node.object)
      const prop = node.computed ? this.key(node.property) : JSON.stringify(node.property?.name)
      if (base && prop) return `${base}[${prop}]`
    }
    return ''
  }

  private invalidate(node: Node, env: Environment): void {
    while (node?.type === 'MemberAccess') node = node.object
    const key = this.key(node)
    if (!key || key.startsWith('#')) return
    for (const alias of [key, ...(env.get(`@${key}`)?.references || [])]) {
      for (const candidate of env.keys()) {
        if (candidate === alias || candidate.startsWith(`${alias}[`) || candidate.includes(`[${alias}]`))
          env.delete(candidate)
      }
    }
  }

  private record(call: Node, args: Fact[]): void {
    const next = { safeOptions: args[1]?.safeOptions === true, safePaths: args.map((arg) => arg.safePath === true) }
    const key = this.callKey(call)
    const old = this.calls.get(key)
    if (old) {
      next.safeOptions = old.safeOptions && next.safeOptions
      next.safePaths = next.safePaths.map((safe, index) => safe && old.safePaths[index])
    }
    this.calls.set(key, next)
  }

  private expression(node: Node, env: Environment): Fact {
    if (!node) return {}
    switch (node.type) {
      case 'Literal': {
        if (typeof node.value !== 'string') return {}
        return { text: node.value, prefix: node.value, safePath: excludesPhar(node.value) }
      }
      case 'Identifier': {
        const key = this.key(node)
        const known = env.get(key)
        if (known) return known
        // Deployment directory constants are accepted by convention; variables with the same spelling are not.
        if (key.startsWith('#') && (/^__(DIR|FILE)__$/.test(node.name) || /^[A-Z][A-Z0-9_]*_DIR$/.test(node.name))) {
          return { directory: true, safePath: true }
        }
        return {}
      }
      case 'MemberAccess': {
        this.expression(node.object, env)
        if (node.computed) this.expression(node.property, env)
        return env.get(this.key(node)) || {}
      }
      case 'ObjectExpression': {
        let safeOptions = false
        for (const property of node.properties || []) {
          this.expression(property.key, env)
          this.expression(property.value, env)
          if (
            property.type !== 'ObjectProperty' ||
            property.key?.type !== 'Literal' ||
            property.value?.type === 'SpreadElement'
          ) {
            safeOptions = false
          } else if (property.key.value === 'allowed_classes') {
            safeOptions = property.value?.type === 'Literal' && property.value.value === false
          }
        }
        return { safeOptions }
      }
      case 'AssignmentExpression': {
        const value = this.expression(node.right, env)
        if (node._meta?.byref || node._meta?.byRef || node.right?.type === 'ReferenceExpression') {
          const left = this.key(node.left)
          const right = this.key(node.right?.argument || node.right)
          if (left.startsWith('$') && right.startsWith('$')) {
            const group = [
              ...new Set([
                left,
                right,
                ...(env.get(`@${left}`)?.references || []),
                ...(env.get(`@${right}`)?.references || []),
              ]),
            ]
            for (const alias of group) env.set(`@${alias}`, { references: group })
          }
          this.invalidate(node.left, env)
          if (node.left?.type === 'Identifier' && node.right?.type === 'Identifier') {
            for (const alias of [left, ...(env.get(`@${left}`)?.references || [])]) env.set(alias, value)
          }
          return value
        }
        this.invalidate(node.left, env)
        if (node.operator !== '=') return {}
        if (node.left?.type === 'Identifier') {
          const key = this.key(node.left)
          for (const alias of [key, ...(env.get(`@${key}`)?.references || [])]) env.set(alias, value)
        }
        return value
      }
      case 'BinaryExpression': {
        const left = this.expression(node.left, env)
        if (['&&', 'and', '||', 'or', '??'].includes(node.operator)) {
          const rightEnv = clone(env)
          const isAnd = ['&&', 'and'].includes(node.operator)
          if (node.operator !== '??') {
            for (const key of this.refine(node.left, isAnd)) rightEnv.set(key, { ...rightEnv.get(key), safePath: true })
          }
          this.expression(node.right, rightEnv)
          const next = merge(env, rightEnv)
          env.clear()
          for (const [key, value] of next) env.set(key, value)
          return {}
        }
        const right = this.expression(node.right, env)
        // The PHP UAST normalizes string concatenation to '+'.
        if (!['+', '.'].includes(node.operator)) return {}
        const text = left.text !== undefined && right.text !== undefined ? left.text + right.text : undefined
        const prefix = left.text !== undefined ? left.text + (right.prefix || '') : left.prefix
        return { text, prefix, directory: left.directory, safePath: left.directory || excludesPhar(prefix) }
      }
      case 'ConditionalExpression': {
        this.expression(node.test, env)
        const a = clone(env)
        const b = clone(env)
        const first = this.expression(node.consequent, a)
        const second = this.expression(node.alternative || node.alternate, b)
        const merged = merge(a, b)
        env.clear()
        for (const [key, value] of merged) env.set(key, value)
        return { safeOptions: first.safeOptions && second.safeOptions, safePath: first.safePath && second.safePath }
      }
      case 'CallExpression': {
        this.expression(node.callee?.object, env)
        const args = (node.arguments || []).map((arg: Node) => this.expression(arg, env))
        const name = phpFunctionName(node)
        this.record(node, args)
        if (name === 'define' && args[0]?.text && node.arguments[1]) env.set(`#${args[0].text}`, args[1])
        if (name === 'preg_match') {
          for (const arg of (node.arguments || []).slice(2)) this.invalidate(arg, env)
        } else if (name === 'getimagesize') {
          this.invalidate(node.arguments?.[1], env)
        } else if (name === 'yaml_parse' || name === 'yaml_parse_file') {
          this.invalidate(node.arguments?.[2], env)
        } else if (!READ_ONLY_FUNCTIONS.has(name)) {
          // Unknown callees may accept references. A prior proof cannot survive such a write.
          for (const arg of node.arguments || []) this.invalidate(arg, env)
        }
        return name === 'basename' || name === 'realpath' ? { safePath: true, directory: name === 'realpath' } : {}
      }
      case 'UpdateExpression':
      case 'UnaryExpression': {
        this.expression(node.argument, env)
        if (['++', '--', '&'].includes(node.operator)) this.invalidate(node.argument, env)
        return {}
      }
      default:
        for (const child of children(node)) this.expression(child, env)
        return {}
    }
  }

  /** Values known wrapper-free on the selected branch. Logical combinations require dominance. */
  private refine(test: Node, truth: boolean): Set<string> {
    if (!test) return new Set()
    if (!this.isPureTest(test)) return new Set()
    if (test.type === 'UnaryExpression' && test.operator === '!') return this.refine(test.argument, !truth)
    if (test.type === 'BinaryExpression') {
      if (['&&', 'and', '||', 'or'].includes(test.operator)) {
        const a = this.refine(test.left, truth)
        const b = this.refine(test.right, truth)
        const isAnd = ['&&', 'and'].includes(test.operator)
        return isAnd === truth ? union(a, b) : intersection(a, b)
      }
      if (['===', '!=='].includes(test.operator)) {
        const literal = test.right?.type === 'Literal' ? test.right : test.left
        const expression = literal === test.right ? test.left : test.right
        if (literal?.type !== 'Literal') return new Set()
        const equal = test.operator === '===' ? truth : !truth
        if (literal.value === false) return this.searchIsAbsent(expression, equal)
        if (literal.value === true) return this.refine(expression, equal)
        if (literal.value === 1 && phpFunctionName(expression) === 'preg_match' && equal) {
          return this.allowlisted(expression)
        }
      }
    }
    if (test.type === 'CallExpression') {
      if (phpFunctionName(test) === 'preg_match' && truth) return this.allowlisted(test)
      if (phpFunctionName(test) === 'str_starts_with' && !truth) {
        const [path, prefix] = test.arguments || []
        if (phpFunctionName(path) === 'strtolower' && prefix?.value === 'phar://') {
          const key = this.key(path.arguments?.[0])
          return new Set(key ? [key] : [])
        }
      }
    }
    return new Set()
  }

  private isPureTest(node: Node): boolean {
    if (!node) return true
    if (['AssignmentExpression', 'UpdateExpression', 'NewExpression'].includes(node.type)) return false
    if (node.type === 'UnaryExpression' && ['++', '--', '&'].includes(node.operator)) return false
    if (node.type === 'CallExpression') {
      const name = phpFunctionName(node)
      if (!['stripos', 'strpos', 'str_starts_with', 'strtolower', 'preg_match', 'strlen'].includes(name)) return false
      if (name === 'preg_match' && node.arguments?.length > 2) return false
    }
    return children(node).every((child) => this.isPureTest(child))
  }

  private searchIsAbsent(call: Node, absent: boolean): Set<string> {
    if (!absent) return new Set()
    const name = phpFunctionName(call)
    if (!['stripos', 'strpos'].includes(name)) return this.refine(call, false)
    let [path, needle, offset] = call.arguments || []
    if (offset && !(offset.type === 'Literal' && offset.value === 0)) return new Set()
    const lowercased = phpFunctionName(path) === 'strtolower'
    if (lowercased) path = path.arguments?.[0]
    if (needle?.value !== '://' && !(needle?.value === 'phar://' && (name === 'stripos' || lowercased)))
      return new Set()
    const key = this.key(path)
    return new Set(key ? [key] : [])
  }

  private allowlisted(call: Node): Set<string> {
    const [pattern, path] = call.arguments || []
    const accepted = ['/^[a-zA-Z0-9._-]+$/', '/^[A-Za-z0-9._-]+$/', '/^[a-zA-Z0-9._-]+$/D', '/^[A-Za-z0-9._-]+$/D']
    const key = this.key(path)
    return new Set(key && accepted.includes(pattern?.value) ? [key] : [])
  }

  private branch(node: Node, env: Environment, facts: Set<string>): { env: Environment; terminated: boolean } {
    const branch = clone(env)
    for (const key of facts) branch.set(key, { ...branch.get(key), safePath: true })
    return { env: branch, terminated: this.statement(node, branch) }
  }

  private statement(node: Node, env: Environment): boolean {
    if (!node) return false
    switch (node.type) {
      case 'CompileUnit':
      case 'ScopedStatement':
      case 'BlockStatement':
        for (const child of node.body || []) if (this.statement(child, env)) return true
        return false
      case 'FunctionDefinition':
        this.statement(node.body, constants(env))
        return false
      case 'ClassDefinition': {
        const members = Array.isArray(node.body) ? node.body : node.body?.body || []
        const local = constants(env)
        for (const member of members) {
          if (member.type === 'VariableDeclaration' && member._meta?.constant) {
            const fact = this.expression(member.init, local)
            local.set(`#self[${JSON.stringify(member.id?.name)}]`, fact)
            local.set(`#${node.id?.name}[${JSON.stringify(member.id?.name)}]`, fact)
          }
        }
        for (const member of members) if (member.type === 'FunctionDefinition') this.statement(member, local)
        return false
      }
      case 'VariableDeclaration': {
        const value = this.expression(node.init, env)
        const key = node._meta?.constant ? `#${node.id?.name}` : this.key(node.id)
        this.invalidate(node.id, env)
        if (key) env.set(key, value)
        return false
      }
      case 'IfStatement': {
        this.expression(node.test, env)
        const yes = this.branch(node.consequent, env, this.refine(node.test, true))
        const no = this.branch(node.alternative || node.alternate, env, this.refine(node.test, false))
        const next = yes.terminated ? no.env : no.terminated ? yes.env : merge(yes.env, no.env)
        env.clear()
        for (const [key, value] of next) env.set(key, value)
        return yes.terminated && no.terminated
      }
      case 'ReturnStatement':
      case 'ThrowStatement':
        this.expression(node.argument, env)
        return true
      case 'ExpressionStatement':
      case 'CallExpression': {
        const expression = node.type === 'ExpressionStatement' ? node.expression : node
        this.expression(expression, env)
        return ['exit', 'die'].includes(phpFunctionName(expression))
      }
      default: {
        // Loops, exceptions, switches and other control constructs do not establish postconditions.
        // Start unknown paths without local proofs so a later iteration cannot reuse stale facts.
        const unknown = constants(env)
        for (const child of children(node)) this.statement(child, clone(unknown))
        const keep = constants(env)
        env.clear()
        for (const [key, value] of keep) env.set(key, value)
        return false
      }
    }
  }
}
