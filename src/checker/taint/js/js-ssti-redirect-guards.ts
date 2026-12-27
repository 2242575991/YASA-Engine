import { parse } from '@babel/parser'
import { VISITOR_KEYS } from '@babel/types'
import type * as t from '@babel/types'

export interface SinkRule {
  fsig: string
  args: string[]
  attribute: 'CWE-1336' | 'CWE-94' | 'CWE-601'
  guard: 'template' | 'code' | 'redirect' | 'header'
}

export interface GuardRules {
  sources: { TaintSource: Array<{ path: string }> }
  sinks: { FuncCallTaintSink: SinkRule[] }
}

export interface GuardFinding {
  node: t.Node
  source: t.Node
  rule: SinkRule
}

interface Value {
  sources: t.Node[]
  literal?: string | number | boolean | null
  path?: string
  entries?: Map<string, Value>
  collection?: 'object' | 'array' | 'Set' | 'Map'
  url?: { input: Value; base?: string }
  property?: { object: Value; name: string }
}

interface State {
  bindings: Map<string, Value>
  facts: Map<Value, Set<string>>
  invalid: Set<Value>
  writes: Map<Value, Map<string, Value>>
}

const blank = (): Value => ({ sources: [] })
const literal = (value: Value['literal']): Value => ({ sources: [], literal: value })
const fork = (state: State): State => ({
  bindings: new Map(state.bindings),
  facts: new Map([...state.facts].map(([value, facts]) => [value, new Set(facts)])),
  invalid: new Set(state.invalid),
  writes: new Map([...state.writes].map(([value, entries]) => [value, new Map(entries)])),
})

function memberName(node: t.MemberExpression | t.OptionalMemberExpression): string | undefined {
  if (!node.computed && node.property.type === 'Identifier') return node.property.name
  if (node.property.type === 'StringLiteral' || node.property.type === 'NumericLiteral')
    return String(node.property.value)
  return undefined
}

function unwrap(node: t.Node): t.Node {
  if (
    node.type === 'TSAsExpression' ||
    node.type === 'TSTypeAssertion' ||
    node.type === 'TSNonNullExpression' ||
    node.type === 'ParenthesizedExpression'
  ) {
    return unwrap(node.expression)
  }
  return node
}

function syntaxPath(node: t.Node): string | undefined {
  node = unwrap(node)
  if (node.type === 'Identifier') return node.name
  if (node.type === 'ThisExpression') return 'this'
  if (node.type === 'MemberExpression' || node.type === 'OptionalMemberExpression') {
    const name = memberName(node)
    const object = syntaxPath(node.object)
    if (name !== undefined && object) return `${object}.${name}`
  }
  return undefined
}

function fact(state: State, value: Value, name: string): void {
  const facts = state.facts.get(value) || new Set<string>()
  facts.add(name)
  state.facts.set(value, facts)
}

function has(state: State, value: Value, name: string): boolean {
  return !state.invalid.has(value) && Boolean(state.facts.get(value)?.has(name))
}

function constantStrings(value: Value, state: State): string[] | undefined {
  if (!value.collection || !value.entries || state.invalid.has(value)) return undefined
  const entries = [...value.entries.values()]
  return entries.every((item) => typeof item.literal === 'string')
    ? entries.map((item) => item.literal as string)
    : undefined
}

function constantObject(value: Value, state: State): boolean {
  return (
    value.collection === 'object' &&
    Boolean(value.entries) &&
    !state.invalid.has(value) &&
    [...value.entries!.values()].every((item) => item.literal !== undefined)
  )
}

function safeRedirectConstant(value: string): boolean {
  if (/[\\\r\n\t]/.test(value)) return false
  if (value.startsWith('/') && !value.startsWith('//')) return true
  try {
    return ['http:', 'https:'].includes(new URL(value).protocol)
  } catch {
    return false
  }
}

function safeOrigin(value: unknown): value is string {
  if (typeof value !== 'string') return false
  try {
    const url = new URL(value)
    return ['http:', 'https:'].includes(url.protocol) && url.origin === value
  } catch {
    return false
  }
}

/** A checker-local, intraprocedural abstract interpreter. It never executes scanned code. */
export function analyzeGuards(code: string, rules: GuardRules): GuardFinding[] {
  const ast = parse(code, {
    sourceType: 'unambiguous',
    plugins: ['typescript', 'jsx', 'decorators-legacy'],
    allowReturnOutsideFunction: true,
  })
  const findings = new Map<string, GuardFinding>()
  const unstable = new Set<string>()
  const aliases: Array<[string, string]> = []
  const readOnlyMethods = new Set(['has', 'includes', 'startsWith', 'endsWith', 'test', 'hasOwnProperty', 'get'])
  const pureStatics = new Set(['Object.hasOwn', 'Object.prototype.hasOwnProperty.call', 'Object.freeze'])

  // Captured const collections remain usable only when the complete file has no write/escape evidence.
  function collectEffects(node: t.Node): void {
    if (node.type === 'AssignmentExpression' || node.type === 'UpdateExpression') {
      const name = syntaxPath(node.type === 'AssignmentExpression' ? node.left : node.argument)
      if (name) unstable.add(name.split('.')[0])
    }
    if (node.type === 'VariableDeclarator' && node.id.type === 'Identifier' && node.init?.type === 'Identifier')
      aliases.push([node.id.name, node.init.name])
    if (node.type === 'CallExpression' || node.type === 'OptionalCallExpression') {
      const callee = unwrap(node.callee)
      const path = syntaxPath(callee)
      const known =
        pureStatics.has(path || '') ||
        ((callee.type === 'MemberExpression' || callee.type === 'OptionalMemberExpression') &&
          readOnlyMethods.has(memberName(callee) || ''))
      if (!known) {
        if (path?.includes('.')) unstable.add(path.split('.')[0])
        for (const argument of node.arguments) {
          const name = syntaxPath(argument)
          if (name) unstable.add(name.split('.')[0])
        }
      }
    }
    for (const key of VISITOR_KEYS[node.type] || []) {
      const child = (node as unknown as Record<string, unknown>)[key]
      if (Array.isArray(child))
        for (const item of child) {
          if (item?.type) collectEffects(item)
        }
      else if (child && typeof child === 'object' && 'type' in child) collectEffects(child as t.Node)
    }
  }
  collectEffects(ast.program)
  let changed = true
  while (changed) {
    changed = false
    for (const [a, b] of aliases) {
      if ((unstable.has(a) || unstable.has(b)) && !(unstable.has(a) && unstable.has(b))) {
        unstable.add(a)
        unstable.add(b)
        changed = true
      }
    }
  }

  function combine(values: Value[]): Value {
    return { sources: [...new Set(values.flatMap((value) => value.sources))] }
  }

  function joinValue(a: Value, b: Value, state: State, left: State, right: State): Value {
    if (a === b) return a
    if (a.literal !== undefined && a.literal === b.literal) return a
    const value = combine([a, b])
    const common = new Set([...(left.facts.get(a) || [])].filter((name) => has(right, b, name)))
    if (common.size) state.facts.set(value, common)
    return value
  }

  function merge(target: State, left: State, right: State): void {
    target.invalid = new Set([...left.invalid, ...right.invalid])
    target.facts = new Map()
    for (const [value, facts] of left.facts) {
      target.facts.set(value, new Set([...facts].filter((name) => has(right, value, name))))
    }
    target.writes = new Map()
    for (const object of new Set([...left.writes.keys(), ...right.writes.keys()])) {
      const entries = new Map<string, Value>()
      for (const key of new Set([
        ...(left.writes.get(object)?.keys() || []),
        ...(right.writes.get(object)?.keys() || []),
      ])) {
        entries.set(
          key,
          joinValue(
            left.writes.get(object)?.get(key) || object.entries?.get(key) || object,
            right.writes.get(object)?.get(key) || object.entries?.get(key) || object,
            target,
            left,
            right
          )
        )
      }
      target.writes.set(object, entries)
    }
    target.bindings = new Map(
      [...new Set([...left.bindings.keys(), ...right.bindings.keys()])].map((name) => [
        name,
        joinValue(left.bindings.get(name) || blank(), right.bindings.get(name) || blank(), target, left, right),
      ])
    )
  }

  function evaluate(node: t.Node | null | undefined, state: State): Value {
    if (!node) return blank()
    node = unwrap(node)
    switch (node.type) {
      case 'StringLiteral':
      case 'NumericLiteral':
      case 'BooleanLiteral':
        return literal(node.value)
      case 'NullLiteral':
        return literal(null)
      case 'Identifier':
        return state.bindings.get(node.name) || { sources: [], path: node.name }
      case 'ThisExpression':
        return { sources: [], path: 'this' }
      case 'MemberExpression':
      case 'OptionalMemberExpression': {
        const object = evaluate(node.object, state)
        const key = node.computed ? evaluate(node.property, state) : literal(memberName(node))
        const name =
          typeof key.literal === 'string' || typeof key.literal === 'number' ? String(key.literal) : undefined
        const path = object.path && name !== undefined ? `${object.path}.${name}` : undefined
        const writes = state.writes.get(object)
        if (name !== undefined && writes?.has(name) && !writes.has('*')) return writes.get(name)!
        if (
          path &&
          rules.sources.TaintSource.some((source) => path === source.path || path.startsWith(`${source.path}.`))
        ) {
          // Reuse member values within a state, but never across a source write.
          const cached = state.bindings.get(path)
          if (cached) return cached
          const value: Value = { sources: [node], path }
          state.bindings.set(path, value)
          return value
        }
        if (object.entries && !state.invalid.has(object)) {
          if (name !== undefined && object.entries.has(name)) return object.entries.get(name)!
          const constants = constantStrings(object, state)
          if (constants) {
            const value = blank()
            fact(state, value, 'template')
            if (constants.every(safeRedirectConstant)) fact(state, value, 'redirect')
            return value
          }
        }
        if (object.url && ['origin', 'hostname', 'protocol', 'href'].includes(name || '')) {
          const value: Value = { ...combine([object, ...(writes?.values() || [])]), property: { object, name: name! } }
          if (name === 'href' && has(state, object, 'redirect')) fact(state, value, 'redirect')
          return value
        }
        return { ...combine([object, key, ...(writes?.values() || [])]), path }
      }
      case 'TemplateLiteral': {
        const values = node.expressions.map((expression) => evaluate(expression, state))
        if (values.every((value) => value.literal !== undefined)) {
          return literal(
            node.quasis
              .map(
                (part, index) =>
                  (part.value.cooked || '') + (index < values.length ? String(values[index].literal) : '')
              )
              .join('')
          )
        }
        return combine(values)
      }
      case 'BinaryExpression': {
        const left = evaluate(node.left, state)
        const right = evaluate(node.right, state)
        if (node.operator === '+' && left.literal !== undefined && right.literal !== undefined) {
          return literal(String(left.literal) + String(right.literal))
        }
        return combine([left, right])
      }
      case 'LogicalExpression':
      case 'ConditionalExpression': {
        const yes = fork(state)
        const no = fork(state)
        const test = node.type === 'ConditionalExpression' ? node.test : node.left
        assume(test, true, yes)
        assume(test, false, no)
        const a = evaluate(
          node.type === 'ConditionalExpression' ? node.consequent : node.operator === '&&' ? node.right : node.left,
          yes
        )
        const b = evaluate(
          node.type === 'ConditionalExpression' ? node.alternate : node.operator === '&&' ? node.left : node.right,
          no
        )
        merge(state, yes, no)
        return joinValue(a, b, state, yes, no)
      }
      case 'ArrayExpression': {
        const entries = new Map<string, Value>()
        node.elements.forEach((element, index) => entries.set(String(index), evaluate(element, state)))
        return { ...combine([...entries.values()]), entries, collection: 'array' }
      }
      case 'ObjectExpression': {
        const entries = new Map<string, Value>()
        const values: Value[] = []
        let complete = true
        for (const property of node.properties) {
          if (property.type !== 'ObjectProperty') {
            if (property.type === 'SpreadElement') values.push(evaluate(property.argument, state))
            complete = false
            continue
          }
          const key = property.computed
            ? evaluate(property.key, state).literal
            : property.key.type === 'Identifier'
              ? property.key.name
              : property.key.type === 'StringLiteral'
                ? property.key.value
                : undefined
          const value = evaluate(property.value, state)
          values.push(value)
          if (typeof key === 'string') entries.set(key, value)
          else complete = false
        }
        return { ...combine(values), entries: complete ? entries : undefined, collection: 'object' }
      }
      case 'AssignmentExpression': {
        const right = evaluate(node.right, state)
        const value = node.operator === '=' ? right : combine([evaluate(node.left, state), right])
        assign(node.left, value, state)
        return value
      }
      case 'UpdateExpression': {
        const value = combine([evaluate(node.argument, state)])
        assign(node.argument, value, state)
        return value
      }
      case 'SequenceExpression': {
        let value = blank()
        for (const expression of node.expressions) value = evaluate(expression, state)
        return value
      }
      case 'AwaitExpression':
      case 'YieldExpression':
      case 'SpreadElement':
      case 'UnaryExpression':
        return evaluate(node.argument, state)
      case 'CallExpression':
      case 'OptionalCallExpression':
      case 'NewExpression':
        return call(node, state)
      case 'ArrowFunctionExpression':
      case 'FunctionExpression':
        scanFunction(node, state)
        return blank()
      default:
        return blank()
    }
  }

  function assign(node: t.Node, value: Value, state: State): void {
    node = unwrap(node)
    if (node.type === 'Identifier') {
      for (const name of state.bindings.keys()) if (name.startsWith(`${node.name}.`)) state.bindings.delete(name)
      state.bindings.set(node.name, value)
    } else if (node.type === 'MemberExpression' || node.type === 'OptionalMemberExpression') {
      const object = evaluate(node.object, state)
      const key = node.computed ? evaluate(node.property, state).literal : memberName(node)
      const writes = state.writes.get(object) || new Map<string, Value>()
      writes.set(typeof key === 'string' || typeof key === 'number' ? String(key) : '*', value)
      state.writes.set(object, writes)
      state.invalid.add(object)
      state.facts.delete(object)
      const path = syntaxPath(node)
      if (path) {
        for (const name of state.bindings.keys())
          if (name === path || name.startsWith(`${path}.`)) state.bindings.delete(name)
        state.bindings.set(path, value)
      }
    } else if (node.type === 'ObjectPattern') {
      for (const property of node.properties) {
        if (property.type === 'RestElement') assign(property.argument, value, state)
        else {
          const key =
            property.key.type === 'Identifier'
              ? property.key.name
              : property.key.type === 'StringLiteral'
                ? property.key.value
                : ''
          assign(
            property.value,
            value.entries?.get(key) || { ...value, path: value.path ? `${value.path}.${key}` : undefined },
            state
          )
        }
      }
    } else if (node.type === 'ArrayPattern') {
      node.elements.forEach((element, index) => {
        if (element) assign(element, value.entries?.get(String(index)) || value, state)
      })
    } else if (node.type === 'AssignmentPattern') assign(node.left, value, state)
    else if (node.type === 'RestElement') assign(node.argument, value, state)
  }

  function call(node: t.CallExpression | t.OptionalCallExpression | t.NewExpression, state: State): Value {
    const callee = evaluate(node.callee, state)
    const name = callee.path || syntaxPath(node.callee)
    const args = node.arguments.map((argument) => evaluate(argument, state))
    for (const rule of rules.sinks.FuncCallTaintSink.filter((sink) => sink.fsig === name)) {
      if (
        rule.guard === 'header' &&
        typeof args[0]?.literal === 'string' &&
        args[0].literal.toLowerCase() !== 'location'
      )
        continue
      const selected = rule.args.includes('*')
        ? args
        : rule.args.map(
            (index) => args[index === 'redirect' ? (typeof args[0]?.literal === 'number' ? 1 : 0) : Number(index)]
          )
      for (const value of selected) {
        if (
          !value?.sources.length ||
          has(state, value, rule.guard === 'code' ? 'template' : rule.guard === 'header' ? 'redirect' : rule.guard)
        )
          continue
        const key = `${node.start}:${rule.attribute}`
        if (!findings.has(key)) findings.set(key, { node, source: value.sources[0], rule })
      }
    }
    if (node.type === 'NewExpression' && name === 'URL' && !state.bindings.has('URL') && !unstable.has('URL')) {
      return {
        ...combine(args),
        url: { input: args[0] || blank(), base: typeof args[1]?.literal === 'string' ? args[1].literal : undefined },
      }
    }
    if (
      node.type === 'NewExpression' &&
      ['Set', 'Map'].includes(name || '') &&
      !state.bindings.has(name!) &&
      !unstable.has(name!)
    ) {
      const entries = args[0]?.entries
      if (name === 'Set') return { ...combine(args), entries, collection: 'Set' }
      const map = new Map<string, Value>()
      let complete = Boolean(entries)
      for (const pair of entries?.values() || []) {
        const key = pair.entries?.get('0')?.literal
        const value = pair.entries?.get('1')
        if (typeof key !== 'string' || !value) complete = false
        else map.set(key, value)
      }
      return { ...combine(args), entries: complete ? map : undefined, collection: 'Map' }
    }
    if ((name === 'require' || name === 'import') && typeof args[0]?.literal === 'string')
      return { sources: [], path: args[0].literal.replace(/^node:/, '') }
    if (
      pureStatics.has(name || '') &&
      name !== 'Object.freeze' &&
      !state.bindings.has('Object') &&
      !unstable.has('Object')
    )
      return blank()
    const member = unwrap(node.callee)
    let receiver = blank()
    if (member.type === 'MemberExpression' || member.type === 'OptionalMemberExpression') {
      const object = evaluate(member.object, state)
      receiver = object
      const method = memberName(member)
      if (method === 'get' && object.collection === 'Map' && !state.invalid.has(object)) {
        if (typeof args[0]?.literal === 'string' && object.entries?.has(args[0].literal))
          return object.entries.get(args[0].literal)!
        const constants = constantStrings(object, state)
        if (constants) {
          const value = blank()
          fact(state, value, 'template')
          if (constants.every(safeRedirectConstant)) fact(state, value, 'redirect')
          return value
        }
      }
      if (method === 'freeze' && name === 'Object.freeze' && !state.bindings.has('Object')) return args[0] || blank()
      const readOnly = readOnlyMethods.has(method || '')
      if (!readOnly && (object.collection || object.url)) {
        state.invalid.add(object)
        state.facts.delete(object)
        const writes = state.writes.get(object) || new Map<string, Value>()
        writes.set('*', combine([object, ...args]))
        state.writes.set(object, writes)
      }
    }
    // Escaped mutable allowlists/URL objects cannot justify subsequent suppression.
    for (const argument of args) if (argument.collection || argument.url) state.invalid.add(argument)
    return combine([receiver, ...(state.writes.get(receiver)?.values() || []), ...args])
  }

  function proveUrl(state: State, url: Value): void {
    if (!url.url || state.invalid.has(url)) return
    if (has(state, url, 'origin') || (has(state, url, 'hostname') && has(state, url, 'protocol'))) {
      fact(state, url, 'redirect')
      fact(state, url.url.input, 'redirect')
    }
  }

  function assume(node: t.Node, truth: boolean, state: State): void {
    node = unwrap(node)
    if (node.type === 'UnaryExpression' && node.operator === '!') return assume(node.argument, !truth, state)
    if (node.type === 'LogicalExpression') {
      if ((node.operator === '&&' && truth) || (node.operator === '||' && !truth)) {
        assume(node.left, truth, state)
        assume(node.right, truth, state)
      } else {
        const left = fork(state)
        const right = fork(state)
        assume(node.left, truth, left)
        assume(node.left, !truth, right)
        assume(node.right, truth, right)
        merge(state, left, right)
      }
      return
    }
    if (node.type === 'BinaryExpression' && ['===', '!=='].includes(node.operator)) {
      if (truth !== (node.operator === '===')) return
      const a = evaluate(node.left, state)
      const b = evaluate(node.right, state)
      const value = a.property ? a : b
      const expected = a.property ? b : a
      if (!value.property) return
      const { object: url, name } = value.property
      if (!url.url || state.invalid.has(url)) return
      if (name === 'origin' && safeOrigin(expected.literal)) fact(state, url, 'origin')
      if (name === 'protocol' && ['http:', 'https:'].includes(String(expected.literal))) fact(state, url, 'protocol')
      proveUrl(state, url)
      return
    }
    if (node.type !== 'CallExpression' && node.type !== 'OptionalCallExpression') return
    const member = unwrap(node.callee)
    if (member.type !== 'MemberExpression' && member.type !== 'OptionalMemberExpression') return
    const method = memberName(member)
    const object = evaluate(member.object, state)
    const arg = evaluate(node.arguments[0], state)
    if (method === 'startsWith' && arg.literal === '/' && truth) fact(state, object, 'slash')
    if (method === 'startsWith' && arg.literal === '//' && !truth) fact(state, object, 'no-double-slash')
    if (method === 'includes' && !truth && ['\\', '\r', '\n'].includes(String(arg.literal)))
      fact(state, object, `no-${String(arg.literal)}`)
    if (['slash', 'no-double-slash', 'no-\\', 'no-\r', 'no-\n'].every((name) => has(state, object, name)))
      fact(state, object, 'redirect')
    if (truth && method === 'test' && member.object.type === 'RegExpLiteral') {
      // Recognize only a closed, non-stateful grammar, including a true end-of-input assertion.
      // /^\/[a-zA-Z0-9._/-]*$/ admits //host and a final newline and is intentionally excluded.
      if (!member.object.flags && member.object.pattern === '^\\/(?!\\/)[a-zA-Z0-9._/-]*$(?![\\s\\S])')
        fact(state, arg, 'redirect')
    }
    if (!truth || state.invalid.has(object)) return
    const constants = constantStrings(object, state)
    const membership =
      (method === 'has' && object.collection === 'Set') || (method === 'includes' && object.collection === 'array')
    if (membership && constants) {
      fact(state, arg, 'template')
      if (constants.every(safeRedirectConstant)) fact(state, arg, 'redirect')
      if (arg.property) {
        const { object: url, name } = arg.property
        if (name === 'hostname' && constants.every((host) => /^[a-zA-Z0-9.-]+$/.test(host) && host.length > 0))
          fact(state, url, 'hostname')
        if (name === 'protocol' && constants.every((protocol) => ['http:', 'https:'].includes(protocol)))
          fact(state, url, 'protocol')
        proveUrl(state, url)
      }
    }
    if (method === 'hasOwnProperty' && constantObject(object, state) && !object.entries!.has('hasOwnProperty')) {
      fact(state, arg, 'template')
      if ([...object.entries!.keys()].every(safeRedirectConstant)) fact(state, arg, 'redirect')
    }
    const calleePath = syntaxPath(node.callee)
    if (
      ['Object.hasOwn', 'Object.prototype.hasOwnProperty.call'].includes(calleePath || '') &&
      !state.bindings.has('Object') &&
      !unstable.has('Object')
    ) {
      const table = evaluate(node.arguments[0], state)
      const key = evaluate(node.arguments[1], state)
      if (constantObject(table, state)) {
        fact(state, key, 'template')
        if ([...table.entries!.keys()].every(safeRedirectConstant)) fact(state, key, 'redirect')
      }
    }
  }

  function scanFunction(node: t.Function, outer: State): void {
    const state = fork(outer)
    // A closure can run after captured values have changed; do not import guard facts.
    state.facts.clear()
    for (const [name, value] of state.bindings)
      if (value.url || (value.collection && unstable.has(name))) state.invalid.add(value)
    for (const param of node.params) {
      assign(param, { sources: [], path: param.type === 'Identifier' ? param.name : undefined }, state)
    }
    if (node.body.type === 'BlockStatement') statements(node.body.body, state)
    else evaluate(node.body, state)
  }

  function statements(nodes: t.Statement[], state: State): boolean {
    // Function declarations are hoisted; a locally declared URL/Set/Map is not an intrinsic.
    for (const node of nodes) {
      const declaration =
        node.type === 'ExportNamedDeclaration' || node.type === 'ExportDefaultDeclaration' ? node.declaration : node
      if ((declaration?.type === 'FunctionDeclaration' || declaration?.type === 'ClassDeclaration') && declaration.id)
        state.bindings.set(declaration.id.name, blank())
    }
    for (const node of nodes) if (!statement(node, state)) return false
    return true
  }

  function statement(node: t.Statement, state: State): boolean {
    switch (node.type) {
      case 'VariableDeclaration':
        for (const declaration of node.declarations) assign(declaration.id, evaluate(declaration.init, state), state)
        return true
      case 'ExpressionStatement':
        evaluate(node.expression, state)
        return true
      case 'ReturnStatement':
      case 'ThrowStatement':
        evaluate(node.argument, state)
        return false
      case 'BlockStatement': {
        const bindings = new Map(state.bindings)
        const declared = node.body.flatMap((child) =>
          child.type === 'VariableDeclaration' && child.kind !== 'var'
            ? child.declarations.flatMap((declaration) => bindingNames(declaration.id))
            : (child.type === 'FunctionDeclaration' || child.type === 'ClassDeclaration') && child.id
              ? [child.id.name]
              : []
        )
        const alive = statements(node.body, state)
        for (const name of declared) {
          if (bindings.has(name)) state.bindings.set(name, bindings.get(name)!)
          else state.bindings.delete(name)
        }
        return alive
      }
      case 'IfStatement': {
        evaluate(node.test, state)
        const yes = fork(state)
        const no = fork(state)
        assume(node.test, true, yes)
        assume(node.test, false, no)
        const yesAlive = statement(node.consequent, yes)
        const noAlive = node.alternate ? statement(node.alternate, no) : true
        if (yesAlive && noAlive) merge(state, yes, no)
        else if (yesAlive || noAlive) Object.assign(state, yesAlive ? yes : no)
        return yesAlive || noAlive
      }
      case 'SwitchStatement': {
        const discriminant = evaluate(node.discriminant, state)
        const branches: State[] = []
        for (let index = 0; index < node.cases.length; index++) {
          const branch = fork(state)
          const test = node.cases[index].test
          if (test) {
            const value = evaluate(test, branch)
            if (typeof value.literal === 'string') {
              fact(branch, discriminant, 'template')
              if (safeRedirectConstant(value.literal)) fact(branch, discriminant, 'redirect')
            }
          }
          let alive = true
          let stopped = false
          for (let tail = index; tail < node.cases.length && alive && !stopped; tail++) {
            for (const child of node.cases[tail].consequent) {
              if (child.type === 'BreakStatement') {
                stopped = true
                break
              }
              if (!(alive = statement(child, branch))) break
            }
          }
          if (alive) branches.push(branch)
        }
        if (!node.cases.some((item) => !item.test)) branches.push(fork(state))
        if (!branches.length) return false
        Object.assign(state, branches[0])
        for (const branch of branches.slice(1)) merge(state, fork(state), branch)
        return true
      }
      case 'FunctionDeclaration':
        scanFunction(node, state)
        return true
      case 'ExportNamedDeclaration':
      case 'ExportDefaultDeclaration':
        if (node.declaration) {
          if (node.declaration.type.endsWith('Declaration')) statement(node.declaration as t.Statement, state)
          else evaluate(node.declaration, state)
        }
        return true
      case 'ImportDeclaration':
        for (const specifier of node.specifiers)
          state.bindings.set(specifier.local.name, {
            sources: [],
            path: (specifier.type === 'ImportSpecifier'
              ? `${node.source.value}.${specifier.imported.type === 'Identifier' ? specifier.imported.name : specifier.imported.value}`
              : node.source.value
            ).replace(/^node:/, ''),
          })
        return true
      case 'WhileStatement':
      case 'DoWhileStatement':
      case 'ForStatement':
      case 'ForInStatement':
      case 'ForOfStatement': {
        // Join zero/one iteration, then recheck with widened values: guards cannot survive a back edge.
        if (node.type === 'ForStatement' && node.init) {
          if (node.init.type === 'VariableDeclaration') statement(node.init, state)
          else evaluate(node.init, state)
        }
        const before = fork(state)
        const iteration = fork(state)
        iteration.facts.clear()
        if ('test' in node && node.test) evaluate(node.test, iteration)
        if ('right' in node) {
          const input = evaluate(node.right, iteration)
          if (node.left.type === 'VariableDeclaration')
            for (const declaration of node.left.declarations) assign(declaration.id, combine([input]), iteration)
          else assign(node.left, combine([input]), iteration)
        }
        statement(node.body, iteration)
        if (node.type === 'ForStatement') evaluate(node.update, iteration)
        merge(state, before, iteration)
        state.facts.clear()
        statement(node.body, fork(state))
        return true
      }
      case 'TryStatement': {
        const attempted = fork(state)
        const caught = fork(state)
        statement(node.block, attempted)
        caught.facts.clear()
        if (node.handler) statement(node.handler.body, caught)
        merge(state, attempted, caught)
        if (node.finalizer) statement(node.finalizer, state)
        return true
      }
      case 'LabeledStatement':
        return statement(node.body, state)
      case 'ClassDeclaration':
        for (const element of node.body.body) {
          if (element.type === 'ClassMethod' || element.type === 'ClassPrivateMethod') scanFunction(element, state)
          else if (element.type === 'ClassProperty' && element.value) evaluate(element.value, state)
        }
        return true
      default:
        return true
    }
  }

  function bindingNames(node: t.Node): string[] {
    if (node.type === 'Identifier') return [node.name]
    if (node.type === 'ObjectPattern')
      return node.properties.flatMap((property) =>
        bindingNames(property.type === 'RestElement' ? property.argument : property.value)
      )
    if (node.type === 'ArrayPattern') return node.elements.flatMap((element) => (element ? bindingNames(element) : []))
    if (node.type === 'AssignmentPattern') return bindingNames(node.left)
    if (node.type === 'RestElement') return bindingNames(node.argument)
    return []
  }

  statements(ast.program.body, { bindings: new Map(), facts: new Map(), invalid: new Set(), writes: new Map() })
  return [...findings.values()]
}
