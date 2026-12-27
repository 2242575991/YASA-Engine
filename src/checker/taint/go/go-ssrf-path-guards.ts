/** Small, fail-closed Go UAST interpreter used only for sink-local guard proofs. */
export interface GoGuardNode {
  type?: string
  [key: string]: any
}

export type GoGuardKind = 'ssrf' | 'path'

interface GuardValue {
  key: string
  kind: string
  text?: string
  args?: GuardValue[]
  entries?: Array<[string, boolean]>
  fallible?: boolean
}

interface GuardState {
  env: Map<string, GuardValue>
  facts: Set<string>
  invalid: Set<string>
}

const PACKAGES: Record<string, string> = {
  http: 'net/http',
  url: 'net/url',
  net: 'net',
  os: 'os',
  ioutil: 'io/ioutil',
  filepath: 'path/filepath',
  strings: 'strings',
  regexp: 'regexp',
}
const IP_CHECKS = ['IsPrivate', 'IsLoopback', 'IsLinkLocalUnicast', 'IsUnspecified']

function literal(node: GoGuardNode | undefined): string | undefined {
  if (node?.type !== 'Literal' || typeof node.value !== 'string') return undefined
  if (node.value.startsWith('"') && node.value.endsWith('"')) {
    try {
      return JSON.parse(node.value)
    } catch {
      return undefined
    }
  }
  if (node.value.startsWith('`') && node.value.endsWith('`')) return node.value.slice(1, -1)
  return node.value
}

function children(node: GoGuardNode): GoGuardNode[] {
  const result: GoGuardNode[] = []
  for (const [key, value] of Object.entries(node)) {
    if (['parent', 'loc', '_meta'].includes(key) || key.startsWith('_')) continue
    for (const child of Array.isArray(value) ? value : [value]) {
      if (child && typeof child === 'object' && typeof child.type === 'string') result.push(child)
    }
  }
  return result
}

/** Resolve aliases from UAST imports without relying on source-text matching. */
export function goPackageAliases(node?: GoGuardNode): Map<string, string> {
  const aliases = new Map(Object.entries(PACKAGES))
  let root = node
  const seen = new Set<GoGuardNode>()
  while (root?.parent && !seen.has(root.parent)) {
    seen.add(root)
    root = root.parent
  }
  function visit(current?: GoGuardNode): void {
    if (!current || current.type === 'FunctionDefinition') return
    if (current.type === 'ImportExpression') {
      const from = literal(current.from)
      const name = current.local?.name || from?.split('/').pop()
      if (from && name && name !== '.' && name !== '_') aliases.set(name, from)
    }
    for (const child of children(current)) visit(child)
  }
  visit(root)
  return aliases
}

export function goQualifiedCall(node: GoGuardNode, aliases = goPackageAliases(node)): string | undefined {
  const callee = node.callee
  if (callee?.type !== 'MemberAccess' || callee.computed || callee.object?.type !== 'Identifier') return undefined
  const pkg = aliases.get(callee.object.name)
  return pkg ? `${pkg}.${callee.property?.name}` : undefined
}

function copy(state: GuardState): GuardState {
  return {
    env: new Map(state.env),
    facts: new Set(state.facts),
    invalid: new Set(state.invalid),
  }
}

function hostConstant(text: string | undefined): boolean {
  return !!text && /^[a-z0-9]+(?:[.-][a-z0-9]+)*$/i.test(text)
}

function filenameConstant(text: string | undefined): boolean {
  return !!text && text !== '.' && text !== '..' && /^[\w.-]+$/.test(text)
}

/** Recognize a deliberately limited, separator-free RE2 whitelist grammar. */
export function isStrictFilenameRegex(pattern: string): boolean {
  if (!pattern.startsWith('^') || !pattern.endsWith('$')) return false
  let rest = pattern.slice(1, -1)
  if (!rest) return false
  while (rest) {
    if (rest.startsWith('[')) {
      const end = rest.indexOf(']')
      if (end < 2) return false
      let chars = rest.slice(1, end)
      chars = chars.replace(/A-Z|a-z|0-9/g, '')
      if (!/^[A-Za-z0-9_.-]*$/.test(chars)) return false
      // A hyphen in the middle could introduce a range containing separators.
      if (chars.slice(1, -1).includes('-')) return false
      rest = rest.slice(end + 1)
    } else if (rest.startsWith('\\.')) {
      rest = rest.slice(2)
    } else if (/^[A-Za-z0-9_-]/.test(rest)) {
      rest = rest.slice(1)
    } else return false
    const quantifier = rest.match(/^(?:[+*?]|\{\d+(?:,\d*)?\})/)
    if (quantifier) rest = rest.slice(quantifier[0].length)
  }
  try {
    const regex = new RegExp(pattern)
    return !regex.test('.') && !regex.test('..')
  } catch {
    return false
  }
}

/**
 * Prove the selected argument safe on every syntactic path reaching this call.
 * Unknown control flow and budget exhaustion keep the finding. No locations,
 * comments, stringified code, or analyzer branch visitation order are trusted.
 */
export function isGoSinkGuarded(
  sink: GoGuardNode,
  argumentIndex: number,
  kind: GoGuardKind,
  functionNode?: GoGuardNode
): boolean {
  const ids = new WeakMap<GoGuardNode, number>()
  let serial = 0
  let steps = 0
  let exhausted = false
  const outcomes: boolean[] = []
  const aliases = goPackageAliases(sink)
  const initial: GuardState = {
    env: new Map([...aliases].map(([name, pkg]) => [name, { key: `package:${pkg}`, kind: 'package', text: pkg }])),
    facts: new Set(),
    invalid: new Set(),
  }
  function id(node: GoGuardNode): string {
    if (!ids.has(node)) ids.set(node, ++serial)
    return `node:${ids.get(node)}`
  }
  function value(key: string, valueKind = 'unknown', args?: GuardValue[], text?: string): GuardValue {
    return { key, kind: valueKind, args, text }
  }
  function constant(text: string): GuardValue {
    return value(`constant:${JSON.stringify(text)}`, 'constant', undefined, text)
  }
  function name(node: GoGuardNode, state: GuardState): string | undefined {
    const callee = node.callee
    if (callee?.type !== 'MemberAccess' || callee.computed) return undefined
    const object = evaluate(callee.object, state)
    return object.kind === 'package' ? `${object.text}.${callee.property?.name}` : undefined
  }
  function evaluate(node: GoGuardNode | undefined, state: GuardState): GuardValue {
    if (!node) return value('missing')
    const key = id(node)
    if (node.type === 'Identifier') {
      return state.env.get(node.name) || value(`input:${node.name}`)
    }
    if (node.type === 'Literal') {
      const text = literal(node)
      return text === undefined
        ? value(key, node.value === null ? 'nil' : 'literal', undefined, String(node.value))
        : constant(text)
    }
    if (node.type === 'BinaryExpression' && node.operator === '+') {
      const args = [evaluate(node.left, state), evaluate(node.right, state)]
      if (args.every((arg) => arg.kind === 'constant')) return constant(args.map((arg) => arg.text).join(''))
      return value(
        key,
        'concat',
        args.flatMap((arg) => (arg.kind === 'concat' ? arg.args! : [arg]))
      )
    }
    if (node.type === 'MemberAccess') {
      const object = evaluate(node.object, state)
      if (node.computed) {
        const index = evaluate(node.property, state).text
        if (
          ['url', 'normalized', 'relative', 'regex-test', 'request'].includes(object.kind) &&
          ['0', '1'].includes(index || '')
        )
          return index === '0' ? object : value(`${object.key}:error`, 'error', [object])
        return value(key, 'lookup', [object, evaluate(node.property, state)])
      }
      if (object.kind === 'package' && object.text === 'path/filepath' && node.property?.name === 'Separator')
        return value('separator', 'separator')
      if (object.kind === 'url' && !state.invalid.has(object.key)) {
        if (node.property?.name === 'Scheme') return value(`${object.key}:scheme`, 'scheme', [object])
        if (node.property?.name === 'Host') return value(`${object.key}:host`, 'host', [object])
      }
      return value(`${object.key}.${node.property?.name}`)
    }
    if (node.type === 'CallExpression') {
      const callName = name(node, state)
      const args = (node.arguments || []).map((arg: GoGuardNode) => evaluate(arg, state))
      if (node.callee?.type === 'Identifier' && node.callee.name === 'string' && args[0]?.kind === 'separator')
        return args[0]
      if (callName === 'net/url.Parse') return value(key, 'url', args)
      if (['net/url.PathEscape', 'net/url.QueryEscape'].includes(callName || ''))
        return value(key, 'escaped', args, callName)
      if (['path/filepath.Clean', 'path/filepath.Abs', 'path/filepath.Join'].includes(callName || ''))
        return { ...value(key, 'normalized', args), fallible: callName === 'path/filepath.Abs' }
      if (callName === 'path/filepath.Base') return value(key, 'basename', args)
      if (callName === 'path/filepath.Rel') return value(key, 'relative', args)
      if (callName === 'net.ParseIP') return value(key, 'ip', args)
      if (callName === 'regexp.MustCompile') return value(key, 'regex', args)
      if (callName === 'regexp.MatchString') return value(key, 'regex-test', args)
      if (callName === 'net/http.NewRequest') return value(key, 'request', [args[1]])
      if (callName === 'net/http.NewRequestWithContext') return value(key, 'request', [args[2]])
      const object = evaluate(node.callee?.object, state)
      if (object.kind === 'url' && !state.invalid.has(object.key)) {
        if (node.callee?.property?.name === 'Hostname') return value(`${object.key}:host`, 'host', [object])
        if (node.callee?.property?.name === 'String') return value(key, 'url-text', [object])
      }
      return value(key)
    }
    if (node.type === 'ObjectExpression') {
      const entries: Array<[string, boolean]> = []
      for (const prop of node.properties || []) {
        const text = literal(prop.key)
        const bool = prop.value?.value
        if (prop.type !== 'ObjectProperty' || text === undefined || ![true, false, 'true', 'false'].includes(bool))
          return value(key)
        entries.push([text, bool === true || bool === 'true'])
      }
      return { key, kind: 'allowlist', entries }
    }
    return value(key)
  }
  function fact(state: GuardState, subject: GuardValue, label: string): void {
    state.facts.add(`${subject.key}|${label}`)
  }
  function has(state: GuardState, subject: GuardValue, label: string): boolean {
    return state.facts.has(`${subject.key}|${label}`)
  }
  function equality(a: GuardValue, b: GuardValue, truth: boolean, state: GuardState): void {
    if (a.kind === 'constant' || a.kind === 'nil' || a.key === 'input:nil' || a.text === 'nil') {
      ;[a, b] = [b, a]
    }
    if (truth && b.kind === 'constant') {
      if (a.kind === 'scheme' && ['http', 'https'].includes(b.text || '')) fact(state, a.args![0], 'scheme')
      if (a.kind === 'host' && hostConstant(b.text)) fact(state, a.args![0], 'host')
      if (a.kind === 'basename' && filenameConstant(b.text)) fact(state, a, 'filename')
    }
    if (!truth && (b.kind === 'nil' || b.key === 'input:nil')) fact(state, a, 'non-nil')
    if (truth && (b.kind === 'nil' || b.key === 'input:nil') && a.kind === 'error') fact(state, a.args![0], 'success')
  }
  function boundary(prefix: GuardValue): boolean {
    if (prefix.kind === 'constant')
      return /^(?:\/|[A-Za-z]:[\\/])/.test(prefix.text || '') && /[\\/]$/.test(prefix.text || '')
    const parts = prefix.kind === 'concat' ? prefix.args! : []
    if (parts.length !== 2 || parts[1].kind !== 'separator') return false
    return parts[0].kind === 'constant' && /^(?:\/|[A-Za-z]:[\\/])/.test(parts[0].text || '')
  }
  function assume(node: GoGuardNode | undefined, truth: boolean, state: GuardState): void {
    if (!node) return
    if (node.type === 'UnaryExpression' && node.operator === '!') return assume(node.argument, !truth, state)
    if (node.type === 'BinaryExpression') {
      if (['&&', '||'].includes(node.operator)) {
        const both = (node.operator === '&&') === truth
        if (both) {
          assume(node.left, truth, state)
          assume(node.right, truth, state)
        } else {
          const left = copy(state)
          const right = copy(state)
          assume(node.left, truth, left)
          assume(node.right, truth, right)
          state.facts = new Set([...left.facts].filter((entry) => right.facts.has(entry)))
        }
        return
      }
      if (['==', '!='].includes(node.operator)) {
        const a = evaluate(node.left, state)
        const b = evaluate(node.right, state)
        const equal = (node.operator === '==') === truth
        // Boolean map lookups may be compared explicitly to true/false.
        if (['true', 'false'].includes(b.text || '')) {
          assume(node.left, equal === (b.text === 'true'), state)
        } else equality(a, b, equal, state)
      }
      return
    }
    const result = evaluate(node, state)
    if (result.kind === 'regex-test' && truth) {
      const [pattern, filename] = result.args!
      if (pattern.kind === 'constant' && filename.kind === 'basename' && isStrictFilenameRegex(pattern.text!))
        fact(state, filename, 'filename')
    }
    if (result.kind === 'lookup' && truth) {
      const [list, item] = result.args!
      const accepted = list.entries?.filter(([, allowed]) => allowed).map(([text]) => text)
      if (list.kind === 'allowlist' && !state.invalid.has(list.key) && accepted?.length) {
        if (item.kind === 'host' && accepted.every(hostConstant)) fact(state, item.args![0], 'host')
        if (item.kind === 'basename' && accepted.every(filenameConstant)) fact(state, item, 'filename')
      }
      return
    }
    if (node.type !== 'CallExpression') return
    const callName = name(node, state)
    const args = (node.arguments || []).map((arg: GoGuardNode) => evaluate(arg, state))
    if (callName === 'strings.HasPrefix') {
      if (truth && args[0]?.kind === 'normalized' && boundary(args[1])) fact(state, args[0], 'confined')
      if (!truth && args[0]?.kind === 'relative' && args[1]?.text === '..') fact(state, args[0], 'not-parent')
    }
    if (callName === 'path/filepath.IsAbs' && !truth && args[0]?.kind === 'relative')
      fact(state, args[0], 'not-absolute')
    const object = evaluate(node.callee?.object, state)
    const method = node.callee?.property?.name
    if (object.kind === 'ip' && IP_CHECKS.includes(method) && !truth) fact(state, object, method)
    let regex: GuardValue | undefined
    let filename: GuardValue | undefined
    if (callName === 'regexp.MatchString') [regex, filename] = args
    if (object.kind === 'regex' && !state.invalid.has(object.key) && method === 'MatchString') {
      regex = object.args?.[0]
      filename = args[0]
    }
    if (truth && regex?.kind === 'constant' && filename?.kind === 'basename' && isStrictFilenameRegex(regex.text!))
      fact(state, filename, 'filename')
  }
  function fixedEscapedURL(subject: GuardValue): boolean {
    if (subject.kind !== 'concat') return false
    const parts = subject.args!
    let prefix = ''
    let dynamic = false
    for (const part of parts) {
      if (part.kind === 'constant') {
        prefix += part.text
        continue
      }
      if (part.kind !== 'escaped' || !/^https?:\/\/[^/?#]+[/?]/.test(prefix) || prefix.includes('#')) return false
      try {
        const parsed = new URL(prefix)
        if (!parsed.hostname || !['http:', 'https:'].includes(parsed.protocol)) return false
      } catch {
        return false
      }
      const query = prefix.includes('?')
      if (part.text !== (query ? 'net/url.QueryEscape' : 'net/url.PathEscape')) return false
      dynamic = true
    }
    return dynamic
  }
  function safe(subject: GuardValue, state: GuardState): boolean {
    if (state.invalid.has(subject.key)) return false
    if (kind === 'path') {
      if (subject.kind === 'basename' && has(state, subject, 'filename')) return true
      if (
        subject.kind === 'normalized' &&
        has(state, subject, 'confined') &&
        (!subject.fallible || has(state, subject, 'success'))
      )
        return true
      if (
        subject.kind === 'normalized' &&
        subject.args?.length === 2 &&
        subject.args[0].kind === 'constant' &&
        subject.args[1].kind === 'basename' &&
        has(state, subject.args[1], 'filename')
      )
        return true
      for (const relative of state.env.values()) {
        if (
          relative.kind === 'relative' &&
          relative.args?.[1].key === subject.key &&
          relative.args[0].kind === 'constant' &&
          /^(?:\/|[A-Za-z]:[\\/])/.test(relative.args[0].text || '') &&
          has(state, relative, 'not-parent') &&
          has(state, relative, 'not-absolute') &&
          has(state, relative, 'success')
        )
          return true
      }
      return false
    }
    if (subject.kind === 'request' || subject.kind === 'url-text') return safe(subject.args![0], state)
    if (fixedEscapedURL(subject)) return true
    for (const parsed of state.env.values()) {
      if (parsed.kind !== 'url' || state.invalid.has(parsed.key)) continue
      if (subject.key !== parsed.key && subject.key !== parsed.args?.[0].key) continue
      if (has(state, parsed, 'scheme') && has(state, parsed, 'host')) return true
      for (const ip of state.env.values()) {
        if (
          ip.kind === 'ip' &&
          ip.args?.[0].kind === 'host' &&
          ip.args[0].args?.[0].key === parsed.key &&
          has(state, ip, 'non-nil') &&
          IP_CHECKS.every((check) => has(state, ip, check))
        )
          return true
      }
    }
    return false
  }
  function invalidate(state: GuardState): void {
    state.facts.clear()
    for (const item of state.env.values()) {
      if (['url', 'allowlist', 'ip', 'request', 'regex'].includes(item.kind)) state.invalid.add(item.key)
    }
  }
  function assign(left: GoGuardNode, right: GuardValue, state: GuardState): void {
    if (left.type === 'Identifier') state.env.set(left.name, right)
    else invalidate(state)
  }
  function same(node: GoGuardNode): boolean {
    return node === sink
  }
  function expression(node: GoGuardNode | undefined, state: GuardState): void {
    if (!node || node.type === 'FunctionDefinition') return
    if (++steps > 10000) {
      exhausted = true
      return
    }
    if (node.type === 'Sequence') {
      for (const item of node.expressions || []) expression(item, state)
      return
    }
    if (node.type === 'VariableDeclaration' || node.type === 'AssignmentExpression') {
      const left = node.id || node.left
      const right = node.init || node.right
      expression(right, state)
      const result = evaluate(right, state)
      if (left?.type === 'TupleExpression') {
        left.elements.forEach((item: GoGuardNode, index: number) =>
          assign(item, index === 0 ? result : value(`${result.key}:error`, 'error', [result]), state)
        )
      } else if (left)
        assign(left, node.operator && !['=', ':='].includes(node.operator) ? value(id(node)) : result, state)
      return
    }
    if (['DeferStatement', 'GoStatement'].includes(node.type || '')) {
      outcomes.push(false)
      invalidate(state)
      return
    }
    for (const child of children(node)) expression(child, state)
    if (same(node)) outcomes.push(safe(evaluate(node.arguments?.[argumentIndex], state), state))
    if (node.type === 'CallExpression' && !same(node)) {
      const callName = name(node, state)
      const object = evaluate(node.callee?.object, state)
      const pure =
        callName &&
        /^(?:net\/url\.(?:Parse|PathEscape|QueryEscape)|net\/http\.(?:NewRequest|NewRequestWithContext)|path\/filepath\.(?:Clean|Abs|Join|Base|Rel|IsAbs)|strings\.(?:HasPrefix|Contains|ReplaceAll)|regexp\.(?:MatchString|MustCompile)|net\.ParseIP)$/.test(
          callName
        )
      const method = node.callee?.property?.name
      const pureMethod =
        (object.kind === 'url' && ['Hostname', 'String'].includes(method)) ||
        (object.kind === 'ip' && IP_CHECKS.includes(method)) ||
        (object.kind === 'regex' && method === 'MatchString')
      if (!pure && !pureMethod && !(node.callee?.name === 'string')) invalidate(state)
    }
  }
  function declared(node: GoGuardNode): string[] {
    if (node.type === 'VariableDeclaration') {
      const ids = node.id?.type === 'TupleExpression' ? node.id.elements : [node.id]
      return ids.filter((item: GoGuardNode) => item?.type === 'Identifier').map((item: GoGuardNode) => item.name)
    }
    if (node.type === 'Sequence') return (node.expressions || []).flatMap(declared)
    return []
  }
  function block(node: GoGuardNode | GoGuardNode[] | undefined, states: GuardState[]): GuardState[] {
    if (!node) return states
    if (Array.isArray(node)) {
      const locals = node.flatMap(declared)
      return states.flatMap((incoming) => {
        let active = [copy(incoming)]
        for (const statement of node) active = execute(statement, active)
        for (const outgoing of active)
          for (const local of locals) {
            const original = incoming.env.get(local)
            if (original) outgoing.env.set(local, original)
            else outgoing.env.delete(local)
          }
        return active
      })
    }
    if (node.type === 'ScopedStatement' || node.type === 'BlockStatement') return block(node.body, states)
    return execute(node, states)
  }
  function execute(node: GoGuardNode, states: GuardState[]): GuardState[] {
    if (exhausted || states.length > 32) {
      exhausted = true
      return []
    }
    if (node.type === 'FunctionDefinition' || node.type === 'ImportExpression') return states
    if (node.type === 'Sequence') {
      for (const statement of node.expressions || []) states = execute(statement, states)
      return states
    }
    if (node.type === 'ScopedStatement' || node.type === 'BlockStatement') return block(node.body, states)
    if (node.type === 'IfStatement') {
      return states.flatMap((incoming) => {
        expression(node.test, incoming)
        const yes = copy(incoming)
        const no = copy(incoming)
        assume(node.test, true, yes)
        assume(node.test, false, no)
        return [...block(node.consequent, [yes]), ...block(node.alternative, [no])]
      })
    }
    if (node.type === 'SwitchStatement') {
      return states.flatMap((incoming) => {
        expression(node.discriminant, incoming)
        const subject = evaluate(node.discriminant, incoming)
        const cases: GoGuardNode[] = node.cases || []
        const outputs = cases.flatMap((clause) => {
          const tests = clause.test?.type === 'TupleExpression' ? clause.test.elements : [clause.test]
          return tests.flatMap((test: GoGuardNode | undefined) => {
            const branch = copy(incoming)
            if (test) equality(subject, evaluate(test, branch), true, branch)
            return block(clause.body, [branch])
          })
        })
        if (!cases.some((clause) => !clause.test)) outputs.push(copy(incoming))
        return outputs
      })
    }
    if (
      ['ForStatement', 'WhileStatement', 'RangeStatement', 'TryStatement', 'LabeledStatement'].includes(node.type || '')
    ) {
      // No invariant is inferred across loops, exceptions, or jumps.
      outcomes.push(false)
      for (const state of states) invalidate(state)
      return states
    }
    const supported = [
      'VariableDeclaration',
      'AssignmentExpression',
      'ExpressionStatement',
      'CallExpression',
      'ReturnStatement',
      'ThrowStatement',
      'BreakStatement',
      'Noop',
      'DeferStatement',
      'GoStatement',
      'FallthroughStatement',
      'ContinueStatement',
      'GotoStatement',
    ]
    if (!supported.includes(node.type || '')) {
      outcomes.push(false)
      for (const state of states) invalidate(state)
      return states
    }
    for (const state of states) expression(node, state)
    if (['ReturnStatement', 'ThrowStatement'].includes(node.type || '')) return []
    if (['FallthroughStatement', 'ContinueStatement', 'GotoStatement'].includes(node.type || '')) {
      outcomes.push(false)
      for (const state of states) invalidate(state)
    }
    return states
  }
  let root = functionNode
  if (!root) {
    let current: GoGuardNode | undefined = sink
    const seen = new Set<GoGuardNode>()
    while (current && !seen.has(current)) {
      seen.add(current)
      if (current.type === 'FunctionDefinition') {
        root = current
        break
      }
      current = current.parent
    }
  }
  for (const parameter of root?.parameters || []) {
    const binding = parameter.id || parameter
    const names = binding.type === 'TupleExpression' ? binding.elements : [binding]
    for (const identifier of names) {
      if (identifier.type === 'Identifier') initial.env.set(identifier.name, value(`parameter:${identifier.name}`))
    }
  }
  try {
    if (root) block(root.body || root, [initial])
    else expression(sink, initial)
  } catch {
    // Malformed or excessively deep UAST must never become a sanitizer.
    return false
  }
  return !exhausted && outcomes.length > 0 && outcomes.every(Boolean)
}
