/** Local, conservative PHP SSRF proofs. Unknown control flow never establishes a guard. */
export interface PhpNode {
  type: string
  [key: string]: any
}

interface Symbolic {
  key: string
  deps: Set<string>
  part?: { url: string; field?: string }
  resolved?: string
  records?: string
  record?: string
  fixed?: boolean
  className?: string
}

interface Fact {
  kind: 'scheme' | 'host' | 'public'
  url: string
  deps: Set<string>
}

interface Context {
  values: Map<string, Symbolic>
  imports: Map<string, string>
  facts: Fact[]
  redirects: Map<string, boolean>
  nodeIds: WeakMap<PhpNode, number>
  uncertain: boolean
  serial: number
}

export interface PhpSsrfSink {
  fsig: string
  args: number[]
  calleeType?: string
  attribute: string[]
}

const plainSinks = [
  'curl_init',
  'file_get_contents',
  'fopen',
  'fsockopen',
  'stream_socket_client',
  'get_headers',
  'getimagesize',
  'wp_remote_get',
  'wp_remote_post',
  'wp_remote_request',
  'wp_safe_remote_get',
]

/** Kept in sync with the opt-in example; no external rule file is required. */
export const PHP_SSRF_SINK_RULES: PhpSsrfSink[] = [
  ...plainSinks.map((fsig) => ({ fsig, args: [0], attribute: ['CWE-918'] })),
  { fsig: 'curl_setopt', args: [2], attribute: ['CWE-918'] },
  { fsig: 'SimpleXMLElement', args: [0], attribute: ['CWE-918'] },
  ...['request', 'get', 'post'].map((fsig) => ({
    fsig,
    calleeType: 'GuzzleHttp\\Client',
    args: [fsig === 'request' ? 1 : 0],
    attribute: ['CWE-918'],
  })),
  { fsig: 'request', calleeType: 'Symfony\\Component\\HttpClient\\HttpClient', args: [1], attribute: ['CWE-918'] },
  ...['get', 'post', 'send'].map((fsig) => ({
    fsig,
    calleeType: 'Illuminate\\Support\\Facades\\Http',
    args: [fsig === 'send' ? 1 : 0],
    attribute: ['CWE-918'],
  })),
]

function children(node: PhpNode): PhpNode[] {
  const result: PhpNode[] = []
  for (const [key, value] of Object.entries(node)) {
    if (['parent', 'loc', '_meta', 'comments'].includes(key)) continue
    for (const child of Array.isArray(value) ? value : [value]) {
      if (child && typeof child === 'object' && typeof child.type === 'string') result.push(child)
    }
  }
  return result
}

function name(node?: PhpNode): string {
  if (!node) return ''
  if (node.type === 'Identifier') return String(node.name).replace(/^\\/, '')
  if (node.type === 'MemberAccess' && !node.computed) return `${name(node.object)}\\${name(node.property)}`
  return ''
}

function call(node: PhpNode | undefined, expected: string): boolean {
  return (
    node?.type === 'CallExpression' &&
    node.callee?.type === 'Identifier' &&
    name(node.callee).toLowerCase() === expected
  )
}

function literal(node?: PhpNode): unknown {
  return node?.type === 'Literal' ? node.value : undefined
}

function className(node: PhpNode, ctx: Context): string {
  const id = name(node)
  return ctx.imports.get(id.toLowerCase()) || id
}

function mergeDeps(...values: Symbolic[]): Set<string> {
  return new Set(values.flatMap((value) => [...value.deps]))
}

function identity(node: PhpNode, ctx: Context): number {
  let id = ctx.nodeIds.get(node)
  if (id === undefined) {
    id = ++ctx.serial
    ctx.nodeIds.set(node, id)
  }
  return id
}

function fixedPrefix(value: unknown): boolean {
  if (typeof value !== 'string' || /[\\\s]/.test(value)) return false
  // A slash after the authority is required before any encoded segment is appended.
  if (!/^https?:\/\/[^/?#]+\//i.test(value)) return false
  try {
    const url = new URL(value)
    return !!url.hostname && !url.username && !url.password
  } catch {
    return false
  }
}

function fixedComposition(node: PhpNode): boolean {
  const pieces: PhpNode[] = []
  const flatten = (item: PhpNode): void => {
    // The PHP UAST parser normalizes string concatenation to '+'.
    if (item.type === 'BinaryExpression' && ['.', '+'].includes(item.operator)) {
      flatten(item.left)
      flatten(item.right)
    } else pieces.push(item)
  }
  flatten(node)
  return (
    fixedPrefix(literal(pieces[0])) &&
    pieces.every(
      (item) =>
        (item.type === 'Literal' && typeof item.value === 'string' && !/[\\\r\n]/.test(item.value)) ||
        ((call(item, 'rawurlencode') || call(item, 'urlencode')) && item.arguments?.length === 1)
    )
  )
}

function evaluate(node: PhpNode | undefined, ctx: Context): Symbolic {
  if (!node) return { key: 'missing', deps: new Set() }
  if (node.type === 'Identifier') {
    return ctx.values.get(node.name) || { key: `var:${node.name}:0`, deps: new Set([node.name]) }
  }
  if (node.type === 'Literal')
    return { key: `literal:${JSON.stringify(node.value)}`, deps: new Set(), fixed: fixedPrefix(node.value) }
  if (node.type === 'MemberAccess') {
    const object = evaluate(node.object, ctx)
    const property = literal(node.property)
    const key = `${object.key}[${property === undefined ? evaluate(node.property, ctx).key : JSON.stringify(property)}]`
    if (object.part && ['host', 'scheme'].includes(String(property))) {
      return { key, deps: object.deps, part: { url: object.part.url, field: String(property) } }
    }
    if (object.records && typeof property === 'number') return { key, deps: object.deps, record: object.records }
    if (object.record && ['ip', 'ipv6'].includes(String(property)))
      return { key, deps: object.deps, resolved: object.record }
    return { key, deps: mergeDeps(object, evaluate(node.property, ctx)) }
  }
  if (call(node, 'parse_url')) {
    const url = evaluate(node.arguments?.[0], ctx)
    const field = name(node.arguments?.[1])
    if (node.arguments?.length === 1 || ['PHP_URL_HOST', 'PHP_URL_SCHEME'].includes(field)) {
      return {
        key: `parsed:${url.key}:${field}`,
        deps: url.deps,
        part: {
          url: url.key,
          field: field === 'PHP_URL_HOST' ? 'host' : field === 'PHP_URL_SCHEME' ? 'scheme' : undefined,
        },
      }
    }
  }
  if (call(node, 'gethostbyname') || call(node, 'dns_get_record')) {
    const host = evaluate(node.arguments?.[0], ctx)
    const origin = host.part?.field === 'host' ? host.part.url : undefined
    return {
      key: `dns:${host.key}`,
      deps: host.deps,
      resolved: call(node, 'gethostbyname') ? origin : undefined,
      records: call(node, 'dns_get_record') ? origin : undefined,
    }
  }
  if (call(node, 'curl_init')) return { key: `curl:${identity(node, ctx)}`, deps: new Set() }
  if (node.type === 'NewExpression')
    return { key: `new:${ctx.serial}:${name(node.callee)}`, deps: new Set(), className: className(node.callee, ctx) }
  if (
    node.type === 'CallExpression' &&
    node.callee?.type === 'MemberAccess' &&
    name(node.callee.property).toLowerCase() === 'create'
  ) {
    return { key: `factory:${ctx.serial}`, deps: new Set(), className: className(node.callee.object, ctx) }
  }
  const values = children(node).map((child) => evaluate(child, ctx))
  return {
    key: `${node.type}:${node.type === 'CallExpression' ? identity(node, ctx) : node.operator || ''}(${values.map((value) => value.key).join(',')})`,
    deps: mergeDeps(...values),
    fixed: fixedComposition(node),
  }
}

function invalidate(variable: string, ctx: Context): void {
  ctx.facts = ctx.facts.filter((fact) => !fact.deps.has(variable))
  const old = ctx.values.get(variable)
  if (old) ctx.redirects.delete(old.key)
  // Derived values retain their identity but cannot establish new proofs after a dependency changes.
  for (const [id, value] of ctx.values) {
    if (value.deps.has(variable)) ctx.values.set(id, { key: `invalid:${id}:${++ctx.serial}`, deps: new Set([id]) })
  }
  ctx.values.set(variable, { key: `var:${variable}:${++ctx.serial}`, deps: new Set([variable]) })
}

function written(node: PhpNode): string[] {
  if (['FunctionDefinition', 'ClassDefinition'].includes(node.type)) return []
  if (
    node.type === 'AssignmentExpression' ||
    (node.type === 'UnaryExpression' && ['++', '--'].includes(node.operator))
  ) {
    let target = node.left || node.argument
    while (target?.type === 'MemberAccess') target = target.object
    return target?.type === 'Identifier' ? [target.name] : []
  }
  return children(node).flatMap(written)
}

function contains(node: PhpNode, predicate: (item: PhpNode) => boolean): boolean {
  if (['FunctionDefinition', 'ClassDefinition'].includes(node.type)) return false
  return predicate(node) || children(node).some((child) => contains(child, predicate))
}

function unknownEffects(node: PhpNode, ctx: Context): void {
  // PHP UAST represents '=&' reference binding using AssignmentExpression.cloned.
  if (
    contains(
      node,
      (item) => item.type === 'ReferenceExpression' || (item.type === 'AssignmentExpression' && item.cloned === true)
    )
  )
    ctx.uncertain = true
  const calls: PhpNode[] = []
  contains(node, (item) => {
    if (item.type === 'CallExpression') calls.push(item)
    return false
  })
  const known = [
    ...plainSinks,
    'parse_url',
    'gethostbyname',
    'dns_get_record',
    'filter_var',
    'in_array',
    'rawurlencode',
    'urlencode',
    'curl_setopt',
    'curl_setopt_array',
    'curl_reset',
    'curl_close',
    'error_log',
  ]
  for (const invocation of calls) {
    if (invocation.callee?.type === 'Identifier' && known.includes(name(invocation.callee).toLowerCase())) continue
    // Unmodeled PHP functions can take arguments by reference. Do not retain a URL
    // proof across such a call merely because its mutation is hidden in a helper.
    for (const argument of invocation.arguments || []) {
      let target = argument
      while (target.type === 'MemberAccess') target = target.object
      if (target.type === 'Identifier') invalidate(target.name, ctx)
    }
  }
}

function flagNames(node: PhpNode | undefined): string[] {
  if (node?.type === 'Identifier') return [node.name]
  if (node?.type === 'BinaryExpression' && node.operator === '|')
    return [...flagNames(node.left), ...flagNames(node.right)]
  return []
}

function addFact(value: Symbolic, kind: Fact['kind'], ctx: Context, url?: string): void {
  const origin = url || value.part?.url
  if (origin) ctx.facts.push({ kind, url: origin, deps: new Set(value.deps) })
}

function assume(node: PhpNode | undefined, truth: boolean, ctx: Context): void {
  if (!node || written(node).length) return
  if (node.type === 'UnaryExpression' && node.operator === '!') return assume(node.argument, !truth, ctx)
  if (node.type === 'BinaryExpression') {
    if ((node.operator === '&&' && truth) || (node.operator === '||' && !truth)) {
      assume(node.left, truth, ctx)
      assume(node.right, truth, ctx)
      return
    }
    if (['===', '!=='].includes(node.operator)) {
      const equal = node.operator === '===' ? truth : !truth
      const leftLiteral = literal(node.left)
      const rightLiteral = literal(node.right)
      const valueNode = rightLiteral !== undefined ? node.left : node.right
      const constant = rightLiteral !== undefined ? rightLiteral : leftLiteral
      if (typeof constant === 'boolean') return assume(valueNode, equal === constant, ctx)
      if (!equal || typeof constant !== 'string') return
      const value = evaluate(valueNode, ctx)
      if (value.part?.field === 'scheme' && ['http', 'https'].includes(constant)) addFact(value, 'scheme', ctx)
      if (value.part?.field === 'host' && /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/i.test(constant))
        addFact(value, 'host', ctx)
    }
  }
  if (!truth) return
  if (call(node, 'in_array') && literal(node.arguments?.[2]) === true) {
    const subject = evaluate(node.arguments[0], ctx)
    const list = node.arguments[1]
    if (list?.type !== 'ObjectExpression' || !list.properties?.length) return
    const constants = list.properties.map((property: PhpNode) => literal(property.value))
    if (subject.part?.field === 'scheme' && constants.every((value: unknown) => value === 'http' || value === 'https'))
      addFact(subject, 'scheme', ctx)
    if (
      subject.part?.field === 'host' &&
      constants.every(
        (value: unknown) => typeof value === 'string' && /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$/i.test(value)
      )
    )
      addFact(subject, 'host', ctx)
  }
  if (call(node, 'filter_var') && name(node.arguments?.[1]) === 'FILTER_VALIDATE_IP') {
    const flags = flagNames(node.arguments?.[2])
    const ip = evaluate(node.arguments[0], ctx)
    if (
      ip.resolved &&
      flags.includes('FILTER_FLAG_NO_PRIV_RANGE') &&
      flags.includes('FILTER_FLAG_NO_RES_RANGE') &&
      flags.every((flag) =>
        ['FILTER_FLAG_NO_PRIV_RANGE', 'FILTER_FLAG_NO_RES_RANGE', 'FILTER_FLAG_IPV4', 'FILTER_FLAG_IPV6'].includes(flag)
      )
    )
      addFact(ip, 'public', ctx, ip.resolved)
  }
}

function terminates(node: PhpNode | undefined): boolean {
  if (!node) return false
  if (['ReturnStatement', 'ThrowStatement'].includes(node.type)) return true
  if (call(node, 'exit') || call(node, 'die')) return true
  if (node.type === 'ExpressionStatement') return terminates(node.expression)
  if (node.type === 'ScopedStatement') return (node.body || []).some(terminates)
  return node.type === 'IfStatement' && terminates(node.consequent) && terminates(node.alternative)
}

function redirectSetting(node: PhpNode, ctx: Context): void {
  if (call(node, 'curl_setopt') && name(node.arguments?.[1]) === 'CURLOPT_FOLLOWLOCATION') {
    ctx.redirects.set(evaluate(node.arguments[0], ctx).key, literal(node.arguments[2]) === false)
  }
  if (call(node, 'curl_setopt_array')) {
    const options = node.arguments?.[1]
    if (options?.type !== 'ObjectExpression') {
      ctx.redirects.delete(evaluate(node.arguments?.[0], ctx).key)
      return
    }
    for (const property of options.properties || []) {
      if (name(property.key) === 'CURLOPT_FOLLOWLOCATION')
        ctx.redirects.set(evaluate(node.arguments[0], ctx).key, literal(property.value) === false)
    }
  }
  if (call(node, 'curl_reset') || call(node, 'curl_close')) ctx.redirects.delete(evaluate(node.arguments?.[0], ctx).key)
}

function transfer(node: PhpNode, ctx: Context): void {
  if (['FunctionDefinition', 'ClassDefinition'].includes(node.type)) return
  if (node.type === 'ScopedStatement') {
    for (const statement of node.body || []) transfer(statement, ctx)
    return
  }
  if (node.type === 'ExpressionStatement') return transfer(node.expression, ctx)
  if (node.type === 'ImportExpression') {
    const imported = literal(node.from)
    if (typeof imported === 'string')
      ctx.imports.set((name(node.local) || imported.split('\\').pop()!).toLowerCase(), imported)
    return
  }
  unknownEffects(node, ctx)
  if (node.type === 'AssignmentExpression') {
    const value = evaluate(node.right, ctx)
    for (const variable of written(node)) invalidate(variable, ctx)
    if (node.left?.type === 'Identifier' && node.operator === '=')
      ctx.values.set(node.left.name, { ...value, deps: new Set([...value.deps, node.left.name]) })
    redirectSetting(node.right, ctx)
    return
  }
  if (node.type === 'IfStatement') {
    const exitsTrue = terminates(node.consequent)
    const exitsFalse = terminates(node.alternative)
    for (const variable of written(node.test)) invalidate(variable, ctx)
    const continuing = exitsTrue ? node.alternative : exitsFalse ? node.consequent : node
    for (const variable of continuing ? written(continuing) : []) invalidate(variable, ctx)
    if (exitsTrue && !exitsFalse) assume(node.test, false, ctx)
    if (exitsFalse && !exitsTrue) assume(node.test, true, ctx)
    if (
      continuing &&
      contains(continuing, (item) =>
        ['curl_setopt', 'curl_setopt_array', 'curl_reset', 'curl_close'].some((fsig) => call(item, fsig))
      )
    )
      ctx.redirects.clear()
    return
  }
  for (const variable of written(node)) invalidate(variable, ctx)
  if (['TryStatement', 'ForStatement', 'WhileStatement', 'SwitchStatement'].includes(node.type)) {
    ctx.facts = []
    ctx.redirects.clear()
  }
  redirectSetting(node, ctx)
}

function pathTo(root: PhpNode, target: PhpNode): PhpNode[] | undefined {
  if (root === target) return [root]
  for (const child of children(root)) {
    const path = pathTo(child, target)
    if (path) return [root, ...path]
  }
  return undefined
}

function contextAt(node: PhpNode, root?: PhpNode): Context {
  const ctx: Context = {
    values: new Map(),
    imports: new Map(),
    facts: [],
    redirects: new Map(),
    nodeIds: new WeakMap(),
    uncertain: false,
    serial: 0,
  }
  let enclosing = node
  let file = node
  const seen = new Set<PhpNode>()
  while (file.parent && !seen.has(file)) {
    seen.add(file)
    file = file.parent
    if (enclosing === node && ['FunctionDefinition', 'CompileUnit'].includes(file.type)) enclosing = file
  }
  const importRoot = file.type === 'CompileUnit' ? file : root
  for (const statement of importRoot?.type === 'CompileUnit' ? importRoot.body || [] : []) {
    if (statement.type === 'ExpressionStatement' && statement.expression?.type === 'ImportExpression')
      transfer(statement, ctx)
  }
  const path = pathTo(enclosing === node ? root || node : enclosing, node)
  if (!path) return ctx
  // A root passed by the caller may contain nested functions. Start at the closest function.
  let start = 0
  path.forEach((item, index) => {
    if (item.type === 'FunctionDefinition') start = index
  })
  for (let index = start; index < path.length - 1; index++) {
    const current = path[index]
    const next = path[index + 1]
    if (Array.isArray(current.body)) {
      for (const statement of current.body) {
        if (statement === next) break
        transfer(statement, ctx)
      }
    }
    if (current.type === 'IfStatement') {
      unknownEffects(current.test, ctx)
      assume(current.test, next === current.consequent, ctx)
    }
    // Repeated loop execution and exception recovery need a CFG proof, so retain findings.
    if (
      ['ForStatement', 'WhileStatement', 'RangeStatement', 'SwitchStatement', 'TryStatement'].includes(current.type)
    ) {
      ctx.facts = []
      ctx.redirects.clear()
      ctx.uncertain = true
    }
  }
  return ctx
}

function receiverType(node: PhpNode, ctx: Context, fclos?: any): string {
  const receiver = node.callee?.object
  const known = evaluate(receiver, ctx).className
  const runtimeType = fclos?.object?.rtype?.definiteType || fclos?.rtype?.definiteType
  const runtimeName = typeof runtimeType === 'string' ? runtimeType : name(runtimeType)
  // Unknown-library PHP instances retain their constructor in sid when rtype is
  // absent after the instance has crossed a function boundary.
  const instance = fclos?.object || fclos?.getThisObj?.()
  const instanceName =
    typeof instance?.sid === 'string' && instance.sid.includes('<instance_') ? instance.sid.split('<instance_')[0] : ''
  return (known || runtimeName || instanceName || className(receiver || { type: 'Noop' }, ctx))
    .replace(/^\\/, '')
    .toLowerCase()
}

function selectSink(node: PhpNode, ctx: Context, fclos?: any): PhpSsrfSink | undefined {
  if (!['CallExpression', 'NewExpression'].includes(node.type)) return undefined
  if (node.callee?.type === 'Identifier') {
    const id = name(node.callee).toLowerCase()
    if (id === 'curl_setopt' && name(node.arguments?.[1]) !== 'CURLOPT_URL') return undefined
    // Unknown flags are potentially URL mode; only an explicit false/omitted flag is local XML.
    if (
      id === 'simplexmlelement' &&
      (node.arguments?.length < 3 || [false, 0, ''].includes(literal(node.arguments[2]) as any))
    )
      return undefined
    return PHP_SSRF_SINK_RULES.find((rule) => !rule.calleeType && rule.fsig.toLowerCase() === id)
  }
  if (node.callee?.type !== 'MemberAccess' || node.callee.computed) return undefined
  const method = name(node.callee.property).toLowerCase()
  const receiver = receiverType(node, ctx, fclos)
  return PHP_SSRF_SINK_RULES.find((rule) => {
    if (!rule.calleeType || rule.fsig !== method) return false
    const expected = rule.calleeType.toLowerCase()
    if (receiver === expected) return true
    return (
      (receiver === 'http' && expected === 'illuminate\\support\\facades\\http') ||
      (receiver === 'httpclient' && expected === 'symfony\\component\\httpclient\\httpclient')
    )
  })
}

function guarded(node: PhpNode, urlNode: PhpNode, ctx: Context): boolean {
  if (ctx.uncertain) return false
  const url = evaluate(urlNode, ctx)
  if (url.fixed) return true
  const has = (kind: Fact['kind']): boolean => ctx.facts.some((fact) => fact.kind === kind && fact.url === url.key)
  if (!has('scheme')) return false
  if (has('host')) return true
  if (!has('public')) return false
  if (call(node, 'wp_safe_remote_get')) return true
  return call(node, 'curl_setopt') && ctx.redirects.get(evaluate(node.arguments[0], ctx).key) === true
}

/** No global proof cache: every call is checked against its own dominating statements. */
export function inspectPhpSsrfCall(
  node: PhpNode,
  root?: PhpNode,
  fclos?: any
): { sink: PhpSsrfSink; guarded: boolean } | undefined {
  const ctx = contextAt(node, root)
  const sink = selectSink(node, ctx, fclos)
  if (!sink || !node.arguments?.[sink.args[0]]) return undefined
  return { sink, guarded: guarded(node, node.arguments[sink.args[0]], ctx) }
}

export function isPhpSsrfGuarded(node: PhpNode, urlNode: PhpNode, root?: PhpNode): boolean {
  return guarded(node, urlNode, contextAt(node, root))
}
