/** Intraprocedural Python UAST analysis. Guard facts belong to immutable value
 * identities, never variable spellings, and survive only dominating paths. */
export type PythonNode = { type?: string; [key: string]: any }
export type WebCwe = 'CWE-89' | 'CWE-1336' | 'CWE-918'
export interface WebSink {
  fsig: string
  cwe: WebCwe
  argumentIndex: number
  argumentNames: string[]
}

const sqlNames = ['query', 'operation', 'statement', 'sql', 'text']
const templateNames = ['source', 'template', 'text']
export const DEFAULT_WEB_SINKS: WebSink[] = [
  ...[
    'cursor.execute',
    'cursor.executemany',
    'connection.execute',
    'session.execute',
    'sqlalchemy.text',
    'django.db.models.expressions.RawSQL',
    '*.objects.raw',
  ].map((fsig) => ({ fsig, cwe: 'CWE-89' as const, argumentIndex: 0, argumentNames: sqlNames })),
  ...[
    'flask.render_template_string',
    'jinja2.Template',
    'jinja2.Environment.from_string',
    'mako.template.Template',
  ].map((fsig) => ({ fsig, cwe: 'CWE-1336' as const, argumentIndex: 0, argumentNames: templateNames })),
  ...[
    'requests.get',
    'requests.post',
    'requests.request',
    'urllib.request.urlopen',
    'httpx.get',
    'httpx.post',
    'httpx.request',
  ].map((fsig) => ({
    fsig,
    cwe: 'CWE-918' as const,
    argumentIndex: fsig.endsWith('.request') ? 1 : 0,
    argumentNames: ['url', 'fullurl'],
  })),
]

interface Value {
  id: number
  sources: Map<number, PythonNode>
  dependencies?: Value[]
  constant?: string | number | boolean | null
  symbol?: string
  items?: Value[]
  parsed?: Value
  component?: { part: string; url: Value }
  ipUrl?: Value
  ipFlag?: { flag: string; url: Value }
  encoded?: boolean
  fixedUrl?: boolean
}
interface Flow {
  values: Map<string, Value>
  facts: Set<string>
  stopped: boolean
}
export interface WebGuardFinding {
  node: PythonNode
  source: PythonNode
  sink: WebSink
  functionName: string
}

const IP_FLAGS = ['is_private', 'is_loopback', 'is_link_local', 'is_reserved', 'is_multicast']
const META_KEYS = new Set(['parent', 'loc', '_meta', 'fdef', 'cdef', '_decls'])

function children(node: PythonNode): PythonNode[] {
  return Object.entries(node).flatMap(([key, value]) => {
    if (META_KEYS.has(key)) return []
    return (Array.isArray(value) ? value : [value]).filter((v) => v && typeof v.type === 'string')
  })
}

function body(node: any): PythonNode[] {
  if (Array.isArray(node)) return node
  if (!node) return []
  if (node.type === 'ScopedStatement' || node.type === 'BlockStatement' || node.type === 'CompileUnit')
    return body(node.body)
  return [node]
}

function spelling(node: PythonNode | undefined): string {
  if (node?.type === 'Identifier') return node.name || ''
  if (node?.type === 'MemberAccess') {
    const object = spelling(node.object)
    const property = node.property?.name ?? node.property?.value
    return object && typeof property === 'string' ? `${object}.${property}` : ''
  }
  return ''
}

function clone(flow: Flow): Flow {
  return { values: new Map(flow.values), facts: new Set(flow.facts), stopped: flow.stopped }
}

/** Analyze one file, including module statements and each function boundary.
 * Parameters are conservative external inputs; self/cls are excluded. */
export function analyzePythonWebGuards(ast: PythonNode, sinks = DEFAULT_WEB_SINKS): WebGuardFinding[] {
  let nextId = 0
  let functionName = '<module>'
  const findings: WebGuardFinding[] = []
  const emitted = new Map<PythonNode, Set<WebCwe>>()
  const active = new Set<PythonNode>()
  const fresh = (extra: Partial<Value> = {}): Value => ({ id: ++nextId, sources: new Map(), ...extra })
  const source = (node: PythonNode): Value => {
    const value = fresh()
    value.sources.set(value.id, node)
    return value
  }
  const combine = (values: Value[]): Value =>
    fresh({ sources: new Map(values.flatMap((v) => [...v.sources])), dependencies: values })

  function safeIdentifier(value: Value, flow: Flow, memo = new Map<number, boolean>()): boolean {
    const cached = memo.get(value.id)
    if (cached !== undefined) return cached
    const safe =
      !value.sources.size ||
      flow.facts.has(`identifier:${value.id}`) ||
      !!value.dependencies?.every((item) => safeIdentifier(item, flow, memo))
    memo.set(value.id, safe)
    return safe
  }

  function join(left: Flow, right: Flow): Flow {
    if (left.stopped) return clone(right)
    if (right.stopped) return clone(left)
    const merged: Flow = {
      values: new Map(),
      facts: new Set([...left.facts].filter((f) => right.facts.has(f))),
      stopped: false,
    }
    for (const key of new Set([...left.values.keys(), ...right.values.keys()])) {
      const a = left.values.get(key) || fresh()
      const b = right.values.get(key) || fresh()
      if (a === b) merged.values.set(key, a)
      else if (a.constant !== undefined && a.constant === b.constant)
        merged.values.set(key, fresh({ constant: a.constant }))
      else merged.values.set(key, combine([a, b]))
    }
    return merged
  }

  function argument(call: PythonNode, values: Value[], names: string[], index: number): Value {
    const keyword = (call.names || []).findIndex((name: string) => names.includes(name))
    if (keyword >= 0) return values[keyword] || fresh()
    const positional = values.filter((_, i) => !call.names?.[i])
    return positional[index] || fresh()
  }

  function matches(sink: WebSink, name: string, raw: string): boolean {
    if (sink.fsig === '*.objects.raw') return /\.objects\.raw$/.test(name || raw)
    if (sink.fsig === 'jinja2.Environment.from_string')
      return name === sink.fsig || name === 'jinja2.Environment().from_string'
    if (sink.fsig === 'django.db.models.expressions.RawSQL') {
      return ['django.db.models.expressions.RawSQL', 'django.db.models.RawSQL', 'RawSQL'].includes(name)
    }
    if (sink.cwe === 'CWE-89' && /^(cursor|connection|session)\./.test(sink.fsig)) {
      return (
        name === sink.fsig ||
        raw === sink.fsig ||
        raw.endsWith(`.${sink.fsig}`) ||
        (sink.fsig === 'cursor.execute' && name.endsWith('.cursor().execute')) ||
        (sink.fsig === 'cursor.executemany' && name.endsWith('.cursor().executemany'))
      )
    }
    return sink.fsig === name
  }

  function report(call: PythonNode, value: Value, sink: WebSink, flow: Flow, args: Value[]): void {
    if (!value.sources.size) return
    if (sink.cwe === 'CWE-89' && safeIdentifier(value, flow)) return
    if (sink.cwe === 'CWE-918') {
      if (value.fixedUrl) return
      if (flow.facts.has(`scheme:${value.id}`) && flow.facts.has(`host:${value.id}`)) return
      // urllib uses an opener for redirect policy; a requests-only keyword does
      // not establish a redirect policy for urllib or httpx.
      const redirectName = sink.fsig.startsWith('requests.')
        ? 'allow_redirects'
        : sink.fsig.startsWith('httpx.')
          ? 'follow_redirects'
          : ''
      const redirectIndex = redirectName ? call.names?.indexOf(redirectName) : -1
      const noRedirect =
        redirectIndex >= 0 &&
        args[redirectIndex]?.constant === false &&
        !(call.arguments || []).some(
          (arg: PythonNode, i: number) => arg.type === 'SpreadElement' || call.names?.[i] === '**'
        )
      if (noRedirect && IP_FLAGS.every((flag) => flow.facts.has(`${flag}:${value.id}`))) return
    }
    const seen = emitted.get(call) || new Set<WebCwe>()
    if (seen.has(sink.cwe)) return
    seen.add(sink.cwe)
    emitted.set(call, seen)
    findings.push({ node: call, source: value.sources.values().next().value!, sink, functionName })
  }

  function evalNode(node: PythonNode | undefined, flow: Flow): Value {
    if (!node || active.has(node)) return fresh()
    active.add(node)
    try {
      return evaluate(node, flow)
    } finally {
      active.delete(node)
    }
  }

  function evaluate(node: PythonNode, flow: Flow): Value {
    switch (node.type) {
      case 'Literal':
      case 'StringLiteral':
      case 'BooleanLiteral':
      case 'NumericLiteral':
        return fresh({ constant: node.value })
      case 'Identifier':
        return flow.values.get(node.name) || fresh({ symbol: node.name })
      case 'MemberAccess': {
        const saved = flow.values.get(spelling(node))
        if (saved) return saved
        const object = evalNode(node.object, flow)
        const part = node.property?.name ?? node.property?.value
        const value = combine([object, ...(node.computed ? [evalNode(node.property, flow)] : [])])
        if (object.symbol && typeof part === 'string') value.symbol = `${object.symbol}.${part}`
        if (object.parsed && ['scheme', 'hostname'].includes(part)) value.component = { part, url: object.parsed }
        if (object.ipUrl && IP_FLAGS.includes(part)) value.ipFlag = { flag: part, url: object.ipUrl }
        if (
          /^(flask\.)?request\.(args|form|values|json|data|GET|POST|query_params|body|headers)(\.|$)/.test(
            value.symbol || ''
          )
        )
          return source(node)
        return value
      }
      case 'TupleExpression':
      case 'ArrayExpression':
      case 'SetExpression': {
        const items = (node.elements || []).map((item: PythonNode) => evalNode(item, flow))
        return { ...combine(items), items }
      }
      case 'ImportExpression': {
        const imported = spelling(node.imported) || node.imported?.value || ''
        const from = node.from?.value || spelling(node.from)
        return fresh({ symbol: from ? `${from}.${imported}` : imported })
      }
      case 'VariableDeclaration':
      case 'AssignmentExpression': {
        const target = node.id || node.left
        const expression = node.init || node.right
        let value = evalNode(expression, flow)
        if (expression?.type === 'ImportExpression' && !expression.from?.value && !spelling(expression.from)) {
          // `import urllib.parse` binds urllib; an explicit alias binds the
          // complete module. The UAST keeps both in ImportExpression.imported.
          if (target?.name === value.symbol?.split('.')[0]) value = fresh({ symbol: target.name })
        }
        if (node.operator && node.operator !== '=') value = combine([evalNode(target, flow), value])
        bind(target, value, flow)
        return value
      }
      case 'BinaryExpression': {
        const left = evalNode(node.left, flow)
        const right = evalNode(node.right, flow)
        const value = combine([left, right])
        if (node.operator === '+') {
          if (typeof left.constant === 'string' && typeof right.constant === 'string')
            value.constant = left.constant + right.constant
          if ((left.fixedUrl || isFixedBase(left.constant)) && (right.encoded || typeof right.constant === 'string'))
            value.fixedUrl = true
        }
        return value
      }
      case 'ConditionalExpression': {
        evalNode(node.test, flow)
        return combine([
          evalNode(node.consequent, refine(node.test, true, clone(flow))),
          evalNode(node.alternative, refine(node.test, false, clone(flow))),
        ])
      }
      case 'CallExpression':
      case 'NewExpression': {
        const callee = evalNode(node.callee, flow)
        const name = callee.symbol || ''
        const args = (node.arguments || []).map((arg: PythonNode) => evalNode(arg, flow))
        for (const sink of sinks) {
          if (matches(sink, name, spelling(node.callee)))
            report(node, argument(node, args, sink.argumentNames, sink.argumentIndex), sink, flow, args)
        }
        if (
          /^(input|raw_input|os\.getenv)$/.test(name) ||
          /^(flask\.)?request\.(get_json|body|json|GET\.get|POST\.get|args\.get|form\.get|values\.get)$/.test(name)
        )
          return source(node)
        const value = combine([callee, ...args])
        if (name === 'urllib.parse.urlparse' || name === 'urllib.parse.urlsplit')
          value.parsed = argument(node, args, ['url'], 0)
        if (name === 'urllib.parse.quote') {
          const index = node.names?.indexOf('safe') ?? -1
          value.encoded =
            (index >= 0 ? args[index] : args.filter((_: Value, i: number) => !node.names?.[i])[1])?.constant === ''
        }
        if (name === 'ipaddress.ip_address') {
          const input = argument(node, args, ['address'], 0)
          value.ipUrl = input.component?.part === 'hostname' ? input.component.url : input
        }
        if (name === 'sqlalchemy.text') {
          const text = argument(node, args, ['text'], 0)
          value.constant = text.constant
        }
        if (name === 'jinja2.Environment') value.symbol = 'jinja2.Environment()'
        // Imported modules/constructors can be represented by call receivers.
        if (name.endsWith('.cursor')) value.symbol = `${name}()`
        const method = node.callee?.property?.name
        if (
          ['append', 'extend', 'add', 'update', 'clear', 'pop', 'remove', 'insert', 'sort', '__setitem__'].includes(
            method
          )
        ) {
          flow.facts.clear()
          bind(node.callee.object, combine([callee, ...args]), flow)
        }
        return value
      }
      default:
        return combine(children(node).map((child) => evalNode(child, flow)))
    }
  }

  function bind(target: PythonNode | undefined, value: Value, flow: Flow): void {
    if (!target) return
    if (target.type === 'VariableDeclaration' || target.type === 'Parameter') {
      bind(target.id, value, flow)
      return
    }
    if (target.type === 'TupleExpression') {
      ;(target.elements || []).forEach((item: PythonNode, i: number) => bind(item, value.items?.[i] || value, flow))
      return
    }
    const key = spelling(target)
    if (target.type !== 'Identifier') flow.facts.clear()
    if (key) {
      for (const existing of flow.values.keys()) if (existing.startsWith(`${key}.`)) flow.values.delete(existing)
      flow.values.set(key, value)
    }
  }

  function literalAllowlist(node: PythonNode | undefined): string[] | undefined {
    if (!['TupleExpression', 'ArrayExpression', 'SetExpression'].includes(node?.type || '')) return undefined
    const items = node?.elements
    if (!items?.length || !items.every((item: PythonNode) => item.type === 'Literal' && typeof item.value === 'string'))
      return undefined
    return items.map((item: PythonNode) => item.value)
  }

  function refine(test: PythonNode | undefined, truth: boolean, flow: Flow): Flow {
    if (!test) return flow
    const op = String(test.operator || '')
      .toLowerCase()
      .trim()
    if (test.type === 'UnaryExpression' && ['not', '!'].includes(op)) return refine(test.argument, !truth, flow)
    if (test.type === 'BinaryExpression') {
      if ((['and', '&&'].includes(op) && truth) || (['or', '||'].includes(op) && !truth)) {
        return refine(test.right, truth, refine(test.left, truth, flow))
      }
      if ((op === 'in' && truth) || (['not in', 'notin'].includes(op) && !truth)) {
        const allow = literalAllowlist(test.right)
        if (!allow) return flow
        const value = evalNode(test.left, flow)
        if (value.component?.part === 'scheme' && allow.every((v) => v === 'http' || v === 'https'))
          flow.facts.add(`scheme:${value.component.url.id}`)
        else if (
          value.component?.part === 'hostname' &&
          allow.every((v) => /^(?=.{1,253}$)[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?$/.test(v))
        )
          flow.facts.add(`host:${value.component.url.id}`)
        else if (!value.component && allow.every((v) => /^[a-zA-Z_][a-zA-Z0-9_]*$/.test(v))) {
          flow.facts.add(`identifier:${value.id}`)
        }
      }
    }
    if (!truth) {
      const value = evalNode(test, flow)
      if (value.ipFlag) flow.facts.add(`${value.ipFlag.flag}:${value.ipFlag.url.id}`)
    }
    return flow
  }

  function statements(nodes: PythonNode[], initial: Flow): Flow {
    let flow = initial
    for (const node of nodes) {
      if (flow.stopped) break
      switch (node.type) {
        case 'FunctionDefinition': {
          const local = clone(flow)
          local.facts.clear()
          const prior = functionName
          functionName = node.id?.name || '<lambda>'
          // Python determines locals for the whole function, including before
          // their first assignment. Do not inherit a shadowed import/constant.
          const clearLocals = (items: PythonNode[]): void => {
            for (const item of items) {
              if (item.type === 'FunctionDefinition' || item.type === 'ClassDefinition') continue
              const target =
                item.type === 'VariableDeclaration'
                  ? item.id
                  : item.type === 'AssignmentExpression'
                    ? item.left
                    : undefined
              if (target?.type === 'Identifier') local.values.delete(target.name)
              clearLocals(children(item))
            }
          }
          clearLocals(body(node.body))
          for (const parameter of node.parameters || []) {
            const id = parameter.id || parameter
            if (id.name) {
              const value = ['self', 'cls'].includes(id.name) ? fresh() : source(id)
              // Preserve conventional DB receiver identities through aliases.
              if (['cursor', 'connection', 'session'].includes(id.name)) value.symbol = id.name
              local.values.set(id.name, value)
            }
          }
          statements(body(node.body), local)
          functionName = prior
          if (node.id?.name) flow.values.set(node.id.name, fresh())
          break
        }
        case 'ClassDefinition':
          statements(body(node.body), clone(flow))
          break
        case 'IfStatement': {
          evalNode(node.test, flow)
          const yes = statements(body(node.consequent), refine(node.test, true, clone(flow)))
          const no = statements(body(node.alternative || node.alternate), refine(node.test, false, clone(flow)))
          flow = join(yes, no)
          break
        }
        case 'ReturnStatement':
        case 'ThrowStatement':
        case 'RaiseStatement':
          evalNode(node.argument, flow)
          flow.stopped = true
          break
        case 'ScopedStatement':
        case 'BlockStatement':
          flow = statements(body(node), flow)
          break
        case 'TryStatement': {
          const attempt = statements(body(node.body), clone(flow))
          let alternatives = clone(flow)
          for (const handler of node.handlers || [])
            alternatives = join(alternatives, statements(body(handler.body), clone(flow)))
          flow = join(attempt, alternatives)
          flow = statements(body(node.finalizer), flow)
          break
        }
        case 'RangeStatement':
        case 'ForStatement':
        case 'WhileStatement': {
          const loop = clone(flow)
          // A later iteration may reassign a value checked before the loop.
          loop.facts.clear()
          evalNode(node.right || node.test || node.init, loop)
          if (node.value) bind(node.value, source(node.value), loop)
          const iteration = statements(body(node.body), loop)
          iteration.stopped = false
          flow = join(flow, iteration)
          break
        }
        default:
          evalNode(node, flow)
      }
    }
    return flow
  }

  statements(body(ast), { values: new Map(), facts: new Set(), stopped: false })
  return findings
}

function isFixedBase(value: unknown): boolean {
  // A path delimiter must already follow the authority: quote() leaves dots
  // unescaped, so appending to a bare hostname would not fix the destination.
  return typeof value === 'string' && /^https?:\/\/[a-zA-Z0-9.-]+(?::[0-9]+)?\//.test(value)
}
