/** Intraprocedural Python UAST pass. Proofs describe immutable value identities
 * and are intersected at control-flow joins; they are never global sanitizers. */
export type PythonNode = { type?: string; [key: string]: any }
export interface PathSink {
  fsig: string
  cwe: 'CWE-22'
  argumentIndexes: number[]
  argumentNames: string[]
  receiver?: boolean
  archive?: 'tar' | 'zip'
  directory?: boolean
}
export interface PathGuardFinding {
  node: PythonNode
  source: PythonNode
  sink: PathSink
  functionName: string
}

const fileNames = ['file', 'filename', 'path', 'name']
export const DEFAULT_PATH_SINKS: PathSink[] = [
  ...['open', 'io.open', 'os.remove', 'os.unlink', 'shutil.rmtree'].map((fsig) => ({
    fsig,
    cwe: 'CWE-22' as const,
    argumentIndexes: [0],
    argumentNames: fileNames,
  })),
  ...['open', 'read_text', 'read_bytes', 'write_text', 'write_bytes'].map((method) => ({
    fsig: `pathlib.Path.${method}`,
    cwe: 'CWE-22' as const,
    argumentIndexes: [],
    argumentNames: [],
    receiver: true,
  })),
  ...['shutil.copy', 'shutil.copy2', 'shutil.move'].map((fsig) => ({
    fsig,
    cwe: 'CWE-22' as const,
    argumentIndexes: [0, 1],
    argumentNames: ['src', 'dst'],
  })),
  ...['flask.send_file', 'starlette.responses.FileResponse', 'fastapi.responses.FileResponse'].map((fsig) => ({
    fsig,
    cwe: 'CWE-22' as const,
    argumentIndexes: [0],
    argumentNames: ['path', 'filename', 'path_or_file'],
  })),
  ...(['tar', 'zip'] as const).flatMap((archive) =>
    ['extractall', 'extract'].map((method) => ({
      fsig: `${archive === 'tar' ? 'tarfile.TarFile' : 'zipfile.ZipFile'}.${method}`,
      cwe: 'CWE-22' as const,
      argumentIndexes: [method === 'extract' ? 1 : 0],
      argumentNames: ['path'],
      archive,
    }))
  ),
  {
    fsig: 'flask.send_from_directory',
    cwe: 'CWE-22',
    argumentIndexes: [0],
    argumentNames: ['directory'],
    directory: true,
  },
]

interface Value {
  id: number
  sources: Map<number, PythonNode>
  origin?: PythonNode
  constant?: string | number | boolean | null
  symbol?: string
  items?: Value[]
  entries?: Map<string, Value>
  keys?: Value[]
  path?: boolean
  fixed?: string
  safe?: boolean
  joined?: Value[]
  canonical?: 'realpath' | 'abspath' | 'resolve'
  input?: Value
  segment?: 'secure' | 'basename'
  separator?: boolean
  boundary?: Value
  parents?: Value
  common?: Value[]
  predicate?: { target: Value; base: Value }
  regexInput?: Value
  strictRegex?: boolean
  linkTest?: { member: Value; method: string }
  archive?: 'tar' | 'zip'
  collection?: Value
  member?: Value
  memberName?: Value
}
interface Flow {
  values: Map<string, Value>
  facts: Set<string>
  invalid: Set<number>
  skips: Set<number>
  loops: number[]
  stopped: boolean
}
interface Argument {
  value: Value
  name?: string
  spread?: boolean
}
const META = new Set(['parent', 'loc', '_meta', 'fdef', 'cdef', '_decls'])
const PATH_METHODS = new Set(['open', 'read_text', 'read_bytes', 'write_text', 'write_bytes'])
const MUTATORS = new Set(['append', 'extend', 'add', 'update', 'clear', 'pop', 'remove', 'insert', '__setitem__'])
const STRICT_PATTERNS = new Set(['[A-Za-z0-9_-]+\\.txt', '[a-zA-Z0-9_-]+\\.txt'])

function children(node: PythonNode): PythonNode[] {
  return Object.entries(node).flatMap(([key, value]) =>
    META.has(key)
      ? []
      : (Array.isArray(value) ? value : [value]).filter((child) => child && typeof child.type === 'string')
  )
}
function body(node: any): PythonNode[] {
  if (!node) return []
  if (Array.isArray(node)) return node
  if (['CompileUnit', 'ScopedStatement', 'BlockStatement'].includes(node.type)) return body(node.body)
  if (node.type === 'Sequence') return body(node.expressions)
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
  return {
    ...flow,
    values: new Map(flow.values),
    facts: new Set(flow.facts),
    invalid: new Set(flow.invalid),
    skips: new Set(flow.skips),
    loops: [...flow.loops],
  }
}
function operator(node: PythonNode): string {
  return String(node.operator || '')
    .toLowerCase()
    .replace(/\s/g, '')
}

/** Parameters except self/cls, CLI input, environment and request data are
 * conservative boundaries. No Python file operations are executed by this pass. */
export function analyzePythonPathGuards(ast: PythonNode, sinks = DEFAULT_PATH_SINKS): PathGuardFinding[] {
  let nextId = 0
  let functionName = '<module>'
  const findings: PathGuardFinding[] = []
  const emitted = new Set<PythonNode>()
  const active = new Set<PythonNode>()
  const pure = new Map<string, Value>()
  const fresh = (extra: Partial<Value> = {}): Value => ({ id: ++nextId, sources: new Map(), ...extra })
  const source = (node: PythonNode): Value => {
    const value = fresh({ origin: node })
    value.sources.set(value.id, node)
    return value
  }
  const combine = (values: Value[], extra: Partial<Value> = {}): Value =>
    fresh({ sources: new Map(values.flatMap((value) => [...value.sources])), ...extra })
  const key = (value: Value): string =>
    value.fixed !== undefined
      ? `fixed:${value.fixed}`
      : typeof value.constant === 'string'
        ? `fixed:${value.constant}`
        : `value:${value.id}`
  const fixed = (value: Value): boolean =>
    !value.sources.size && (typeof value.constant === 'string' || value.fixed !== undefined)
  const memo = (name: string, values: Value[], build: () => Value): Value => {
    const cacheKey = JSON.stringify([name, values.map(key)])
    if (!pure.has(cacheKey)) pure.set(cacheKey, build())
    return pure.get(cacheKey)!
  }

  function segment(value: Value, flow: Flow): boolean {
    if (!value.sources.size) return true
    if (value.segment === 'secure' || flow.facts.has(`segment:${value.id}`)) return true
    return (
      value.segment === 'basename' && ['', '.', '..'].every((name) => flow.facts.has(`excluded:${value.id}:${name}`))
    )
  }
  function safe(value: Value, flow: Flow, seen = new Set<number>()): boolean {
    if (seen.has(value.id)) return false
    seen.add(value.id)
    if (!value.sources.size || value.safe || flow.facts.has(`safe:${value.id}`)) return true
    if (flow.facts.has(`segment:${value.id}`)) return true
    if ((value.canonical || value.path) && value.input) return safe(value.input, flow, seen)
    return !!(
      value.joined?.length &&
      fixed(value.joined[0]) &&
      value.joined.slice(1).every((part) => segment(part, flow))
    )
  }
  function join(left: Flow, right: Flow): Flow {
    const invalid = new Set([...left.invalid, ...right.invalid])
    const skips = new Set([...left.skips, ...right.skips])
    if (left.stopped || right.stopped) {
      const result = clone(left.stopped ? right : left)
      result.stopped = left.stopped && right.stopped
      result.invalid = invalid
      result.skips = skips
      return result
    }
    const result = clone(left)
    result.facts = new Set([...left.facts].filter((fact) => right.facts.has(fact)))
    result.invalid = invalid
    result.skips = skips
    for (const name of new Set([...left.values.keys(), ...right.values.keys()])) {
      const a = left.values.get(name) || fresh()
      const b = right.values.get(name) || fresh()
      result.values.set(
        name,
        a === b
          ? a
          : combine([a, b], {
              safe: safe(a, left) && safe(b, right),
              path: a.path || b.path,
              archive: a.archive === b.archive ? a.archive : undefined,
              symbol: a.symbol === b.symbol ? a.symbol : undefined,
            })
      )
    }
    return result
  }
  function argsOf(node: PythonNode, flow: Flow): Argument[] {
    return (node.arguments || []).map((arg: PythonNode, index: number) => {
      const keyword = arg.type === 'VariableDeclaration' && arg.id?.name
      return {
        name: keyword || node.names?.[index] || undefined,
        spread: arg.type === 'SpreadElement' || ['*', '**'].includes(node.names?.[index]),
        value: evalNode(keyword ? arg.init : arg, flow),
      }
    })
  }
  function arg(args: Argument[], index: number, names: string[] = []): Value | undefined {
    return (
      args.find((item) => item.name && names.includes(item.name))?.value ||
      args.filter((item) => !item.name && !item.spread)[index]?.value
    )
  }
  function canonical(value: Value, method: Value['canonical']): Value {
    return memo(method!, [value], () =>
      combine([value], {
        canonical: method,
        input: value,
        path: method === 'resolve',
        fixed: fixed(value) ? (value.fixed ?? String(value.constant)) : undefined,
      })
    )
  }
  function pathJoin(values: Value[], path = false): Value {
    return memo(path ? 'Path' : 'join', values, () =>
      combine(values, {
        joined: values,
        path,
        input: path && values.length === 1 ? values[0] : undefined,
        fixed: values.every(fixed) ? values.map((v) => v.fixed ?? v.constant).join('/') : undefined,
      })
    )
  }
  function confined(target: Value, base: Value, flow: Flow): void {
    if (!target.canonical || !base.canonical || !fixed(base)) return
    flow.facts.add(`safe:${target.id}`)
    const joined = target.input?.joined
    if (
      joined?.length === 2 &&
      key(joined[0]) === key(base) &&
      joined[1].memberName &&
      !flow.invalid.has(joined[1].memberName.id)
    ) {
      flow.facts.add(`member:${joined[1].memberName.id}:${key(base)}`)
    }
  }
  function constantItems(value: Value, flow: Flow): Value[] | undefined {
    if (flow.invalid.has(value.id)) return undefined
    const items = value.items || value.keys
    return items?.length && items.every((item) => typeof item.constant === 'string' && !item.sources.size)
      ? items
      : undefined
  }
  function memberSafe(member: Value, archive: Value, dest: Value, flow: Flow): boolean {
    return (
      member.member === archive &&
      flow.facts.has(`member:${member.id}:${key(dest)}`) &&
      (archive.archive === 'zip' || ['issym', 'islnk'].every((method) => flow.facts.has(`${method}:${member.id}`)))
    )
  }
  function report(node: PythonNode, value: Value, sink: PathSink): void {
    if (emitted.has(node)) return
    emitted.add(node)
    findings.push({
      node,
      source: value.sources.values().next().value || value.origin || node,
      sink,
      functionName,
    })
  }
  function inspect(node: PythonNode, callee: Value, receiver: Value | undefined, args: Argument[], flow: Flow): void {
    const name = callee.symbol || ''
    const method = node.callee?.property?.name
    for (const sink of sinks) {
      let matches = name === sink.fsig
      if (sink.receiver) {
        matches =
          method === sink.fsig.split('.').pop() &&
          !!receiver &&
          (receiver.path || receiver.symbol === 'pathlib.Path' || (!receiver.symbol && receiver.sources.size > 0))
      }
      if (sink.archive) matches = method === sink.fsig.split('.').pop() && receiver?.archive === sink.archive
      if (!matches) continue
      if (sink.archive && receiver) {
        const dest = arg(args, sink.argumentIndexes[0], sink.argumentNames) || fresh({ constant: '.' })
        const member = arg(args, 0, ['member'])
        const selection = arg(args, 1, ['members'])
        const spread = args.some((item) => item.spread)
        const proof = flow.facts.has(`all:${receiver.id}:${key(dest)}`)
        const selected = !selection || (selection.collection === receiver && !flow.invalid.has(selection.id))
        const checked = method === 'extract' ? !!member && memberSafe(member, receiver, dest, flow) : proof && selected
        if (!checked || !safe(dest, flow) || spread)
          report(node, combine([receiver, dest, ...(member ? [member] : [])]), sink)
      } else if (sink.receiver) {
        const value = receiver?.symbol === 'pathlib.Path' ? arg(args, 0, ['self']) : receiver
        if (value?.sources.size && !safe(value, flow)) report(node, value, sink)
      } else {
        let values: Value[]
        if (sink.argumentIndexes.length > 1) {
          values = sink.argumentIndexes.flatMap((index, i) => {
            const value = arg(args, index, [sink.argumentNames[i]])
            return value ? [value] : []
          })
        } else {
          const value = arg(args, sink.argumentIndexes[0], sink.argumentNames)
          values = value ? [value] : []
        }
        values.push(...args.filter((item) => item.spread).map((item) => item.value))
        for (const value of values) {
          if (value.sources.size && (sink.directory ? !fixed(value) : !safe(value, flow))) report(node, value, sink)
        }
      }
    }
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
      case 'NumericLiteral':
      case 'BooleanLiteral':
        return fresh({ constant: node.value })
      case 'Identifier':
        return flow.values.get(node.name) || fresh({ symbol: node.name })
      case 'ImportExpression': {
        const imported = spelling(node.imported) || node.imported?.value || ''
        const from = node.from?.value || spelling(node.from)
        return fresh({ symbol: from ? `${from}.${imported}` : imported })
      }
      case 'MemberAccess': {
        const saved = flow.values.get(spelling(node))
        if (saved) return saved
        const object = evalNode(node.object, flow)
        const part = node.property?.name ?? node.property?.value
        if (object.entries && !['get', 'keys', 'values', ...MUTATORS].includes(part)) {
          const index =
            node.property?.type === 'Identifier' ? flow.values.get(node.property.name) : evalNode(node.property, flow)
          const values = [...object.entries.values()]
          if (!flow.invalid.has(object.id) && values.every((value) => fixed(value)))
            return combine([object, ...(index ? [index] : [])], { safe: true })
          return combine([object, ...(index ? [index] : []), source(node)])
        }
        // uast4py 0.2.22 also emits computed=false for Python subscripts.
        // A bound identifier property on a non-module receiver can be an index.
        const index = node.property?.type === 'Identifier' && flow.values.get(node.property.name)
        const module = /^(os|io|shutil|pathlib|tarfile|zipfile|flask|re|werkzeug|fastapi|starlette)(\.|$)/.test(
          object.symbol || ''
        )
        const value = combine([
          object,
          ...(node.computed ? [evalNode(node.property, flow)] : !module && index ? [index] : []),
        ])
        if (object.symbol && typeof part === 'string') value.symbol = `${object.symbol}.${part}`
        if (['os.sep', 'os.path.sep'].includes(value.symbol || '')) value.separator = true
        if (object.path && part === 'parents') value.parents = object
        if (object.member && ['name', 'filename'].includes(part)) value.memberName = object
        if (
          /^(flask\.)?request\.(args|form|values|json|data|GET|POST|query_params|body|headers)(\.|$)/.test(
            value.symbol || ''
          )
        )
          return source(node)
        if (/^(sys\.argv|os\.environ)(\.|$)/.test(value.symbol || '')) return source(node)
        return value
      }
      case 'TupleExpression':
      case 'ArrayExpression':
      case 'SetExpression': {
        const items = (node.elements || []).map((item: PythonNode) => evalNode(item, flow))
        return combine(items, { items, entries: new Map(items.map((item: Value, i: number) => [String(i), item])) })
      }
      case 'ObjectExpression': {
        const properties = node.properties || []
        const keys: Value[] = properties.map((p: PythonNode) => evalNode(p.key, flow))
        const values: Value[] = properties.map((p: PythonNode) => evalNode(p.value || p.init, flow))
        const array = keys.every((item, i) => item.constant === i)
        return combine([...keys, ...values], {
          entries: new Map(keys.map((item, i) => [String(item.constant), values[i]])),
          items: array ? values : undefined,
          keys: array ? undefined : keys,
        })
      }
      case 'VariableDeclaration':
      case 'AssignmentExpression': {
        const target = node.id || node.left
        const expression = node.init || node.right
        let value = evalNode(expression, flow)
        if (expression?.type === 'ImportExpression' && !expression.from?.value && !spelling(expression.from)) {
          if (target?.name === value.symbol?.split('.')[0]) value = fresh({ symbol: target.name })
        }
        if (node.operator && node.operator !== '=') value = combine([evalNode(target, flow), value])
        bind(target, value, flow)
        return value
      }
      case 'BinaryExpression':
      case 'LogicalExpression': {
        const left = evalNode(node.left, flow)
        const op = operator(node)
        const rightFlow = ['and', '&&', 'or', '||'].includes(op)
          ? refine(node.left, ['and', '&&'].includes(op), clone(flow))
          : flow
        const right = evalNode(node.right, rightFlow)
        if (op === '/' && left.path) return pathJoin([left, right], true)
        const value = combine([left, right])
        if (op === '+') {
          if (typeof left.constant === 'string' && typeof right.constant === 'string')
            value.constant = left.constant + right.constant
          if (left.canonical && fixed(left) && right.separator) value.boundary = left
        }
        return value
      }
      case 'ConditionalExpression': {
        evalNode(node.test, flow)
        const yesFlow = refine(node.test, true, clone(flow))
        const noFlow = refine(node.test, false, clone(flow))
        const yes = evalNode(node.consequent, yesFlow)
        const no = evalNode(node.alternative || node.alternate, noFlow)
        return combine([yes, no], { safe: safe(yes, yesFlow) && safe(no, noFlow) })
      }
      case 'CallExpression':
      case 'NewExpression': {
        const receiver = node.callee?.type === 'MemberAccess' ? evalNode(node.callee.object, flow) : undefined
        const callee = evalNode(node.callee, flow)
        const name = callee.symbol || ''
        const method = node.callee?.property?.name
        const args = argsOf(node, flow)
        const values = args.map((item) => item.value)
        inspect(node, callee, receiver, args, flow)
        const first = arg(args, 0) || fresh()
        if (/^(input|raw_input|os\.getenv)$/.test(name) || /^(flask\.)?request\./.test(name)) return source(node)
        if (['pathlib.Path', 'Path'].includes(name)) {
          if (values.length === 1 && values[0].path) return values[0]
          return pathJoin(values, true)
        }
        if (name === 'os.path.join' || (method === 'joinpath' && receiver?.path))
          return pathJoin(receiver?.path ? [receiver, ...values] : values, !!receiver?.path)
        if (['os.path.realpath', 'os.path.abspath'].includes(name))
          return canonical(first, name.endsWith('realpath') ? 'realpath' : 'abspath')
        if (method === 'resolve' && receiver?.path) return canonical(receiver, 'resolve')
        if (name === 'os.path.commonpath')
          return combine(values, { common: flow.invalid.has(first.id) ? undefined : first.items })
        if (name === 'werkzeug.utils.secure_filename')
          return memo('secure', [first], () => combine([first], { segment: 'secure' }))
        if (name === 'os.path.basename')
          return memo('basename', [first], () => combine([first], { segment: 'basename' }))
        if (name === 're.compile')
          return fresh({ strictRegex: typeof first.constant === 'string' && STRICT_PATTERNS.has(first.constant) })
        if (name === 're.fullmatch' || (method === 'fullmatch' && receiver?.strictRegex)) {
          const pattern = arg(args, 0, ['pattern'])
          const input = receiver?.strictRegex ? first : arg(args, 1, ['string'])
          if (
            input &&
            (receiver?.strictRegex || (typeof pattern?.constant === 'string' && STRICT_PATTERNS.has(pattern.constant)))
          )
            return combine(values, { regexInput: input })
        }
        if (method === 'startswith' && receiver?.canonical && first.boundary)
          return combine(values, { predicate: { target: receiver, base: first.boundary } })
        if (method === 'is_relative_to' && receiver?.canonical === 'resolve' && first.canonical === 'resolve')
          return combine(values, { predicate: { target: receiver, base: first } })
        if (method === 'get' && receiver?.entries && !flow.invalid.has(receiver.id)) {
          const options = [...receiver.entries.values(), ...values.slice(1)]
          return combine([receiver, ...values], { safe: options.every(fixed) })
        }
        if (['tarfile.open', 'tarfile.TarFile', 'tarfile.TarFile.open', 'zipfile.ZipFile'].includes(name))
          return combine(values, { archive: name.startsWith('tarfile.') ? 'tar' : 'zip', origin: node })
        if (receiver?.archive && ['getmembers', 'infolist'].includes(method))
          return memo('members', [receiver], () => combine([receiver], { collection: receiver }))
        if (receiver?.member && ['issym', 'islnk'].includes(method))
          return combine([receiver], { linkTest: { member: receiver, method } })
        if (receiver && MUTATORS.has(method)) {
          flow.invalid.add(receiver.id)
          flow.facts.clear()
        }
        // Unknown calls may mutate an archive/member/container passed to them.
        if (
          values.some((value) => value.archive || value.member || value.entries) ||
          (receiver?.archive && !['extract', 'extractall', 'getmembers', 'infolist'].includes(method))
        ) {
          flow.facts.clear()
          for (const value of values) if (value.entries) flow.invalid.add(value.id)
        }
        return combine([callee, ...values])
      }
      default:
        return combine(children(node).map((child) => evalNode(child, flow)))
    }
  }

  function bind(target: PythonNode | undefined, value: Value, flow: Flow): void {
    if (!target) return
    if (['VariableDeclaration', 'Parameter'].includes(target.type || '')) return bind(target.id, value, flow)
    if (['TupleExpression', 'ArrayExpression'].includes(target.type || '')) {
      ;(target.elements || []).forEach((item: PythonNode, i: number) => bind(item, value.items?.[i] || value, flow))
      return
    }
    if (target.type !== 'Identifier') {
      flow.facts.clear()
      if (target.object) flow.invalid.add(evalNode(target.object, flow).id)
    }
    const name = spelling(target)
    if (name) {
      for (const existing of flow.values.keys()) if (existing.startsWith(`${name}.`)) flow.values.delete(existing)
      flow.values.set(name, value)
    }
  }
  function refine(test: PythonNode | undefined, truth: boolean, flow: Flow): Flow {
    if (!test) return flow
    const op = operator(test)
    if (test.type === 'UnaryExpression' && ['!', 'not'].includes(op)) return refine(test.argument, !truth, flow)
    if (['BinaryExpression', 'LogicalExpression'].includes(test.type || '')) {
      if (['and', '&&', 'or', '||'].includes(op)) {
        const conjunction = ['and', '&&'].includes(op)
        if (conjunction === truth) return refine(test.right, truth, refine(test.left, truth, flow))
        return join(
          refine(test.left, truth, clone(flow)),
          refine(test.right, truth, refine(test.left, !truth, clone(flow)))
        )
      }
      const left = evalNode(test.left, flow)
      const right = evalNode(test.right, flow)
      if ((['==', '===', 'is'].includes(op) && truth) || (['!=', '!==', 'isnot'].includes(op) && !truth)) {
        for (const [target, base] of [
          [left, right],
          [right, left],
        ]) {
          if (target.common?.length === 2 && fixed(base) && base.canonical) {
            const root = target.common.find((item) => item.canonical && fixed(item) && key(item) === key(base))
            if (root) for (const item of target.common) if (item !== root) confined(item, base, flow)
          }
          if (fixed(base) && target.canonical && base.canonical) confined(target, base, flow)
          if (typeof base.constant === 'string') flow.facts.add(`safe:${target.id}`)
        }
      }
      if ((['!=', '!=='].includes(op) && truth) || (['==', '==='].includes(op) && !truth)) {
        for (const [target, constant] of [
          [left, right],
          [right, left],
        ])
          if (typeof constant.constant === 'string' && ['', '.', '..'].includes(constant.constant))
            flow.facts.add(`excluded:${target.id}:${constant.constant}`)
      }
      if (['in', 'notin', '!in'].includes(op)) {
        const positive = op === 'in' ? truth : !truth
        if (positive && right.parents && left.canonical === 'resolve') confined(right.parents, left, flow)
        const items = constantItems(right, flow)
        if (items) {
          if (positive) flow.facts.add(`safe:${left.id}`)
          else
            for (const item of items)
              if (['', '.', '..'].includes(String(item.constant)))
                flow.facts.add(`excluded:${left.id}:${item.constant}`)
        }
      }
    }
    const value = evalNode(test, flow)
    if (truth && value.predicate) confined(value.predicate.target, value.predicate.base, flow)
    if (truth && value.regexInput) flow.facts.add(`segment:${value.regexInput.id}`)
    if (!truth && value.linkTest) flow.facts.add(`${value.linkTest.method}:${value.linkTest.member.id}`)
    if (truth && value.segment === 'basename') flow.facts.add(`excluded:${value.id}:`)
    return flow
  }

  function clearLocals(nodes: PythonNode[], flow: Flow): void {
    for (const node of nodes) {
      if (['FunctionDefinition', 'ClassDefinition'].includes(node.type || '')) {
        if (node.id?.name) flow.values.set(node.id.name, fresh())
        continue
      }
      const target =
        node.type === 'VariableDeclaration' ? node.id : node.type === 'AssignmentExpression' ? node.left : undefined
      if (target?.type === 'Identifier') flow.values.set(target.name, fresh())
      clearLocals(children(node), flow)
    }
  }
  function statements(nodes: PythonNode[], initial: Flow): Flow {
    let flow = initial
    for (const node of nodes) {
      if (flow.stopped) break
      switch (node.type) {
        case 'FunctionDefinition': {
          const local = clone(flow)
          local.facts.clear()
          local.loops = []
          const prior = functionName
          functionName = node.id?.name || '<lambda>'
          clearLocals(body(node.body), local)
          for (const parameter of node.parameters || []) {
            const id = parameter.id || parameter
            if (!id.name) continue
            const value = ['self', 'cls'].includes(id.name) ? fresh() : source(id)
            // Conventional archive parameters are conservative type hints;
            // constructor/import provenance handles arbitrary receiver names.
            if (['tar', 'tf'].includes(id.name)) value.archive = 'tar'
            if (['zf', 'zip_file'].includes(id.name)) value.archive = 'zip'
            local.values.set(id.name, value)
          }
          statements(body(node.body), local)
          functionName = prior
          if (node.id?.name) flow.values.set(node.id.name, fresh())
          break
        }
        case 'ClassDefinition':
          statements(body(node.body), clone(flow))
          break
        case 'ScopedStatement':
        case 'BlockStatement':
        case 'Sequence':
          flow = statements(body(node), flow)
          break
        case 'IfStatement': {
          evalNode(node.test, flow)
          flow = join(
            statements(body(node.consequent), refine(node.test, true, clone(flow))),
            statements(body(node.alternative || node.alternate), refine(node.test, false, clone(flow)))
          )
          break
        }
        case 'ReturnStatement':
        case 'ThrowStatement':
        case 'RaiseStatement':
          evalNode(node.argument, flow)
          flow.stopped = true
          break
        case 'BreakStatement':
        case 'ContinueStatement':
          if (flow.loops.length) flow.skips.add(flow.loops[flow.loops.length - 1])
          flow.stopped = true
          break
        case 'RangeStatement':
        case 'ForStatement':
        case 'WhileStatement': {
          const loop = clone(flow)
          loop.facts.clear()
          const loopId = ++nextId
          loop.loops.push(loopId)
          const iterable = evalNode(node.right || node.test || node.init, loop)
          const archive = iterable.collection || (iterable.archive ? iterable : undefined)
          const member = source(node.value || node.left || node)
          if (archive) member.member = archive
          bind(node.value || node.left, member, loop)
          const iteration = statements(body(node.body), loop)
          const proofs: string[] = []
          if (archive && !iteration.stopped && !iteration.skips.has(loopId) && !iteration.invalid.has(iterable.id)) {
            const prefix = `member:${member.id}:`
            for (const fact of iteration.facts) {
              if (!fact.startsWith(prefix)) continue
              const dest = fact.slice(prefix.length)
              if (
                archive.archive === 'zip' ||
                ['issym', 'islnk'].every((method) => iteration.facts.has(`${method}:${member.id}`))
              )
                proofs.push(`all:${archive.id}:${dest}`)
            }
          }
          iteration.stopped = false
          iteration.loops.pop()
          flow = join(flow, iteration)
          for (const proof of proofs) flow.facts.add(proof)
          flow = statements(body(node.alternative || node.alternate), flow)
          break
        }
        case 'TryStatement': {
          const attempt = statements(body(node.body), clone(flow))
          let alternatives: Flow | undefined
          for (const handler of node.handlers || []) {
            const caught = statements(body(handler.body), clone(flow))
            alternatives = alternatives ? join(alternatives, caught) : caught
          }
          flow = alternatives ? join(attempt, alternatives) : attempt
          const stopped = flow.stopped
          flow.stopped = false
          flow = statements(body(node.finalizer), flow)
          flow.stopped ||= stopped
          break
        }
        default:
          evalNode(node, flow)
      }
    }
    return flow
  }

  statements(body(ast), {
    values: new Map(),
    facts: new Set(),
    invalid: new Set(),
    skips: new Set(),
    loops: [],
    stopped: false,
  })
  return findings
}
