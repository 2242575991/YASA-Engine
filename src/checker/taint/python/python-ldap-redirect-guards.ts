/** Checker-local, flow-sensitive Python UAST analysis. No global sanitizer tags. */
export type Domain = 'ldap-filter' | 'ldap-dn' | 'xpath' | 'redirect'
export type PythonNode = { type: string; [key: string]: any }
export interface GuardSinkRule {
  fsig: string
  library: string
  method: string
  domain: Domain
  cwe: string
  args: number[]
  keywordNames: string[]
}

const sink = (
  fsig: string,
  library: string,
  method: string,
  domain: Domain,
  cwe: string,
  args: number[],
  keywordNames: string[]
): GuardSinkRule => ({ fsig, library, method, domain, cwe, args, keywordNames })

export const CHECKER_ID = 'taint_flow_python_ldap_redirect_guard'
export const DEFAULT_RULE = {
  checkerIds: [CHECKER_ID],
  sinks: {
    FuncCallTaintSink: [
      ...['search_s', 'search', 'search_ext_s'].flatMap((method) => [
        sink(`ldap.${method}`, 'ldap', method, 'ldap-dn', 'CWE-90', [0], ['base']),
        sink(`ldap.${method}`, 'ldap', method, 'ldap-filter', 'CWE-90', [2], ['filterstr']),
      ]),
      sink('ldap3.Connection.search', 'ldap3', 'search', 'ldap-dn', 'CWE-90', [0], ['search_base']),
      sink('ldap3.Connection.search', 'ldap3', 'search', 'ldap-filter', 'CWE-90', [1], ['search_filter']),
      sink('lxml.etree._Element.xpath', 'lxml', 'xpath', 'xpath', 'CWE-643', [0], ['_path']),
      sink('lxml.etree.XPath', 'lxml', 'XPath', 'xpath', 'CWE-643', [0], ['path']),
      ...['findall', 'find'].map((method) =>
        sink(`xml.etree.ElementTree.Element.${method}`, 'xml.etree', method, 'xpath', 'CWE-643', [0], ['path'])
      ),
      ...[
        'flask.redirect',
        'django.shortcuts.redirect',
        'django.http.HttpResponseRedirect',
        'fastapi.responses.RedirectResponse',
        'starlette.responses.RedirectResponse',
      ].map((fsig) =>
        sink(fsig, fsig, fsig.split('.').pop()!, 'redirect', 'CWE-601', [0], ['location', 'to', 'redirect_to', 'url'])
      ),
    ],
  },
}

type Origins = Partial<Record<Domain, PythonNode>>
interface Value {
  origins: Origins
  symbol?: string
  literal?: unknown
  items?: Value[]
  entries?: Map<string, Value>
  parsed?: Value
}
interface State {
  env: Map<string, Value>
  facts: Map<Value, Set<string>>
}
export interface GuardFinding {
  node: PythonNode
  source: PythonNode
  rule: GuardSinkRule
}

const domains: Domain[] = ['ldap-filter', 'ldap-dn', 'xpath', 'redirect']
const empty = (): Value => ({ origins: {} })
const source = (node: PythonNode): Value => ({ origins: Object.fromEntries(domains.map((domain) => [domain, node])) })
const symbol = (name: string): Value => ({ origins: {}, symbol: name })
const nameOf = (node?: PythonNode): string => node?.name ?? node?.value ?? ''
const copy = (state: State): State => ({
  env: new Map(state.env),
  facts: new Map([...state.facts].map(([v, f]) => [v, new Set(f)])),
})
const children = (node: PythonNode): PythonNode[] =>
  Object.entries(node)
    .filter(([key]) => !['parent', '_meta', 'loc', 'rrefs', 'comments'].includes(key))
    .flatMap(([, value]) => (Array.isArray(value) ? value : [value]))
    .filter((value) => value && typeof value.type === 'string')

function combine(values: Value[]): Value {
  return { origins: Object.assign({}, ...values.map((value) => value.origins)) }
}

function join(left: State | null, right: State | null): State | null {
  if (!left) return right
  if (!right) return left
  const result: State = { env: new Map(), facts: new Map() }
  for (const key of new Set([...left.env.keys(), ...right.env.keys()])) {
    const a = left.env.get(key) ?? empty()
    const b = right.env.get(key) ?? empty()
    result.env.set(key, a === b ? a : combine([a, b]))
  }
  for (const [value, facts] of left.facts) {
    result.facts.set(value, new Set([...facts].filter((fact) => right.facts.get(value)?.has(fact))))
  }
  return result
}

/** Analyze each function boundary conservatively; arguments are untrusted inputs. */
export function scanPythonLdapRedirect(
  ast: PythonNode,
  rules: GuardSinkRule[] = DEFAULT_RULE.sinks.FuncCallTaintSink
): GuardFinding[] {
  const findings: GuardFinding[] = []
  const seen = new Set<string>()
  const importedLibraries = new Set<string>()
  const functions: PythonNode[] = []
  const functionSet = new Set<PythonNode>()
  const captures = new Map<PythonNode, State>()
  const initial: State = { env: new Map(), facts: new Map() }

  function addFact(state: State, value: Value, fact: string): void {
    const facts = state.facts.get(value) ?? new Set<string>()
    facts.add(fact)
    state.facts.set(value, facts)
  }

  function safe(value: Value, domain: Domain, state: State): boolean {
    if (!value.origins[domain]) return true
    const facts = state.facts.get(value) ?? new Set<string>()
    return (
      facts.has('allowlist') ||
      (domain === 'redirect' &&
        (facts.has('django') ||
          (facts.has('hostname') && facts.has('scheme')) ||
          ['noScheme', 'noNetloc', 'slash', 'noDoubleSlash', 'noBackslash'].every((fact) => facts.has(fact))))
    )
  }

  function collection(value: Value): string[] | undefined {
    const values =
      value.items ??
      (value.entries ? [...value.entries.keys()].map((key) => ({ origins: {}, literal: key })) : undefined)
    if (!values?.length || values.some((item) => typeof item.literal !== 'string' || Object.keys(item.origins).length))
      return undefined
    return values.map((item) => item.literal as string)
  }

  function callArgs(node: PythonNode): { positional: PythonNode[]; keywords: Map<string, PythonNode> } {
    const positional: PythonNode[] = []
    const keywords = new Map<string, PythonNode>()
    for (const arg of node.arguments ?? []) {
      if (arg.type === 'VariableDeclaration' && arg.init) keywords.set(nameOf(arg.id), arg.init)
      else positional.push(arg)
    }
    return { positional, keywords }
  }

  function matches(rule: GuardSinkRule, callee: string, method: string): boolean {
    if (rule.domain === 'redirect' || rule.method === 'XPath') return callee === rule.fsig
    if (method !== rule.method) return false
    if (callee.startsWith(`${rule.library}.`)) return true
    // Receiver parameters often have no static type. Require the corresponding
    // library import before using its method vocabulary as a conservative fallback.
    return (
      !/^(ldap|ldap3|lxml|xml\.etree)\./.test(callee) &&
      [...importedLibraries].some((library) => library === rule.library || library.startsWith(`${rule.library}.`))
    )
  }

  function evaluate(node: PythonNode | undefined, state: State): Value {
    if (!node) return empty()
    if (node.type === 'Literal') return { origins: {}, literal: node.value }
    if (node.type === 'Identifier') {
      if (state.env.has(node.name)) {
        const value = state.env.get(node.name)!
        return state.facts.get(value)?.has('allowlist') ? { ...value, origins: {} } : value
      }
      if (['request', 'user_input'].includes(node.name)) return source(node)
      if (['input', 'raw_input'].includes(node.name)) return symbol(node.name)
      return empty()
    }
    if (node.type === 'ImportExpression') {
      const from = nameOf(node.from)
      const imported = nameOf(node.imported)
      const qualified = from ? `${from}.${imported}` : imported
      importedLibraries.add(qualified)
      return symbol(qualified)
    }
    if (node.type === 'VariableDeclaration') return evaluate(node.init, state)
    if (['TupleExpression', 'ArrayExpression', 'SetExpression'].includes(node.type)) {
      const items = (node.elements ?? []).map((item: PythonNode) => evaluate(item, state))
      return { ...combine(items), items }
    }
    if (node.type === 'ObjectExpression') {
      const entries = new Map<string, Value>()
      const values: Value[] = []
      const items: Value[] = []
      for (const property of node.properties ?? []) {
        const key = evaluate(property.key, state)
        const value = evaluate(property.value, state)
        values.push(key, value)
        if (typeof key.literal === 'number' && key.literal === items.length) items.push(value)
        else if (typeof key.literal === 'string') entries.set(key.literal, value)
        else return combine(children(node).map((child) => evaluate(child, state)))
      }
      return { ...combine(values), ...(items.length && !entries.size ? { items } : { entries }) }
    }
    if (node.type === 'MemberAccess') {
      const object = evaluate(node.object, state)
      const property = nameOf(node.property)
      if (
        node.property?.type === 'Literal' ||
        node.computed ||
        node.isComputed ||
        ((object.entries || object.items) &&
          !['get', 'add', 'append', 'extend', 'update', 'setdefault', 'insert', '__setitem__'].includes(property))
      ) {
        const key = evaluate(node.property, state)
        if (object.entries)
          return typeof key.literal === 'string'
            ? (object.entries.get(key.literal) ?? empty())
            : combine([...object.entries.values()])
        if (object.items) return combine(object.items)
        return combine([object, key])
      }
      const qualified = object.symbol ? `${object.symbol}.${property}` : undefined
      if (qualified === 'sys.argv' || qualified === 'os.environ') return { ...source(node), symbol: qualified }
      return { origins: object.origins, symbol: qualified, parsed: object.parsed }
    }
    if (node.type === 'CallExpression' || node.type === 'NewExpression') {
      const calleeValue = evaluate(node.callee, state)
      const callee = calleeValue.symbol ?? ''
      const method = nameOf(node.callee?.property) || nameOf(node.callee)
      const { positional, keywords } = callArgs(node)
      const positionalValues = positional.map((arg) => evaluate(arg, state))
      const keywordValues = new Map([...keywords].map(([name, arg]) => [name, evaluate(arg, state)]))
      const argument = (index: number, ...names: string[]): Value => {
        for (const name of names) if (keywordValues.has(name)) return keywordValues.get(name)!
        return positionalValues[index] ?? empty()
      }
      for (const rule of rules) {
        if (!matches(rule, callee, method)) continue
        const selected = [
          ...rule.args.map((index) => positionalValues[index]),
          ...rule.keywordNames.map((name) => keywordValues.get(name)),
        ].filter((value): value is Value => !!value)
        for (const value of selected) {
          if (safe(value, rule.domain, state)) continue
          const key = `${node.loc?.start?.line}:${node.loc?.start?.column}:${rule.cwe}:${rule.domain}`
          if (seen.has(key)) continue
          seen.add(key)
          findings.push({ node, source: value.origins[rule.domain]!, rule })
        }
      }
      const escapes: Record<string, Domain> = {
        'ldap.filter.escape_filter_chars': 'ldap-filter',
        'ldap.dn.escape_dn_chars': 'ldap-dn',
        'ldap3.utils.conv.escape_filter_chars': 'ldap-filter',
        'ldap3.utils.dn.escape_rdn': 'ldap-dn',
      }
      if (escapes[callee]) {
        const result = { ...argument(0), origins: { ...argument(0).origins } }
        delete result.origins[escapes[callee]]
        return result
      }
      if (callee === 'urllib.parse.urlparse' || callee === 'urllib.parse.urlsplit')
        return { origins: {}, parsed: argument(0, 'url') }
      if (callee === 'django.utils.http.url_has_allowed_host_and_scheme') return combine(positionalValues)
      if (['input', 'raw_input', 'os.getenv'].includes(callee)) return source(node)
      if (callee === 'ldap.initialize' || callee === 'ldap.open') return symbol('ldap.connection')
      if (callee === 'ldap3.Connection') return symbol('ldap3.Connection')
      if (
        callee.startsWith('lxml.etree.') &&
        ['fromstring', 'parse', 'Element', 'SubElement', 'getroot'].includes(method)
      )
        return symbol('lxml.etree._Element')
      if (callee.startsWith('xml.etree.ElementTree.') && ['fromstring', 'parse', 'Element', 'getroot'].includes(method))
        return symbol('xml.etree.ElementTree.Element')
      const receiver = node.callee?.type === 'MemberAccess' ? evaluate(node.callee.object, state) : empty()
      if (method === 'get' && receiver.entries) return combine([...receiver.entries.values(), argument(1)])
      if (['add', 'append', 'extend', 'update', 'setdefault', 'insert', '__setitem__'].includes(method)) {
        // An observable mutation invalidates constant allowlists and route maps.
        for (const [name, value] of state.env)
          if (value === receiver)
            state.env.set(name, combine([receiver, ...positionalValues, ...keywordValues.values()]))
      }
      if (node.callee?.type === 'MemberAccess' && method === 'format')
        return combine([receiver, ...positionalValues, ...keywordValues.values()])
      // Opaque calls may mutate an allowlist or route map passed by reference.
      // Keep its taint but stop claiming the container is a known constant.
      for (const argumentValue of [receiver, ...positionalValues, ...keywordValues.values()]) {
        if (!argumentValue.items && !argumentValue.entries) continue
        const unknown = combine([argumentValue])
        for (const [name, value] of state.env) if (value === argumentValue) state.env.set(name, unknown)
      }
      return combine([receiver, ...positionalValues, ...keywordValues.values()])
    }
    if (node.type === 'ConditionalExpression') {
      evaluate(node.test, state)
      const yes = copy(state)
      const no = copy(state)
      refine(node.test, true, yes)
      refine(node.test, false, no)
      const a = evaluate(node.consequent, yes)
      const b = evaluate(node.alternative, no)
      const strip = (value: Value, branch: State): Value => ({
        origins: Object.fromEntries(
          domains.filter((domain) => !safe(value, domain, branch)).map((domain) => [domain, value.origins[domain]])
        ),
      })
      return combine([strip(a, yes), strip(b, no)])
    }
    if (node.type === 'AssignmentExpression') {
      const value =
        node.operator === '='
          ? evaluate(node.right, state)
          : combine([evaluate(node.left, state), evaluate(node.right, state)])
      assign(node.left, value, state)
      return value
    }
    return combine(children(node).map((child) => evaluate(child, state)))
  }

  function refine(node: PythonNode | undefined, truth: boolean, state: State): void {
    if (!node) return
    const op = node.operator
    if (node.type === 'UnaryExpression' && ['not', '!'].includes(op)) return refine(node.argument, !truth, state)
    if (
      node.type === 'BinaryExpression' &&
      ((truth && ['and', '&&'].includes(op)) || (!truth && ['or', '||'].includes(op)))
    ) {
      refine(node.left, truth, state)
      refine(node.right, truth, state)
      return
    }
    if (node.type === 'BinaryExpression') {
      const left = evaluate(node.left, state)
      const right = evaluate(node.right, state)
      const member = node.left?.type === 'MemberAccess' ? node.left : undefined
      const parsed = member ? evaluate(member.object, state).parsed : undefined
      const positiveIn = (op === 'in' && truth) || (['not in', '!in'].includes(op) && !truth)
      const equality = (['==', '==='].includes(op) && truth) || (['!=', '!=='].includes(op) && !truth)
      if (positiveIn) {
        const allowed = collection(right)
        if (allowed) {
          if (parsed && nameOf(member!.property) === 'hostname' && allowed.every(validHost))
            addFact(state, parsed, 'hostname')
          else if (
            parsed &&
            nameOf(member!.property) === 'scheme' &&
            allowed.every((scheme) => ['http', 'https'].includes(scheme))
          )
            addFact(state, parsed, 'scheme')
          else if (!parsed) addFact(state, left, 'allowlist')
        }
      }
      if (equality && typeof right.literal === 'string') {
        if (parsed && right.literal === '' && ['scheme', 'netloc'].includes(nameOf(member!.property)))
          addFact(state, parsed, nameOf(member!.property) === 'scheme' ? 'noScheme' : 'noNetloc')
        else if (!parsed) addFact(state, left, 'allowlist')
      }
      if (((['not in', '!in'].includes(op) && truth) || (op === 'in' && !truth)) && left.literal === '\\')
        addFact(state, right, 'noBackslash')
    }
    if (node.type === 'MemberAccess' && !truth) {
      const value = evaluate(node.object, state).parsed
      if (value && ['scheme', 'netloc'].includes(nameOf(node.property)))
        addFact(state, value, nameOf(node.property) === 'scheme' ? 'noScheme' : 'noNetloc')
    }
    if (node.type === 'CallExpression') {
      const callee = evaluate(node.callee, state).symbol
      const { positional, keywords } = callArgs(node)
      const arg = (index: number, name: string): Value => evaluate(keywords.get(name) ?? positional[index], state)
      if (callee === 'django.utils.http.url_has_allowed_host_and_scheme' && truth) {
        const hosts = arg(1, 'allowed_hosts')
        const allowed = collection(hosts) ?? (typeof hosts.literal === 'string' ? [hosts.literal] : undefined)
        if (allowed?.length && allowed.every(validHost) && arg(2, 'require_https').literal === true)
          addFact(state, arg(0, 'url'), 'django')
      }
      if (node.callee?.type === 'MemberAccess' && nameOf(node.callee.property) === 'startswith') {
        const value = evaluate(node.callee.object, state)
        const prefix = arg(0, 'prefix').literal
        if (prefix === '/' && truth) addFact(state, value, 'slash')
        if (prefix === '//' && !truth) addFact(state, value, 'noDoubleSlash')
      }
    }
  }

  function validHost(host: string): boolean {
    return host.length > 0 && !/[*/\\:@?#\s]/.test(host)
  }

  function assign(target: PythonNode, value: Value, state: State): void {
    if (target?.type === 'Identifier') state.env.set(target.name, value)
    else if (['TupleExpression', 'ArrayExpression'].includes(target?.type)) {
      for (const [index, element] of (target.elements ?? []).entries())
        assign(element, value.items?.[index] ?? value, state)
    } else if (target?.type === 'MemberAccess') {
      const owner = evaluate(target.object, state)
      for (const [name, current] of state.env) if (current === owner) state.env.set(name, combine([owner, value]))
    }
  }

  function importNode(node: PythonNode, state: State): void {
    // uast4py represents imports as ImportExpression, optionally wrapped in an assignment.
    const from = nameOf(node.from)
    const imported = nameOf(node.imported)
    const qualified = from ? `${from}.${imported}` : imported
    const local = nameOf(node.local ?? node.alias) || imported.split('.')[0]
    if (!qualified) return
    importedLibraries.add(qualified)
    state.env.set(local, symbol(from ? qualified : imported.split('.')[0]))
  }

  function block(node: PythonNode | PythonNode[] | undefined, state: State): State | null {
    if (!node) return state
    if (Array.isArray(node)) {
      let current: State | null = state
      for (const statement of node) {
        if (!current) break
        current = block(statement, current)
      }
      return current
    }
    switch (node.type) {
      case 'CompileUnit':
      case 'ScopedStatement':
        return block(node.body, state)
      case 'FunctionDefinition':
        if (!functionSet.has(node)) {
          functionSet.add(node)
          functions.push(node)
          captures.set(node, state)
        }
        state.env.set(nameOf(node.id), empty())
        return state
      case 'ClassDefinition':
        block(node.body, copy(state))
        return state
      case 'ImportExpression':
        importNode(node, state)
        return state
      case 'VariableDeclaration':
        if (
          node.init?.type === 'ImportExpression' &&
          !node.init.from &&
          nameOf(node.id) === nameOf(node.init.imported).split('.')[0]
        ) {
          evaluate(node.init, state)
          assign(node.id, symbol(nameOf(node.id)), state)
        } else assign(node.id, evaluate(node.init, state), state)
        return state
      case 'ExpressionStatement':
        if (node.expression?.type === 'ImportExpression') importNode(node.expression, state)
        else evaluate(node.expression, state)
        return state
      case 'IfStatement': {
        evaluate(node.test, state)
        const yes = copy(state)
        const no = copy(state)
        refine(node.test, true, yes)
        refine(node.test, false, no)
        return join(block(node.consequent, yes), block(node.alternative, no))
      }
      case 'ReturnStatement':
      case 'ThrowStatement':
        evaluate(node.argument, state)
        return null
      case 'WhileStatement':
      case 'ForStatement':
      case 'RangeStatement': {
        // Finite taint/constant lattice, with the zero-iteration path retained.
        // Revisit sinks when a back edge introduces taint; no iteration quota.
        block(node.init, state)
        let head = copy(state)
        const signature = (current: State): string =>
          JSON.stringify(
            [...current.env].map(([name, value]) => [
              name,
              Object.keys(value.origins).sort(),
              value.symbol,
              value.literal,
              !!value.items,
              !!value.entries,
              !!value.parsed,
              domains.filter((domain) => safe(value, domain, current)),
              [...current.env].filter(([, alias]) => alias === value).map(([aliasName]) => aliasName),
              [...current.env]
                .filter(([, parsedTarget]) => parsedTarget === value.parsed)
                .map(([targetName]) => targetName),
            ])
          )
        while (true) {
          const body = copy(head)
          evaluate(node.test ?? node.right, body)
          if (node.key) assign(node.key, evaluate(node.right, body), body)
          if (node.value) assign(node.value, evaluate(node.right, body), body)
          const tail = block(node.body, body)
          if (tail) evaluate(node.update, tail)
          const next = join(state, tail)!
          if (signature(next) === signature(head)) return next
          head = next
        }
      }
      case 'TryStatement': {
        let result = block(node.body, copy(state))
        for (const handler of node.handlers ?? []) result = join(result, block(handler.body, copy(state)))
        return result ? block(node.finalizer, result) : null
      }
      default:
        evaluate(node, state)
        return state
    }
  }

  const global = block(ast, initial) ?? initial
  for (let index = 0; index < functions.length; index++) {
    const fn = functions[index]
    const state = copy(global)
    for (const [name, value] of captures.get(fn)?.env ?? []) state.env.set(name, value)
    for (const parameter of fn.parameters ?? []) {
      const id = parameter.id ?? parameter
      state.env.set(nameOf(id), ['self', 'cls'].includes(nameOf(id)) ? empty() : source(id))
    }
    block(fn.body, state)
  }
  return findings
}
