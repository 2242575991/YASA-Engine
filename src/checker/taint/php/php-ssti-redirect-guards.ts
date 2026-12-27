/** Conservative local PHP proofs; PhpAnalyzer still verifies source-to-sink taint. */
export type PhpNode = { type: string; [key: string]: any }
export type PhpSinkRule = { fsig: string; args: string[]; calleeType?: string; attribute: string }

export const PHP_SSTI_REDIRECT_SINKS: readonly PhpSinkRule[] = [
  { fsig: 'createTemplate', calleeType: 'Twig\\Environment', args: ['0'], attribute: 'CWE-1336' },
  { fsig: '__construct', calleeType: 'Twig\\Loader\\ArrayLoader', args: ['0'], attribute: 'CWE-1336' },
  ...['fetch', 'display'].map((fsig) => ({ fsig, calleeType: 'Smarty', args: ['0'], attribute: 'CWE-1336' })),
  { fsig: 'render', calleeType: 'Illuminate\\Support\\Facades\\Blade', args: ['0'], attribute: 'CWE-1336' },
  { fsig: 'eval', args: ['0'], attribute: 'CWE-94' },
  { fsig: 'create_function', args: ['0', '1'], attribute: 'CWE-94' },
  { fsig: 'header', args: ['0'], attribute: 'CWE-601' },
  {
    fsig: '__construct',
    calleeType: 'Symfony\\Component\\HttpFoundation\\RedirectResponse',
    args: ['0'],
    attribute: 'CWE-601',
  },
  { fsig: 'to', calleeType: 'Illuminate\\Routing\\Redirector', args: ['0'], attribute: 'CWE-601' },
  { fsig: 'redirect', args: ['0'], attribute: 'CWE-601' },
]

type Value = {
  text?: string
  literal?: unknown
  parts?: Value[]
  entries?: Array<{ key: Value; value: Value }>
  choices?: Value[]
  encoded?: boolean
  className?: string
  urlParts?: Value
  component?: { url: Value; field: string }
  origins?: PhpNode[]
}
type Fact = 'relative' | 'no-protocol' | 'no-lf' | 'scheme' | 'host' | 'redirect' | 'template-file'
type State = {
  vars: Map<string, Value>
  facts: Map<Value, Set<Fact>>
  invalid: Set<Value>
  references: Set<string>
  constants: Set<string>
  imports: Map<string, string>
  escapes: State[]
  stop?: 'exit' | 'break' | 'continue'
}
export type PhpArgument = { index: number; safe: boolean; origins: PhpNode[] }
export type PhpAssessment = { node: PhpNode; owner: PhpNode; sink: PhpSinkRule; arguments: PhpArgument[] }

const FACTS: Fact[] = ['relative', 'no-protocol', 'no-lf', 'scheme', 'host', 'redirect', 'template-file']
const PURE = new Set([
  'chr',
  'in_array',
  'preg_match',
  'str_starts_with',
  'str_contains',
  'strpos',
  'isset',
  'is_string',
  'parse_url',
  'rawurlencode',
  'urlencode',
  'rawurldecode',
  'urldecode',
  'htmlspecialchars',
  'htmlentities',
  'trim',
  'strtolower',
  'strtoupper',
  'str_replace',
  'sprintf',
  'substr',
])

function freshState(imports = new Map<string, string>()): State {
  return {
    vars: new Map(),
    facts: new Map(),
    invalid: new Set(),
    references: new Set(),
    constants: new Set(),
    imports,
    escapes: [],
  }
}

function fork(state: State): State {
  return {
    ...state,
    vars: new Map(state.vars),
    facts: new Map([...state.facts].map(([v, f]) => [v, new Set(f)])),
    invalid: new Set(state.invalid),
    references: new Set(state.references),
    constants: new Set(state.constants),
    escapes: [],
  }
}

function children(node: PhpNode): PhpNode[] {
  return Object.entries(node).flatMap(([key, value]) => {
    if (['parent', '_meta', 'loc', 'comments'].includes(key)) return []
    return (Array.isArray(value) ? value : [value]).filter(
      (child): child is PhpNode => child && typeof child.type === 'string'
    )
  })
}

function nameOf(node: PhpNode | undefined): string {
  return node?.type === 'Identifier' ? String(node.name).replace(/^\\/, '').toLowerCase() : ''
}

function sourceNodes(values: Value[]): PhpNode[] {
  return [
    ...new Set(
      values.flatMap((v) => v.origins || sourceNodes(v.parts || v.choices || v.entries?.map((e) => e.value) || []))
    ),
  ]
}

function addFact(state: State, value: Value, fact: Fact): void {
  const facts = state.facts.get(value) || new Set<Fact>()
  facts.add(fact)
  state.facts.set(value, facts)
}

function fixedOrigin(text: string): boolean {
  if (!/^https?:\/\/[^/?#]+\//i.test(text) || /[\\\s]/.test(text)) return false
  try {
    const url = new URL(text)
    return !!url.hostname && !url.username && !url.password
  } catch {
    return false
  }
}

function templateFile(text: string | undefined): boolean {
  return !!text && !text.includes('..') && /^(?:[a-zA-Z0-9_-]+\/)*[a-zA-Z0-9_.-]+\.(?:tpl|twig|html|php)$/.test(text)
}

export class PhpSstiRedirectGuards {
  readonly assessments = new Map<PhpNode, PhpAssessment>()
  private owner!: PhpNode
  private projections = new WeakMap<Value, Map<string, Value>>()

  analyze(root: PhpNode): void {
    this.owner = root
    const imports = new Map<string, string>()
    // PHP use aliases are lexical and apply to function bodies as well.
    const collect = (node: PhpNode): void => {
      if (node.type === 'ImportExpression' && typeof node.from?.value === 'string') {
        const full = node.from.value.replace(/^\\/, '').toLowerCase()
        imports.set(nameOf(node.local) || full.split('\\').pop()!, full)
      }
      if (node.type !== 'FunctionDefinition') for (const child of children(node)) collect(child)
    }
    collect(root)
    this.statement(root, freshState(imports))
  }

  isSafe(node: PhpNode, index: number): boolean {
    return this.assessments.get(node)?.arguments.find((arg) => arg.index === index)?.safe === true
  }

  getRisks(owner: PhpNode): PhpAssessment[] {
    return [...this.assessments.values()].filter(
      (site) => site.owner === owner && site.arguments.some((arg) => !arg.safe)
    )
  }

  private project(url: Value, field: string): Value {
    const fields = this.projections.get(url) || new Map<string, Value>()
    if (!fields.has(field)) fields.set(field, { component: { url, field }, origins: sourceNodes([url]) })
    this.projections.set(url, fields)
    return fields.get(field)!
  }

  private constant(value: Value, state: State): boolean {
    if (state.invalid.has(value)) return false
    if (value.text !== undefined || value.literal !== undefined) return true
    const nested = value.parts || value.choices || value.entries?.map((entry) => entry.value)
    return !!nested?.length && nested.every((part) => this.constant(part, state))
  }

  private safe(value: Value, state: State, kind: 'redirect' | 'template' | 'file'): boolean {
    if (state.invalid.has(value)) return false
    if (this.constant(value, state)) return true
    const facts = state.facts.get(value)
    if (kind === 'file' && facts?.has('template-file')) return true
    if (kind === 'redirect' && facts?.has('redirect')) return true
    if (value.choices?.length) return value.choices.every((choice) => this.safe(choice, state, kind))
    if (kind !== 'redirect') return false
    if (facts?.has('redirect') || (facts?.has('scheme') && facts.has('host'))) return true
    if (facts?.has('relative') && facts.has('no-protocol') && facts.has('no-lf')) return true
    if (!value.parts?.length) return false
    const dynamic = value.parts.findIndex((part) => part.text === undefined)
    const prefix = value.parts
      .slice(0, dynamic)
      .map((part) => part.text)
      .join('')
    return (
      dynamic > 0 &&
      fixedOrigin(prefix) &&
      value.parts
        .slice(dynamic)
        .every(
          (part) =>
            !state.invalid.has(part) && (part.encoded || (part.text !== undefined && !/[\\\r\n]/.test(part.text)))
        )
    )
  }

  private record(node: PhpNode, sink: PhpSinkRule, args: Value[], state: State): void {
    const assessed = sink.args.map((selector): PhpArgument => {
      const index = Number(selector)
      let value = args[index] || {}
      let ignored = false
      if (sink.fsig === 'header') {
        const parts = value.parts || [value]
        const first = parts[0]?.text
        if (first !== undefined) {
          if (/^location:/i.test(first)) {
            const rest = first.replace(/^location:[ \t]*/i, '')
            const pieces = [...(rest ? [{ text: rest }] : []), ...parts.slice(1)]
            value = pieces.length === 1 ? pieces[0] : { parts: pieces }
            if (!pieces.length) value = { text: '' }
          } else if (/^[a-z0-9-]+:/i.test(first) || this.constant(value, state)) ignored = true
        }
      }
      const kind = sink.attribute === 'CWE-601' ? 'redirect' : sink.calleeType === 'Smarty' ? 'file' : 'template'
      return { index, safe: ignored || this.safe(value, state, kind), origins: sourceNodes([value]) }
    })
    const previous = this.assessments.get(node)
    // A site may be visited from several switch arms or loop edges. Every visit must be safe.
    if (previous)
      for (const arg of assessed) {
        const old = previous.arguments.find((item) => item.index === arg.index)
        if (old) {
          arg.safe = arg.safe && old.safe
          arg.origins = [...new Set([...old.origins, ...arg.origins])]
        }
      }
    this.assessments.set(node, { node, owner: this.owner, sink, arguments: assessed })
  }

  private merge(target: State, branches: State[]): void {
    target.invalid = new Set([...target.invalid, ...branches.flatMap((branch) => [...branch.invalid])])
    target.references = new Set([...target.references, ...branches.flatMap((branch) => [...branch.references])])
    target.escapes.push(...branches.flatMap((branch) => branch.escapes), ...branches.filter((branch) => branch.stop))
    const live = branches.filter((branch) => !branch.stop)
    if (!live.length) {
      target.stop = branches[0]?.stop || 'exit'
      return
    }
    target.stop = undefined
    target.vars = new Map()
    target.facts = new Map()
    for (const name of new Set(live.flatMap((branch) => [...branch.vars.keys()]))) {
      const values = live.map((branch) => branch.vars.get(name) || {})
      const first = values[0]
      const joined: Value = values.every((value) => value === first) ? first : { choices: values }
      if (values.every((value) => value.className === first.className)) joined.className = first.className
      target.vars.set(name, joined)
      for (const fact of FACTS)
        if (live.every((branch, index) => branch.facts.get(values[index])?.has(fact))) addFact(target, joined, fact)
      if (live.every((branch, index) => this.safe(values[index], branch, 'redirect')))
        addFact(target, joined, 'redirect')
      if (live.every((branch, index) => this.safe(values[index], branch, 'file')))
        addFact(target, joined, 'template-file')
    }
  }

  private invalidate(node: PhpNode | undefined, state: State): void {
    if (!node) return
    if (node.type === 'Identifier') {
      const old = state.vars.get(node.name)
      if (old) state.invalid.add(old)
      state.vars.set(node.name, { origins: old ? sourceNodes([old]) : [node], className: old?.className })
    } else if (node.type === 'MemberAccess') this.invalidate(node.object, state)
    else for (const child of children(node)) this.invalidate(child, state)
  }

  private forgetProofs(state: State): void {
    for (const [name] of state.vars)
      if (!state.constants.has(name)) this.invalidate({ type: 'Identifier', name }, state)
    state.facts.clear()
  }

  private className(node: PhpNode | undefined, state: State): string {
    const name = nameOf(node)
    return (
      state.imports.get(name) ||
      (
        {
          environment: 'twig\\environment',
          arrayloader: 'twig\\loader\\arrayloader',
          blade: 'illuminate\\support\\facades\\blade',
          redirectresponse: 'symfony\\component\\httpfoundation\\redirectresponse',
          redirector: 'illuminate\\routing\\redirector',
        } as Record<string, string>
      )[name] ||
      name
    )
  }

  private value(node: PhpNode | undefined, state: State): Value {
    if (!node) return {}
    switch (node.type) {
      case 'Literal':
        return typeof node.value === 'string' ? { text: node.value, literal: node.value } : { literal: node.value }
      case 'Identifier': {
        if (state.references.has(node.name)) return { origins: [node] }
        if (!state.vars.has(node.name)) state.vars.set(node.name, { origins: [node] })
        return state.vars.get(node.name)!
      }
      case 'AssignmentExpression': {
        const right = this.value(node.right, state)
        if (node._meta?.byref) {
          for (const side of [node.left, node.right]) {
            this.invalidate(side, state)
            if (side?.type === 'Identifier') state.references.add(side.name)
          }
          return { origins: sourceNodes([right]) }
        }
        if (node.left?.type === 'Identifier' && node.operator === '=') state.vars.set(node.left.name, right)
        else {
          let root = node.left
          while (root?.type === 'MemberAccess') root = root.object
          const old = root?.type === 'Identifier' ? state.vars.get(root.name) : undefined
          this.invalidate(node.left, state)
          this.forgetProofs(state)
          if (root?.type === 'Identifier')
            state.vars.set(root.name, { origins: sourceNodes([old || {}, right]), className: old?.className })
        }
        return right
      }
      case 'ObjectExpression':
        return {
          entries: (node.properties || []).map((p: PhpNode) => ({
            key: this.value(p.key, state),
            value: this.value(p.value, state),
          })),
        }
      case 'ArrayExpression':
      case 'TupleExpression':
        return {
          entries: (node.elements || []).map((e: PhpNode, index: number) => ({
            key: { literal: index },
            value: this.value(e, state),
          })),
        }
      case 'MemberAccess': {
        const object = this.value(node.object, state)
        const property = node.computed ? this.value(node.property, state) : { text: nameOf(node.property) }
        if (!state.invalid.has(object)) {
          if (object.urlParts && property.text !== undefined) return this.project(object.urlParts, property.text)
          if (object.entries?.length) return { choices: object.entries.map((entry) => entry.value) }
        }
        return { origins: [node, ...sourceNodes([object, property])] }
      }
      case 'BinaryExpression': {
        const left = this.value(node.left, state)
        if (['&&', '||', 'and', 'or'].includes(node.operator)) {
          const yes = fork(state),
            no = fork(state)
          const and = ['&&', 'and'].includes(node.operator)
          this.refine(node.left, and, yes)
          this.refine(node.left, !and, no)
          const right = this.value(node.right, yes)
          this.merge(state, [yes, no])
          // PHP UAST also represents ?? as ||. Keeping both values is conservative.
          return { choices: [left, right] }
        }
        const right = this.value(node.right, state)
        if (!['+', '.'].includes(node.operator)) return { origins: sourceNodes([left, right]) }
        if (left.text !== undefined && right.text !== undefined) return { text: left.text + right.text }
        return { parts: [...(left.parts || [left]), ...(right.parts || [right])] }
      }
      case 'CallExpression':
      case 'NewExpression': {
        const name = nameOf(node.callee)
        const receiver = node.callee?.type === 'MemberAccess' ? this.value(node.callee.object, state) : undefined
        const method = nameOf(node.callee?.property)
        let className =
          node.type === 'NewExpression'
            ? this.className(node.callee, state)
            : receiver?.className || this.className(node.callee?.object, state)
        // Parameter type hints are absent in this PHP UAST. Keep Twig's distinctive
        // source-compilation method detectable when no receiver class survives.
        if (method === 'createtemplate' && !receiver?.className) className = 'twig\\environment'
        const args: Value[] = (node.arguments || []).map((arg: PhpNode) => this.value(arg, state))
        const sink = PHP_SSTI_REDIRECT_SINKS.find((rule) =>
          rule.calleeType
            ? rule.calleeType.toLowerCase() === className &&
              (node.type === 'NewExpression' ? rule.fsig === '__construct' : rule.fsig.toLowerCase() === method)
            : node.type === 'CallExpression' && rule.fsig === name
        )
        if (sink) this.record(node, sink, args, state)
        if (node.type === 'NewExpression') return { className, origins: sourceNodes(args) }
        if (name === 'redirect' && !args.length) return { className: 'illuminate\\routing\\redirector' }
        if (name === 'parse_url') {
          const field = { php_url_host: 'host', php_url_scheme: 'scheme' }[
            nameOf(node.arguments?.[1]) as 'php_url_host' | 'php_url_scheme'
          ]
          return field ? this.project(args[0] || {}, field) : { urlParts: args[0] || {}, origins: sourceNodes(args) }
        }
        if (name === 'rawurlencode') return { encoded: true, origins: sourceNodes(args) }
        if (name === 'chr' && typeof args[0]?.literal === 'number' && Number.isInteger(args[0].literal))
          return { text: String.fromCharCode(args[0].literal & 255) }
        if (name === 'preg_match' && node.arguments?.[2]) this.invalidate(node.arguments[2], state)
        if (!sink && !PURE.has(name) && !['exit', 'die', 'echo', 'print'].includes(name)) this.forgetProofs(state)
        return { origins: [node, ...sourceNodes(args)] }
      }
      case 'ConditionalExpression': {
        this.value(node.test, state)
        const yes = fork(state),
          no = fork(state)
        this.refine(node.test, true, yes)
        this.refine(node.test, false, no)
        const values = [this.value(node.consequent, yes), this.value(node.alternative || node.alternate, no)]
        this.merge(state, [yes, no])
        const result = { choices: values }
        if (values.every((v, index) => this.safe(v, index ? no : yes, 'redirect'))) addFact(state, result, 'redirect')
        return result
      }
      case 'UnaryExpression':
      case 'UpdateExpression': {
        const argument = this.value(node.argument, state)
        if (['++', '--', '&'].includes(node.operator)) this.invalidate(node.argument, state)
        return { origins: sourceNodes([argument]) }
      }
      case 'ImportExpression':
        if (typeof node.from?.value !== 'string') this.forgetProofs(state)
        return {}
      default:
        return { origins: sourceNodes(children(node).map((child) => this.value(child, state))) }
    }
  }

  private hasEffects(node: PhpNode): boolean {
    if (['AssignmentExpression', 'UpdateExpression', 'NewExpression'].includes(node.type)) return true
    if (node.type === 'UnaryExpression' && ['++', '--', '&'].includes(node.operator)) return true
    if (
      node.type === 'CallExpression' &&
      (!PURE.has(nameOf(node.callee)) || (nameOf(node.callee) === 'preg_match' && node.arguments?.length > 2))
    )
      return true
    return children(node).some((child) => this.hasEffects(child))
  }

  private allow(value: Value, texts: string[], state: State): void {
    if (!texts.length || state.invalid.has(value)) return
    if (texts.every(templateFile)) addFact(state, value, 'template-file')
    const component = value.component
    if (!component || state.invalid.has(component.url)) return
    if (component.field === 'scheme' && texts.every((s) => ['http', 'https'].includes(s)))
      addFact(state, component.url, 'scheme')
    if (component.field === 'host' && texts.every((s) => /^(?:[a-zA-Z0-9-]+\.)*[a-zA-Z0-9-]+$/.test(s)))
      addFact(state, component.url, 'host')
  }

  private refine(test: PhpNode | undefined, truth: boolean, state: State): void {
    if (!test || this.hasEffects(test)) return
    if (test.type === 'UnaryExpression' && test.operator === '!') {
      this.refine(test.argument, !truth, state)
      return
    }
    if (test.type === 'BinaryExpression') {
      const op = test.operator,
        and = ['&&', 'and'].includes(op),
        or = ['||', 'or'].includes(op)
      if (and || or) {
        if ((and && truth) || (or && !truth)) {
          this.refine(test.left, truth, state)
          this.refine(test.right, truth, state)
        } else {
          const short = fork(state),
            long = fork(state)
          this.refine(test.left, truth, short)
          this.refine(test.left, !truth, long)
          this.refine(test.right, truth, long)
          this.merge(state, [short, long])
        }
        return
      }
      if (!['===', '!=='].includes(op)) return
      const equal = op === '===' ? truth : !truth
      const literal = test.left?.type === 'Literal' ? test.left : test.right
      const subject = literal === test.left ? test.right : test.left
      if (literal?.type !== 'Literal' || !subject) return
      if (equal && typeof literal.value === 'string') this.allow(this.value(subject, state), [literal.value], state)
      if (subject.type === 'CallExpression') {
        const name = nameOf(subject.callee)
        if (typeof literal.value === 'boolean' && ['in_array', 'str_starts_with', 'str_contains'].includes(name))
          this.refine(subject, equal ? literal.value : !literal.value, state)
        if (name === 'preg_match' && literal.value === 1 && equal) this.refine(subject, true, state)
        if (
          name === 'strpos' &&
          literal.value === 0 &&
          !equal &&
          this.value(subject.arguments?.[1], state).text === '//'
        )
          addFact(state, this.value(subject.arguments?.[0], state), 'no-protocol')
      }
      return
    }
    if (test.type !== 'CallExpression') return
    const name = nameOf(test.callee),
      args = test.arguments || []
    if (name === 'in_array' && truth && args[2]?.type === 'Literal' && args[2].value === true) {
      const list = this.value(args[1], state)
      if (
        !state.invalid.has(list) &&
        list.entries?.length &&
        list.entries.every((entry) => entry.value.text !== undefined)
      )
        this.allow(
          this.value(args[0], state),
          list.entries.map((entry) => entry.value.text!),
          state
        )
    }
    if (!truth && ['str_starts_with', 'str_contains'].includes(name)) {
      const text = this.value(args[1], state).text,
        subject = this.value(args[0], state)
      if (text === '//') addFact(state, subject, 'no-protocol')
      if (name === 'str_contains' && text === '\n') addFact(state, subject, 'no-lf')
    }
    if (name === 'preg_match' && truth) {
      const pattern = this.value(args[0], state).text
      if (!pattern || !['#', '~'].includes(pattern[0])) return
      const end = pattern.lastIndexOf(pattern[0]),
        flags = pattern.slice(end + 1),
        body = pattern.slice(1, end)
      if (!['', 'D'].includes(flags)) return
      // Audited PCRE subset. '$' alone allows a final LF and '/' alone allows a second slash.
      const match = body.match(/^\^\/(\(\?!\/\))?\[(?:a-zA-Z0-9\._\/-|A-Za-z0-9\._\/-)\][*+](\$|\\z)$/)
      if (!match) return
      const subject = this.value(args[1], state)
      addFact(state, subject, 'relative')
      if (match[1]) addFact(state, subject, 'no-protocol')
      if (flags === 'D' || match[2] === '\\z') addFact(state, subject, 'no-lf')
    }
  }

  private statement(node: PhpNode | undefined, state: State): void {
    if (!node || state.stop) return
    switch (node.type) {
      case 'CompileUnit':
      case 'ScopedStatement':
      case 'BlockStatement':
        for (const child of node.body || []) this.statement(child, state)
        return
      case 'FunctionDefinition': {
        const enclosing = this.owner
        this.owner = node
        const local = freshState(state.imports)
        for (const name of state.constants) {
          local.constants.add(name)
          local.vars.set(name, state.vars.get(name)!)
        }
        for (const param of node.parameters || [])
          if (param.id?.name)
            local.vars.set(param.id.name, {
              origins: [param.id],
              className: this.className(param.varType?.id, state) || undefined,
            })
        this.statement(node.body, local)
        this.owner = enclosing
        return
      }
      case 'IfStatement': {
        this.value(node.test, state)
        const yes = fork(state),
          no = fork(state)
        this.refine(node.test, true, yes)
        this.refine(node.test, false, no)
        this.statement(node.consequent, yes)
        this.statement(node.alternative || node.alternate, no)
        this.merge(state, [yes, no])
        return
      }
      case 'SwitchStatement': {
        this.value(node.discriminant, state)
        const cases: PhpNode[] = node.cases || [],
          outcomes: State[] = []
        // Switch comparison is loose; only assignments of constant routes establish safety.
        for (let start = 0; start < cases.length; start++) {
          const branch = fork(state)
          for (let i = start; i < cases.length && !branch.stop; i++) this.statement(cases[i].body, branch)
          const breaks = branch.escapes.filter((escape) => escape.stop === 'break')
          branch.escapes = branch.escapes.filter((escape) => escape.stop !== 'break')
          for (const escape of breaks) {
            escape.stop = undefined
            outcomes.push(escape)
          }
          if (branch.stop === 'break') branch.stop = undefined
          outcomes.push(branch)
        }
        if (!cases.some((arm) => arm.test == null)) outcomes.push(fork(state))
        this.merge(state, outcomes.length ? outcomes : [fork(state)])
        return
      }
      case 'ReturnStatement':
      case 'ThrowStatement':
        this.value(node.argument, state)
        state.stop = 'exit'
        return
      case 'BreakStatement':
        state.stop = 'break'
        return
      case 'ContinueStatement':
        state.stop = 'continue'
        return
      case 'VariableDeclaration':
        if (node.id?.name) {
          state.vars.set(node.id.name, this.value(node.init, state))
          if (node._meta?.constant) state.constants.add(node.id.name)
        }
        return
      case 'ExpressionStatement':
      case 'CallExpression': {
        const expression = node.type === 'ExpressionStatement' ? node.expression : node
        this.value(expression, state)
        if (['exit', 'die'].includes(nameOf(expression?.callee)) || nameOf(expression) === 'die') state.stop = 'exit'
        return
      }
      case 'TryStatement': {
        const normal = fork(state)
        this.forgetProofs(normal)
        this.statement(node.body, normal)
        const outcomes = [normal]
        for (const handler of node.handlers || []) {
          const caught = fork(state)
          this.forgetProofs(caught)
          for (const [name, value] of normal.vars)
            caught.vars.set(name, {
              origins: sourceNodes([caught.vars.get(name) || {}, value]),
              className: value.className,
            })
          this.statement(handler.body, caught)
          outcomes.push(caught)
        }
        for (const outcome of outcomes) {
          const stop = outcome.stop
          outcome.stop = undefined
          this.forgetProofs(outcome)
          this.statement(node.finalizer, outcome)
          outcome.stop = outcome.stop || stop
        }
        this.merge(state, outcomes)
        this.forgetProofs(state)
        return
      }
      default:
        if (/^(?:For|While|DoWhile|ForEach|Foreach|Range).*Statement$/.test(node.type)) {
          const original = fork(state),
            uncertain = fork(state)
          this.forgetProofs(uncertain)
          for (const child of children(node)) this.statement(child, uncertain)
          uncertain.stop = undefined
          this.forgetProofs(uncertain)
          this.merge(state, [original, uncertain, ...uncertain.escapes])
          this.forgetProofs(state)
        } else if (
          [
            'AssignmentExpression',
            'NewExpression',
            'BinaryExpression',
            'ConditionalExpression',
            'UnaryExpression',
            'UpdateExpression',
            'ImportExpression',
          ].includes(node.type)
        )
          this.value(node, state)
        else for (const child of children(node)) this.statement(child, state)
    }
  }
}
